"""Remove several scopes, or several reservations, from the servers that have no
agent: all of them, or put back what was removed (#7575).

A delete of a block, space, subnet or several addresses writes a Windows DHCP
server or a FortiGate one scope after another, before its commit. A refusal half
way rolls the database back, and the scopes already removed were then listed
as served while the server had none of them. So: first every scope is read and a
delete that can be seen not to go is refused with nothing changed; then they are
removed; and when one is refused after all, the request's transaction is rolled
back and what was removed is written again, in sessions of their own. A scope
that cannot be put back is named in the refusal, and stored switched off only
when no member of its group is left that serves it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import structlog
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import dhcp_group_channel, publish_wake
from app.drivers.dhcp import get_driver, is_agentless, is_cloud
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPStaticAssignment
from app.models.ipam import Subnet
from app.services.dhcp import windows_writethrough as wt
from app.services.dhcp.cloud_writethrough import CloudPushError, push_cloud_scope_upsert
from app.services.dhcp.server_write import direct_servers

logger = structlog.get_logger(__name__)

#: The console's proxy gives up at 60 s: putting back stops here, counted from
#: the start of the removal ...
_ANSWER_SECONDS = 50
#: ... and gets at least this long, however long the removal itself took.
_PUT_BACK_MIN_SECONDS = 15
#: One read of a server, to say who still serves a scope.
_LOOK_SECONDS = 5


@dataclass
class _Held:
    """A scope on one server, as read before the first removal."""

    server_id: uuid.UUID
    active: bool


@dataclass
class _Scope:
    id: uuid.UUID
    group_id: uuid.UUID
    cidr: str
    held: list[_Held]
    #: The Windows failover relationship the delete takes it out of.
    relationship: str | None = None


def _refusal(exc: Exception, note: str) -> HTTPException:
    if isinstance(exc, HTTPException):
        return HTTPException(
            status_code=exc.status_code, detail=f"{exc.detail} {note}", headers=exc.headers
        )
    return HTTPException(status_code=502, detail=f"DHCP push failed: {exc}. {note}")


def _said(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "no answer in time; the write may still arrive"
    return str(getattr(exc, "detail", None) or exc or type(exc).__name__)[:300]


async def _state(server: DHCPServer, cidr: str) -> tuple[bool, bool]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        return False, False  # neither is written DHCPv6 scopes
    driver = get_driver(server.driver)
    if is_cloud(server.driver):
        return await driver.scope_state(server, cidr)  # type: ignore[attr-defined, no-any-return]
    state = await driver.read_scope_state(server, str(net.network_address))  # type: ignore[attr-defined]
    return bool(state.get("present")), str(state.get("state", "")).lower() == "active"


async def _look(db: AsyncSession, scope: DHCPScope) -> _Scope:
    """Read one scope on its servers; raise when its delete cannot go."""
    subnet = await db.get(Subnet, scope.subnet_id)
    cidr = str(subnet.network) if subnet is not None else ""
    found = _Scope(scope.id, scope.group_id, cidr, [])
    servers = await direct_servers(db, scope.group_id)
    if not servers or not cidr:
        return found
    if any(s.driver == "windows_dhcp" for s in servers):
        # Raises what the delete would raise.
        serving = await wt.push_scope_delete(db, scope, check_only=True)
        assert serving is not None  # there are Windows members
        for holder in serving.holders:
            found.held.append(_Held(holder.member.server_id, holder.is_active is not False))
            if holder.relationship:
                found.relationship = (serving.relationship or holder.relationship).get("name")
    for server in servers:
        # An object SpatiumDDI holds no id for is not one the delete removes.
        if not is_cloud(server.driver) or str(server.id) not in (scope.provider_refs or {}):
            continue
        try:
            present, active = await _state(server, cidr)
        except Exception as exc:  # noqa: BLE001
            raise CloudPushError(f"{server.name}: {_said(exc)}") from exc
        if present:
            found.held.append(_Held(server.id, active))
    return found


async def remove_scopes(db: AsyncSession, scopes: Sequence[DHCPScope], *, user: User) -> None:
    """``push_scope_delete`` for each scope, before the delete's own writes.

    A refusal after the first removal rolls ``db`` back, puts back what was
    removed and raises the refusal with what stands.
    """
    written: list[DHCPScope] = []
    removals = 0
    for scope in scopes:
        servers = await direct_servers(db, scope.group_id)
        if servers:
            written.append(scope)
            removals += len(servers)
    if removals < 2:  # nothing that could be left half done
        for scope in scopes:
            await wt.push_scope_delete(db, scope)
        return
    started = time.monotonic()
    looked: dict[uuid.UUID, _Scope] = {}
    for scope in written:
        try:
            looked[scope.id] = await _look(db, scope)
        except Exception as exc:  # noqa: BLE001 — unread is not removable
            raise _refusal(exc, "Nothing was removed from any server.") from exc
    tried: list[_Scope] = []
    for scope in scopes:
        if scope.id in looked:
            tried.append(looked[scope.id])
        try:
            await wt.push_scope_delete(db, scope)
        except Exception as exc:
            actor = _actor(user)
            await db.rollback()
            deadline = max(started + _ANSWER_SECONDS, time.monotonic() + _PUT_BACK_MIN_SECONDS)
            raise _refusal(exc, await _put_back(db, tried, actor, deadline)) from exc


def _actor(user: User) -> dict[str, Any]:
    """Read before the rollback expires ``user``."""
    return {
        "user_id": user.id,
        "user_display_name": user.display_name,
        "auth_source": user.auth_source,
    }


async def _put_back(
    db: AsyncSession, tried: Sequence[_Scope], actor: dict[str, Any], deadline: float
) -> str:
    back: list[str] = []
    left_out: list[str] = []
    for was in tried:
        if not was.held:
            continue
        names: list[str] = []
        errors: list[str] = []
        try:
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError("there was no time left to put it back")
            async with AsyncSession(db.bind, expire_on_commit=False) as own:
                async with asyncio.timeout(left):
                    await _put_back_one(own, was, names, errors)
        except Exception as exc:  # noqa: BLE001 — reported, the others still go
            errors.append(_said(exc))
        if names:
            back.append(f"{was.cidr} on {', '.join(names)}")
        if errors:
            reason = "; ".join(e.rstrip(".") for e in errors)
            logger.error("dhcp_scope_put_back_failed", scope=str(was.id), error=reason)
            said = await _settle(db, was, actor, reason)
            if said:
                left_out.append(said)
    parts = []
    if back:
        parts.append(f"What had been removed was put back: {'; '.join(back)}.")
    if left_out:
        parts.append(f"NOT all put back. {' '.join(left_out)}")
    return " ".join(parts) or "Nothing was removed from any server."


async def _put_back_one(db: AsyncSession, was: _Scope, names: list[str], errors: list[str]) -> None:
    """Write the scope again where it was held and is not now.

    Every member is tried on its own: ``names`` collects those written,
    ``errors`` what the others said.
    """
    scope = await db.get(DHCPScope, was.id)
    if scope is None:
        return
    servers = {s.id: s for s in await direct_servers(db, was.group_id)}
    missing: list[tuple[DHCPServer, _Held]] = []
    there: list[DHCPServer] = []
    for held in was.held:
        server = servers.get(held.server_id)
        if server is None:
            continue
        try:
            present, _active = await _state(server, was.cidr)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{server.name}: {_said(exc)}")
            continue
        if present:
            there.append(server)
        else:
            missing.append((server, held))
    for server, held in missing:
        if not is_cloud(server.driver):
            continue
        try:
            await push_cloud_scope_upsert(db, scope, active=held.active, only={server.id})
            # At once: the device's new id must survive whatever comes next.
            await db.commit()
            names.append(server.name)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{server.name}: {_said(exc)}")
    windows = [(s, h) for s, h in missing if not is_cloud(s.driver)]
    if not windows:
        return
    try:
        await _put_back_windows(db, scope, was, windows, there)
        await db.commit()
        names.extend(s.name for s, _ in windows)
    except Exception as exc:  # noqa: BLE001
        errors.append(_said(exc))


async def _put_back_windows(
    db: AsyncSession,
    scope: DHCPScope,
    was: _Scope,
    windows: Sequence[tuple[DHCPServer, _Held]],
    there: Sequence[DHCPServer],
) -> None:
    scope_id = str(ipaddress.ip_network(was.cidr, strict=False).network_address)
    if was.relationship:
        # Windows copies a scope to the partner itself.
        holder = next((s for s in there if not is_cloud(s.driver)), None)
        if holder is None:
            await wt.push_scope_upsert(
                db,
                scope,
                placement=wt.WindowsPlacement(failover_relationship=was.relationship),
            )
        else:
            await get_driver(holder.driver).add_failover_scopes(  # type: ignore[attr-defined]
                holder, name=was.relationship, scope_ids=[scope_id]
            )
        return
    await wt.push_scope_upsert(
        db, scope, rewrite=wt.ScopeRewrite(restore_to=frozenset(s.id for s, _ in windows))
    )
    for server, held in windows:
        if held.active != scope.is_active:
            await get_driver(server.driver).set_scope_state(  # type: ignore[attr-defined]
                server, scope_id, active=held.active
            )


async def _peek(server: DHCPServer, cidr: str) -> tuple[bool, bool] | None:
    """:func:`_state`, or ``None`` when the server cannot be read."""
    try:
        async with asyncio.timeout(_LOOK_SECONDS):
            return await _state(server, cidr)
    except Exception:  # noqa: BLE001 — unknown, and said so
        return None


async def _settle(
    db: AsyncSession,
    was: _Scope,
    actor: dict[str, Any],
    reason: str,
    *,
    reservations: bool = False,
) -> str:
    """A scope some member lacks (or lacks ``reservations`` of): switch it off
    only when no member is left that serves it, write the audit row and return
    the sentence for the refusal.

    An agent-based member serves the scope while it is active here. A member
    without an agent that cannot be read may still serve it.
    """
    async with AsyncSession(db.bind, expire_on_commit=False) as own:
        scope = await own.get(DHCPScope, was.id)
        if scope is None:
            return ""
        members = list(
            await own.scalars(
                select(DHCPServer)
                .where(DHCPServer.server_group_id == was.group_id)
                .order_by(DHCPServer.name)
            )
        )
        direct = [s for s in members if s.driver == "windows_dhcp" or is_cloud(s.driver)]
        states = await asyncio.gather(*(_peek(s, was.cidr) for s in direct))
        serving = [s.name for s in members if scope.is_active and not is_agentless(s.driver)]
        serving += [s.name for s, st in zip(direct, states, strict=True) if st and st[1]]
        unknown = [s.name for s, st in zip(direct, states, strict=True) if st is None]
        if reservations:
            lacking = [s for s in direct if is_cloud(s.driver)]
        else:
            held = {h.server_id for h in was.held}
            lacking = [
                s
                for s, st in zip(direct, states, strict=True)
                if s.id in held and (st is None or not st[0])
            ]
        names = ", ".join(s.name for s in lacking) or "no server"
        switch_off = scope.is_active and not serving and not unknown
        if switch_off:
            scope.is_active = False
        own.add(
            AuditLog(
                **actor,
                action="update",
                resource_type="dhcp_scope",
                resource_id=str(was.id),
                resource_display=was.cidr,
                result="error",
                new_value={
                    "reason": f"removed by a refused delete and not put back: {reason}",
                    "missing_reservations_on" if reservations else "missing_on": [
                        s.name for s in lacking
                    ],
                    "served_by": serving,
                    "not_read": unknown,
                    **({"is_active": False} if switch_off else {}),
                },
            )
        )
        await own.commit()
    if switch_off:
        await publish_wake(dhcp_group_channel(was.group_id))

    what = f"may lack reservations on {names}" if reservations else f"is missing on {names}"
    said = f"{was.cidr} {what} ({reason})"
    if switch_off:
        said += "; no server is left that serves it, so it is stored switched off."
    elif not scope.is_active:
        said += "; it is switched off here."
    else:
        if serving:
            said += f"; {', '.join(serving)} still serves it"
        if unknown:
            said += f"; {', '.join(unknown)} could not be read and may still serve it"
        said += "; it is left switched on."
    windows = sum(s.driver == "windows_dhcp" for s in direct)
    if windows > 1 and any(s.driver == "windows_dhcp" for s in lacking):
        # A save writes only the members that already hold the scope (#1110).
        return (
            f"{said} Edit Scope does not send it to one of several Windows servers: add it to "
            "a failover relationship in the group's Windows failover panel, or create it on "
            "that server in Windows."
        )
    if scope.is_active:
        return (
            f"{said} Once the server can take it, change something in Edit Scope (a word in "
            "the description) and save, which sends it again."
        )
    return f"{said} Once the server can take it, switch it on in Edit Scope, which sends it again."


async def delete_statics_or_put_back(
    db: AsyncSession, statics: Sequence[DHCPStaticAssignment], *, user: User
) -> None:
    """``push_statics_bulk_delete``; when it is refused, send the FortiGates the
    reservations again.

    A FortiGate is written one whole scope after another (and the driver takes a
    reservation's row off before that, #847). The Windows members are put back by
    the bulk delete itself.
    """
    cloud: dict[uuid.UUID, uuid.UUID] = {}  # scope id -> group id
    for scope_id in dict.fromkeys(st.scope_id for st in statics):
        scope = await db.get(DHCPScope, scope_id)
        if scope is not None and any(
            is_cloud(s.driver) for s in await direct_servers(db, scope.group_id)
        ):
            cloud[scope.id] = scope.group_id
    started = time.monotonic()
    try:
        await wt.push_statics_bulk_delete(db, statics)
    except Exception as exc:
        if not cloud:
            raise
        actor = _actor(user)
        await db.rollback()
        deadline = max(started + _ANSWER_SECONDS, time.monotonic() + _PUT_BACK_MIN_SECONDS)
        raise _refusal(exc, await _resend(db, cloud, actor, deadline)) from exc


async def _resend(
    db: AsyncSession,
    scopes: dict[uuid.UUID, uuid.UUID],
    actor: dict[str, Any],
    deadline: float,
) -> str:
    failed: list[str] = []
    for scope_id, group_id in scopes.items():
        cidr = str(scope_id)
        left = deadline - time.monotonic()
        try:
            async with AsyncSession(db.bind, expire_on_commit=False) as own:
                scope = await own.get(DHCPScope, scope_id)
                if scope is None:
                    continue
                subnet = await own.get(Subnet, scope.subnet_id)
                cidr = str(subnet.network) if subnet is not None else cidr
                if left <= 0:
                    raise RuntimeError("there was no time left to send it")
                async with asyncio.timeout(left):
                    await push_cloud_scope_upsert(own, scope)
                    await own.commit()
        except Exception as exc:  # noqa: BLE001 — reported, the others still go
            reason = _said(exc).rstrip(".")
            logger.error("dhcp_reservations_put_back_failed", scope=str(scope_id), error=reason)
            was = _Scope(scope_id, group_id, cidr, [])
            failed.append(await _settle(db, was, actor, reason, reservations=True))
    if failed:
        return f"The reservations could NOT all be sent again. {' '.join(failed)}"
    return "The reservations were sent again; the FortiGate holds them as listed here."
