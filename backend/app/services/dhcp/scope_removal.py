"""Remove several scopes, or several reservations, from the servers that have no
agent: all of them, or put back what was removed (#7575).

A delete of a block, space, subnet or several addresses writes a Windows DHCP
server or a FortiGate one scope after another, before its commit. A refusal half
way rolls the database back, and the scopes already removed were then listed
as served while the server had none of them. So: first every scope is read and a
delete that can be seen not to go is refused with nothing changed; then they are
removed; and when one is refused after all, the request's transaction is rolled
back and what was removed is written again, in sessions of their own. A scope
that cannot be put back is stored switched off and named in the refusal.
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
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import dhcp_group_channel, publish_wake
from app.drivers.dhcp import get_driver, is_cloud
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
    gone: list[str] = []
    for was in tried:
        if not was.held:
            continue
        left = deadline - time.monotonic()
        try:
            if left <= 0:
                raise RuntimeError("there was no time left to put it back")
            async with AsyncSession(db.bind, expire_on_commit=False) as own:
                async with asyncio.timeout(left):
                    names = await _put_back_one(own, was)
                    await own.commit()
            if names:
                back.append(f"{was.cidr} on {', '.join(names)}")
        except Exception as exc:  # noqa: BLE001 — reported, the others still go
            logger.error("dhcp_scope_put_back_failed", scope=str(was.id), error=_said(exc))
            gone.append(f"{was.cidr} ({_said(exc).rstrip('.')})")
            await _store_off(db, was, actor, _said(exc))
    parts = []
    if back:
        parts.append(f"What had been removed was put back: {'; '.join(back)}.")
    if gone:
        parts.append(
            f"NOT put back, and gone from the server or only partly there: {'; '.join(gone)}. "
            "These scopes are stored switched off. Once the server can take them, switch each "
            "on in Edit Scope, which sends it again."
        )
    return " ".join(parts) or "Nothing was removed from any server."


async def _put_back_one(db: AsyncSession, was: _Scope) -> list[str]:
    """Write the scope again where it was held and is not now; the server names."""
    scope = await db.get(DHCPScope, was.id)
    if scope is None:
        return []
    servers = {s.id: s for s in await direct_servers(db, was.group_id)}
    missing: list[tuple[DHCPServer, _Held]] = []
    there: list[DHCPServer] = []
    for held in was.held:
        server = servers.get(held.server_id)
        if server is None:
            continue
        present, _active = await _state(server, was.cidr)
        if present:
            there.append(server)
        else:
            missing.append((server, held))
    if not missing:
        return []
    scope_id = str(ipaddress.ip_network(was.cidr, strict=False).network_address)
    windows = [(s, h) for s, h in missing if not is_cloud(s.driver)]
    for server, held in missing:
        if is_cloud(server.driver):
            await push_cloud_scope_upsert(db, scope, active=held.active, only={server.id})
    if windows and was.relationship:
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
    elif windows:
        await wt.push_scope_upsert(
            db, scope, rewrite=wt.ScopeRewrite(restore_to=frozenset(s.id for s, _ in windows))
        )
        for server, held in windows:
            if held.active != scope.is_active:
                await get_driver(server.driver).set_scope_state(  # type: ignore[attr-defined]
                    server, scope_id, active=held.active
                )
    return [s.name for s, _ in missing]


async def _store_off(db: AsyncSession, was: _Scope, actor: dict[str, Any], reason: str) -> None:
    """SpatiumDDI must not list as served what a server no longer has."""
    async with AsyncSession(db.bind, expire_on_commit=False) as own:
        scope = await own.get(DHCPScope, was.id)
        if scope is None or not scope.is_active:
            return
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
                    "is_active": False,
                    "reason": f"removed by a refused delete and not put back: {reason}",
                },
            )
        )
        await own.commit()
    await publish_wake(dhcp_group_channel(was.group_id))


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
            logger.error("dhcp_reservations_put_back_failed", scope=str(scope_id), error=_said(exc))
            failed.append(f"{cidr} ({_said(exc).rstrip('.')})")
            # Still served: only its reservations are behind. Gone: store it off.
            if await _reads_off(db, group_id, cidr):
                await _store_off(db, _Scope(scope_id, group_id, cidr, []), actor, _said(exc))
    if failed:
        return (
            f"The reservations could NOT be sent again to {'; '.join(failed)}: the FortiGate "
            "may lack some that SpatiumDDI still lists. Once it can take them, save the scope "
            "(Edit Scope) to send them."
        )
    return "The reservations were sent again; the FortiGate holds them as listed here."


async def _reads_off(db: AsyncSession, group_id: uuid.UUID, cidr: str) -> bool:
    async with AsyncSession(db.bind) as own:
        servers = [s for s in await direct_servers(own, group_id) if is_cloud(s.driver)]
        for server in servers:
            try:
                async with asyncio.timeout(5):
                    present, _active = await _state(server, cidr)
            except Exception:  # noqa: BLE001 — unknown is not gone
                continue
            if not present:
                return True
    return False
