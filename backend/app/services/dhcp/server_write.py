"""The DHCP servers SpatiumDDI writes itself, for the paths that change a scope
outside the scope form (#7574, #7576).

A Windows DHCP server and a FortiGate have no agent that picks a change up: what
is not written to them is not served. The guided cutover, its lease handover and
the DHCP import write through here, with the same write Edit Scope makes
(``push_scope_upsert``), and read back who serves a subnet before they let a
second server answer for it. Servers are reached through the driver registry.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import get_driver, is_cloud
from app.models.dhcp import DHCPScope, DHCPServer
from app.models.ipam import Subnet
from app.services.dhcp.cloud_writethrough import push_cloud_scope_upsert
from app.services.dhcp.windows_write_mark import note_writing
from app.services.dhcp.windows_writethrough import ScopeRewrite, push_scope_upsert

logger = structlog.get_logger(__name__)


async def direct_servers(db: AsyncSession, group_id: Any) -> list[DHCPServer]:
    """The members of ``group_id`` that SpatiumDDI writes itself, by name."""
    if group_id is None:
        return []
    rows = await db.scalars(
        select(DHCPServer).where(DHCPServer.server_group_id == group_id).order_by(DHCPServer.name)
    )
    return [s for s in rows if s.driver == "windows_dhcp" or is_cloud(s.driver)]


async def _network(db: AsyncSession, scope: DHCPScope) -> str:
    subnet = await db.get(Subnet, scope.subnet_id)
    if subnet is None:
        raise ValueError(f"The IPAM subnet of scope {scope.id} is missing")
    return str(subnet.network)


async def _state(server: DHCPServer, cidr: str) -> tuple[bool, bool]:
    """``(has the scope, serves it)`` as the server says now. Raises when it
    cannot be read."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        return False, False  # neither is written DHCPv6 scopes
    driver = get_driver(server.driver)
    if is_cloud(server.driver):
        on = await driver.scope_is_enabled(server, cidr)  # type: ignore[attr-defined]
        return on, on
    state = await driver.read_scope_state(server, str(net.network_address))  # type: ignore[attr-defined]
    present = bool(state.get("present"))
    return present, present and str(state.get("state", "")).lower() == "active"


async def _members(db: AsyncSession, scope: DHCPScope, skip_windows: bool) -> list[DHCPServer]:
    servers = await direct_servers(db, scope.group_id)
    return [s for s in servers if is_cloud(s.driver)] if skip_windows else servers


async def holds(db: AsyncSession, scope: DHCPScope, *, skip_windows: bool = False) -> bool:
    """Whether a directly written member has the scope, or may have it."""
    cidr = await _network(db, scope)
    for server in await _members(db, scope, skip_windows):
        if is_cloud(server.driver):
            if str(server.id) in (scope.provider_refs or {}):
                return True
            continue
        try:
            present, _on = await _state(server, cidr)
        except Exception:  # noqa: BLE001 — the write will say why
            return True
        if present:
            return True
    return False


@dataclass
class Serving:
    """Which directly written members answer for a scope."""

    serving: list[str] = field(default_factory=list)
    #: Members that could not be read, as ``"name: what it said"``.
    unknown: list[str] = field(default_factory=list)

    @property
    def confirmed_off(self) -> bool:
        return not self.serving and not self.unknown

    def text(self) -> str:
        parts = []
        if self.serving:
            parts.append(f"{', '.join(self.serving)} still serves the scope")
        if self.unknown:
            parts.append(f"it could not be read ({'; '.join(self.unknown)})")
        return "; ".join(parts)


def _said(server: DHCPServer, exc: BaseException) -> str:
    detail = getattr(exc, "detail", None) or str(exc) or type(exc).__name__
    return f"{server.name}: {str(detail)[:300]}"


async def read_serving(
    db: AsyncSession,
    scope: DHCPScope,
    *,
    deadline: float | None = None,
    skip_windows: bool = False,
) -> Serving:
    """Who serves the scope now, read live. Never raises for a server."""
    out = Serving()
    servers = await _members(db, scope, skip_windows)
    if not servers:
        return out
    cidr = await _network(db, scope)
    for server in servers:
        try:
            async with asyncio.timeout(_left(deadline)):
                _present, on = await _state(server, cidr)
        except Exception as exc:  # noqa: BLE001 — reported by the caller
            out.unknown.append(_said(server, exc))
            continue
        if on:
            out.serving.append(server.name)
    return out


def _left(deadline: float | None) -> float | None:
    """Seconds to ``deadline`` (a ``time.monotonic`` value), at least a few."""
    return None if deadline is None else max(3.0, deadline - time.monotonic())


async def switch_off(
    db: AsyncSession,
    scope: DHCPScope,
    *,
    deadline: float | None = None,
    skip_windows: bool = False,
) -> tuple[Serving, list[str]]:
    """Switch the scope off on every directly written member that serves it,
    and read each one again.

    Returns what is left (``confirmed_off`` when nothing is) and the names of
    the members switched off. A member without the scope is not written.
    ``skip_windows``: nothing was written to the Windows members, so they are
    as they were and are not asked.
    """
    left = Serving()
    done: list[str] = []
    servers = await _members(db, scope, skip_windows)
    if not servers:
        return left, done
    cidr = await _network(db, scope)
    scope_id = str(ipaddress.ip_network(cidr, strict=False).network_address)
    for server in servers:
        try:
            async with asyncio.timeout(_left(deadline)):
                _present, on = await _state(server, cidr)
            if not on:
                continue
        except Exception as exc:  # noqa: BLE001
            left.unknown.append(_said(server, exc))
            continue
        try:
            async with asyncio.timeout(_left(deadline)):
                if is_cloud(server.driver):
                    await push_cloud_scope_upsert(db, scope, active=False)
                else:
                    await note_writing(db, [server])
                    await get_driver(server.driver).set_scope_state(  # type: ignore[attr-defined]
                        server, scope_id, active=False
                    )
        except Exception as exc:  # noqa: BLE001 — the read below says what stands
            logger.warning("dhcp_scope_switch_off_failed", server=str(server.id), error=str(exc))
        try:
            async with asyncio.timeout(_left(deadline)):
                _present, on = await _state(server, cidr)
        except Exception as exc:  # noqa: BLE001
            left.unknown.append(_said(server, exc))
            continue
        if on:
            left.serving.append(server.name)
        else:
            done.append(server.name)
    return left, done


async def write_scope(
    db: AsyncSession,
    scope: DHCPScope,
    *,
    refused: dict[str, str] | None = None,
    stale_macs: Sequence[str] = (),
    keep_state: bool = False,
    skip_windows: bool = False,
) -> list[str]:
    """Write the whole scope (pools, exclusions, reservations) to the directly
    written members of its group, and return their names.

    A group without one makes no call. See :class:`ScopeRewrite` for the
    arguments; raises what ``push_scope_upsert`` raises.
    """
    servers = await _members(db, scope, skip_windows)
    if not servers:
        return []
    cidr = await _network(db, scope)
    if ipaddress.ip_network(cidr, strict=False).version != 4:
        raise ValueError(
            f"SpatiumDDI writes only DHCPv4 scopes to {', '.join(s.name for s in servers)}"
        )
    await push_scope_upsert(
        db,
        scope,
        rewrite=ScopeRewrite(
            refused=refused,
            stale_macs=list(stale_macs),
            keep_state=keep_state,
            skip_windows=skip_windows,
        ),
    )
    return [s.name for s in servers]
