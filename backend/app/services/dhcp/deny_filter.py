"""What the MAC block sync saw on a server's Deny filter list (#6180).

SpatiumDDI removes only the entries it added. The others are recorded on
``DHCPServer.deny_filter_state`` so the MAC Blocks page can list them without
a call to the server of its own.

One sync runs per server at a time (#6281). Each reads the deny list and then
changes it, so two at once remove the same entry and the second is refused.
A caller takes the lock BEFORE it reads the blocks and the server row, so the
one that runs later also works from the later state.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.core.permissions import user_has_permission
from app.drivers.dhcp.base import MACSyncResult
from app.models.auth import User
from app.models.dhcp import DHCPMACBlock, DHCPServer

logger = structlog.get_logger(__name__)

_WARNING_MACS = 5

# Namespace for the per-server advisory lock. The second key is
# hashtext(server_id); this int keeps the keyspace apart from the other two-int
# advisory locks in the app.
_SYNC_LOCK_NS = 0x6281_DE17


def _lock_params(server_id: uuid.UUID) -> dict[str, Any]:
    return {"ns": _SYNC_LOCK_NS, "sid": str(server_id)}


async def try_lock_deny_sync(db: AsyncSession, server_id: uuid.UUID) -> bool:
    """Take the server's lock until the caller's transaction ends, without waiting."""
    return bool(
        await db.scalar(
            text("SELECT pg_try_advisory_xact_lock(:ns, hashtext(:sid))"), _lock_params(server_id)
        )
    )


@asynccontextmanager
async def deny_sync_lock(engine: AsyncEngine, server_id: uuid.UUID) -> AsyncIterator[bool]:
    """The same lock for a caller that holds no transaction across the sync.

    Yields whether it was taken; never waits. It sits on an autocommit
    connection of its own, so no transaction is open during the WinRM calls
    (#4775), and it conflicts with :func:`try_lock_deny_sync`.
    """
    async with engine.connect() as conn:
        await conn.execution_options(isolation_level="AUTOCOMMIT")
        params = _lock_params(server_id)
        locked = bool(
            await conn.scalar(text("SELECT pg_try_advisory_lock(:ns, hashtext(:sid))"), params)
        )
        try:
            yield locked
        finally:
            if locked:
                # A pooled connection keeps a session lock: give it back.
                try:
                    await conn.execute(
                        text("SELECT pg_advisory_unlock(:ns, hashtext(:sid))"), params
                    )
                except Exception as exc:  # noqa: BLE001
                    # Dropped during a long WinRM call (failover, idle kill), and
                    # the lock with it. Discard the connection; raising here would
                    # end the pass and leave the other servers unsynced.
                    logger.warning(
                        "dhcp_mac_blocks_unlock_failed", server=str(server_id), error=str(exc)
                    )
                    await conn.invalidate()


def deny_state(
    previous: dict[str, Any] | None, result: MACSyncResult | None, error: str | None
) -> dict[str, Any] | None:
    """The state to store after a sync.

    ``result`` is ``None`` when the server could not be read: what was read
    last is kept, with the error. A driver without a deny list stores nothing.
    """
    if result is None:
        return {**(previous or {}), "error": error}
    if result.deny_enabled is None:
        return previous
    return {
        "read_at": datetime.now(UTC).isoformat(),
        "enabled": result.deny_enabled,
        "entries": list(result.others),
        "error": error,
    }


def other_entries_warning(server_name: str, result: MACSyncResult) -> str | None:
    """Tell the operator that entries they did not block here are enforced."""
    if not result.deny_enabled or not result.others:
        return None
    macs = ", ".join(e["mac"] for e in result.others[:_WARNING_MACS])
    more = len(result.others) - _WARNING_MACS
    if more > 0:
        macs += f" and {more} more"
    how = "This sync switched the Deny list on. " if result.enabled_now else ""
    return (
        f"{server_name}: {how}The Deny list also holds {len(result.others)} "
        f"entr{'y' if len(result.others) == 1 else 'ies'} SpatiumDDI does not recognise as its own ({macs}). "
        f"Windows enforces them and SpatiumDDI leaves them alone; see MAC Blocks."
    )


async def server_deny_entries(
    db: AsyncSession, group_id: uuid.UUID, user: User
) -> list[dict[str, Any]]:
    """Per Windows server of the group, the stored entries that are not SpatiumDDI's.

    The text of a failed sync is given to who may read the server; anybody else
    is told only that it failed.
    """
    servers = (
        await db.execute(
            select(DHCPServer)
            .where(DHCPServer.server_group_id == group_id, DHCPServer.driver == "windows_dhcp")
            .order_by(DHCPServer.name)
        )
    ).scalars()
    now = datetime.now(UTC)
    blocked = {
        str(b.mac_address).lower()
        for b in (
            await db.execute(select(DHCPMACBlock).where(DHCPMACBlock.group_id == group_id))
        ).scalars()
        if b.enabled and (b.expires_at is None or b.expires_at > now)
    }
    out: list[dict[str, Any]] = []
    for server in servers:
        state = server.deny_filter_state or {}
        entries = []
        for row in state.get("entries") or []:
            mac = str(row.get("mac") or "").lower().replace("-", ":")
            entries.append(
                {
                    "mac_address": mac,
                    "description": str(row.get("description") or ""),
                    "also_blocked": mac in blocked,
                }
            )
        out.append(
            {
                "server_id": server.id,
                "server_name": server.name,
                "read_at": state.get("read_at"),
                "enabled": state.get("enabled"),
                "error": (
                    state.get("error")
                    if not state.get("error")
                    or user_has_permission(user, "read", "dhcp_server", server.id)
                    else "the last sync failed"
                ),
                "entries": entries,
            }
        )
    return out
