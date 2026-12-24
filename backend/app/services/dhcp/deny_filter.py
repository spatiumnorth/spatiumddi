"""What the MAC block sync saw on a server's Deny filter list (#6180).

SpatiumDDI removes only the entries it added. The others are recorded on
``DHCPServer.deny_filter_state`` so the MAC Blocks page can list them without
a call to the server of its own.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp.base import MACSyncResult
from app.models.dhcp import DHCPMACBlock, DHCPServer

_WARNING_MACS = 5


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


async def server_deny_entries(db: AsyncSession, group_id: uuid.UUID) -> list[dict[str, Any]]:
    """Per Windows server of the group, the stored entries that are not SpatiumDDI's."""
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
                "error": state.get("error"),
                "entries": entries,
            }
        )
    return out
