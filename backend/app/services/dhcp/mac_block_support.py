"""Which servers of a DHCP server group do not enforce MAC blocks (#7468)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp.registry import enforces_mac_blocks
from app.models.dhcp import DHCPMACBlock, DHCPServer


async def unenforced_mac_block_servers(
    db: AsyncSession, group_ids: Sequence[uuid.UUID]
) -> list[str]:
    """Names of the servers in ``group_ids`` that are never told of a MAC block."""
    rows = await db.execute(
        select(DHCPServer.name, DHCPServer.driver).where(DHCPServer.server_group_id.in_(group_ids))
    )
    return sorted(name for name, driver in rows.all() if not enforces_mac_blocks(driver))


async def has_active_mac_blocks(db: AsyncSession, group_id: uuid.UUID) -> bool:
    """Whether the group has a block that is switched on and has not ended."""
    row = await db.execute(
        select(DHCPMACBlock.id)
        .where(
            DHCPMACBlock.group_id == group_id,
            DHCPMACBlock.enabled.is_(True),
            or_(DHCPMACBlock.expires_at.is_(None), DHCPMACBlock.expires_at > datetime.now(UTC)),
        )
        .limit(1)
    )
    return row.first() is not None


def not_enforced_text(names: Sequence[str]) -> str:
    return (
        f"MAC blocks are not enforced by {', '.join(names)}: SpatiumDDI does not send them "
        "to a FortiGate. Block the device on the FortiGate itself."
    )
