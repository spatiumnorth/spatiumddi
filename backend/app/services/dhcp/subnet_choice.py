"""Which IPAM subnet a DHCP server's network is, when several spaces hold it.

IPAM allows the same CIDR in different IP spaces, and a server's scope or
lease names only the network. A pull or an import that took the first match
wrote one space's (one tenant's) data onto another's subnet (#6200).
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock, IPSpace, Subnet


async def effective_dhcp_group_id(db: AsyncSession, subnet: Subnet) -> uuid.UUID | None:
    """The DHCP server group assigned to ``subnet``: its own, else the first
    ancestor block that does not inherit, else the space's."""
    if not subnet.dhcp_inherit_settings:
        return subnet.dhcp_server_group_id
    block_id = subnet.block_id
    space_id = subnet.space_id
    while block_id is not None:
        block = await db.get(IPBlock, block_id)
        if block is None:
            break
        if not block.dhcp_inherit_settings:
            return block.dhcp_server_group_id
        block_id = block.parent_block_id
    space = await db.get(IPSpace, space_id)
    return space.dhcp_server_group_id if space is not None else None


async def choose_group_subnet(
    db: AsyncSession,
    group_id: uuid.UUID | None,
    candidates: Sequence[Subnet],
    scoped_ids: Collection[uuid.UUID],
) -> Subnet | None:
    """Pick among subnets of one network for server group ``group_id``.

    The one the group already has a scope on (``scoped_ids``), else the one
    assigned to the group. ``None`` when neither names exactly one: the caller
    must then write to none of them.
    """
    if len(candidates) == 1:
        return candidates[0]
    scoped = [s for s in candidates if s.id in scoped_ids]
    if len(scoped) == 1:
        return scoped[0]
    if group_id is None:
        return None
    assigned = [s for s in scoped or candidates if await effective_dhcp_group_id(db, s) == group_id]
    return assigned[0] if len(assigned) == 1 else None
