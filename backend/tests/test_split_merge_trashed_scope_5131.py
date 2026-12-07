"""Split and Merge refuse a subnet whose DHCP scope is in the Trash (#5131).

The soft-delete filter hides a trashed scope from both tools, so they never
re-bound it and the old subnet's delete took it by the FK cascade, past any
Restore. They now refuse with a 409 naming the scope.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.ipam.subnet_merge import MergeError, commit_subnet_merge, preview_subnet_merge
from app.services.ipam.subnet_split import SplitError, commit_subnet_split, preview_subnet_split


async def _subnets(db: AsyncSession, *nets: str) -> list[Subnet]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    rows = [
        Subnet(space_id=space.id, block_id=block.id, network=n, name=n, total_ips=10) for n in nets
    ]
    db.add_all(rows)
    await db.flush()
    return rows


async def _trashed_scope(db: AsyncSession, subnet: Subnet) -> uuid.UUID:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    scope = DHCPScope(
        group_id=group.id,
        subnet_id=subnet.id,
        name="trashed",
        address_family="ipv4",
        deleted_at=datetime.now(UTC),
    )
    db.add(scope)
    await db.flush()
    return scope.id


async def _still_there(db: AsyncSession, scope_id: uuid.UUID) -> bool:
    row = (
        await db.execute(
            select(DHCPScope.id)
            .where(DHCPScope.id == scope_id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one_or_none()
    return row is not None


@pytest.mark.asyncio
async def test_split_refuses_trashed_scope(db_session: AsyncSession) -> None:
    (subnet,) = await _subnets(db_session, "10.0.0.0/24")
    scope_id = await _trashed_scope(db_session, subnet)

    preview = await preview_subnet_split(db_session, subnet, 25)
    assert [c.type for c in preview.conflicts] == ["dhcp_scope_in_trash"]
    assert str(scope_id) in preview.conflicts[0].detail
    assert "'trashed'" in preview.conflicts[0].detail

    with pytest.raises(SplitError) as exc:
        await commit_subnet_split(db_session, subnet, 25, confirm_cidr="10.0.0.0/24")
    assert exc.value.status_code == 409
    assert str(scope_id) in str(exc.value)
    assert await db_session.get(Subnet, subnet.id) is not None
    assert await _still_there(db_session, scope_id)


@pytest.mark.asyncio
async def test_merge_refuses_trashed_scope(db_session: AsyncSession) -> None:
    a, b = await _subnets(db_session, "10.0.0.0/25", "10.0.0.128/25")
    scope_id = await _trashed_scope(db_session, b)

    preview = await preview_subnet_merge(db_session, a, [b.id])
    assert [c.type for c in preview.conflicts] == ["dhcp_scope_in_trash"]
    assert str(scope_id) in preview.conflicts[0].detail
    assert "'trashed'" in preview.conflicts[0].detail

    with pytest.raises(MergeError) as exc:
        await commit_subnet_merge(db_session, a, [b.id], confirm_cidr="10.0.0.0/24")
    assert exc.value.status_code == 409
    assert str(scope_id) in str(exc.value)
    assert await db_session.get(Subnet, b.id) is not None
    assert await _still_there(db_session, scope_id)
