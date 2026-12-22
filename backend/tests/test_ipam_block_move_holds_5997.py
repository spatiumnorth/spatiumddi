"""Subnet holds follow a block moved to another IP space (#5997).

The move rewrote ``space_id`` on the blocks and subnets but not on ``subnet_hold``,
and every hold check filters on the space: the held CIDR could be taken in the new
space while the old space still refused it, and a move could bring subnets under a
hold of the target space.
"""

from __future__ import annotations

import uuid
from typing import Any

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock
from app.models.subnet_hold import SubnetHold
from tests.test_ipam_alias_cname_exclusive_2080 import _headers
from tests.test_ipam_block_move_subnet_overlap_3923 import (
    _block,
    _move_preview_commit,
    _space,
    _subnet,
)


async def _hold(client: AsyncClient, h: dict[str, str], space_id: str, network: str) -> str:
    r = await client.post(
        "/api/v1/ipam/holds",
        headers=h,
        json={"space_id": space_id, "network": network, "reason": "Project Falcon"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


async def _row(db: AsyncSession, hold_id: str) -> SubnetHold:
    db.expire_all()
    return (
        await db.execute(select(SubnetHold).where(SubnetHold.id == uuid.UUID(hold_id)))
    ).scalar_one()


async def _try_subnet(
    client: AsyncClient, h: dict[str, str], space_id: str, block_id: str, network: str
) -> Any:
    return await client.post(
        "/api/v1/ipam/subnets",
        headers=h,
        json={
            "space_id": space_id,
            "block_id": block_id,
            "network": network,
            "skip_reverse_zone": True,
        },
    )


async def test_hold_follows_the_block(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    parent = await _block(client, h, src, "10.80.0.0/16")
    child = await _block(client, h, src, "10.80.4.0/22", parent_id=parent)
    on_child = await _hold(client, h, src, "10.80.4.0/24")
    on_parent = await _hold(client, h, src, "10.80.200.0/24")

    p, c = await _move_preview_commit(client, h, parent, "10.80.0.0/16", dst)
    assert p.status_code == 200, p.text
    assert c.status_code == 200, c.text

    for hold_id, block_id in ((on_child, child), (on_parent, parent)):
        row = await _row(db_session, hold_id)
        assert str(row.space_id) == dst
        assert str(row.block_id) == block_id

    # Held in the target space now ...
    r = await _try_subnet(client, h, dst, child, "10.80.4.0/24")
    assert r.status_code == 409 and "hold" in r.json()["detail"], r.text
    # ... and no longer in the source space.
    again = await _block(client, h, src, "10.80.0.0/16")
    r = await _try_subnet(client, h, src, again, "10.80.4.0/24")
    assert r.status_code == 201, r.text
    assert p.json()["active_holds_count"] == 2
    assert c.json()["holds_moved"] == 2


async def test_hold_of_a_block_that_stays_moves_with_the_child_covering_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The hold was made before the child block, so it still names the parent; and
    a hold whose block row is gone has no ``block_id`` at all. Both lie inside the
    moved CIDR, so both move and take the moved block."""
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    parent = await _block(client, h, src, "10.81.0.0/16")
    on_parent = await _hold(client, h, src, "10.81.4.0/24")
    orphan = await _hold(client, h, src, "10.81.5.0/24")
    outside = await _hold(client, h, src, "10.81.200.0/24")
    row = await _row(db_session, orphan)
    row.block_id = None
    await db_session.commit()
    child = await _block(client, h, src, "10.81.4.0/22", parent_id=parent)

    p, c = await _move_preview_commit(client, h, child, "10.81.4.0/22", dst)
    assert p.status_code == 200, p.text
    assert p.json()["active_holds_count"] == 2
    assert c.status_code == 200, c.text

    for hold_id in (on_parent, orphan):
        row = await _row(db_session, hold_id)
        assert (str(row.space_id), str(row.block_id)) == (dst, child)
    row = await _row(db_session, outside)
    assert (str(row.space_id), str(row.block_id)) == (src, parent)


async def test_released_hold_stays_as_history(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    block = await _block(client, h, src, "10.82.0.0/16")
    released = await _hold(client, h, src, "10.82.4.0/24")
    r = await client.post(f"/api/v1/ipam/holds/{released}/release", headers=h)
    assert r.status_code == 200, r.text
    # A released hold of the target space is no refusal either.
    await _block(client, h, dst, "10.83.0.0/16")
    target_released = await _hold(client, h, dst, "10.83.4.0/24")
    await client.post(f"/api/v1/ipam/holds/{target_released}/release", headers=h)

    p, c = await _move_preview_commit(client, h, block, "10.82.0.0/16", dst)
    assert p.status_code == 200, p.text
    assert p.json()["active_holds_count"] == 0
    assert c.status_code == 200, c.text
    assert str((await _row(db_session, released)).space_id) == src


async def _assert_refused(
    client: AsyncClient,
    db: AsyncSession,
    h: dict[str, str],
    block_id: str,
    network: str,
    src: str,
    dst: str,
    named: str,
) -> None:
    p, c = await _move_preview_commit(client, h, block_id, network, dst)
    assert p.status_code == 409, p.text
    assert c.status_code == 409, c.text
    assert "hold" in p.json()["detail"] and named in p.json()["detail"]
    db.expire_all()
    blk = (await db.execute(select(IPBlock).where(IPBlock.id == uuid.UUID(block_id)))).scalar_one()
    assert str(blk.space_id) == src


async def test_move_refused_when_a_target_hold_covers_a_moved_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    moved = await _block(client, h, src, "10.84.0.0/20")
    await _subnet(client, h, src, moved, "10.84.1.0/24")
    # The target block is re-parented under the moved one, its hold with it.
    await _block(client, h, dst, "10.84.0.0/22")
    await _hold(client, h, dst, "10.84.1.0/25")
    await _assert_refused(client, db_session, h, moved, "10.84.0.0/20", src, dst, "10.84.1.0/25")


async def test_move_refused_when_two_holds_would_overlap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    moved = await _block(client, h, src, "10.85.0.0/20")
    await _hold(client, h, src, "10.85.1.0/24")
    await _block(client, h, dst, "10.85.0.0/22")
    await _hold(client, h, dst, "10.85.1.128/25")
    await _assert_refused(client, db_session, h, moved, "10.85.0.0/20", src, dst, "10.85.1.128/25")


async def test_move_refused_when_a_moved_hold_covers_a_target_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    moved = await _block(client, h, src, "10.86.0.0/20")
    await _hold(client, h, src, "10.86.1.0/24")
    target = await _block(client, h, dst, "10.86.0.0/22")
    await _subnet(client, h, dst, target, "10.86.1.0/25")
    await _assert_refused(client, db_session, h, moved, "10.86.0.0/20", src, dst, "10.86.1.0/25")


async def test_hold_wider_than_the_moved_block_stays_and_is_named(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    src = await _space(db_session)
    dst = await _space(db_session)
    parent = await _block(client, h, src, "10.87.0.0/16")
    wide = await _hold(client, h, src, "10.87.0.0/20")
    child = await _block(client, h, src, "10.87.4.0/22", parent_id=parent)

    p, c = await _move_preview_commit(client, h, child, "10.87.4.0/22", dst)
    assert p.status_code == 200, p.text
    assert p.json()["active_holds_count"] == 0
    assert any("10.87.0.0/20" in w for w in p.json()["warnings"]), p.json()["warnings"]
    assert c.status_code == 200, c.text
    assert str((await _row(db_session, wide)).space_id) == src
