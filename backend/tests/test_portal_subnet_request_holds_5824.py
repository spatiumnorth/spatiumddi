"""#5824: the subnet request's preview and the size picker skip held CIDRs."""

from __future__ import annotations

import uuid

import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace
from app.models.subnet_hold import SubnetHold
from app.services.ai.operations import AllocateSubnetArgs, _preview_allocate_subnet


@pytest_asyncio.fixture
async def admin(db_session: AsyncSession) -> User:
    user = User(
        username=f"h5824-{uuid.uuid4().hex[:8]}",
        email=f"h5824-{uuid.uuid4().hex[:8]}@t.io",
        display_name="admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return user


async def _held_block(db: AsyncSession, admin: User) -> IPBlock:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    db.add(SubnetHold(space_id=space.id, block_id=block.id, network="10.0.0.0/24", reason="Falcon"))
    await db.commit()
    return block


async def test_preview_names_a_cidr_past_the_hold(db_session: AsyncSession, admin: User) -> None:
    block = await _held_block(db_session, admin)
    res = await _preview_allocate_subnet(
        db_session, admin, AllocateSubnetArgs(block_id=str(block.id), prefix_len=24)
    )
    assert res.ok, res.detail
    assert "10.0.0.0/24" not in res.preview_text
    assert "10.0.1.0/24" in res.preview_text


async def test_available_subnets_skip_the_hold(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    block = await _held_block(db_session, admin)
    headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}
    r = await client.get(
        f"/api/v1/ipam/blocks/{block.id}/available-subnets",
        params={"prefix_len": 24, "limit": 3},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    assert r.json() == ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]


async def _available(client: AsyncClient, admin: User, block: IPBlock, plen: int, limit: int = 3):
    headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}
    r = await client.get(
        f"/api/v1/ipam/blocks/{block.id}/available-subnets",
        params={"prefix_len": plen, "limit": limit},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    return r.json()


async def test_only_active_holds_in_this_space_count(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    from datetime import UTC, datetime, timedelta

    block = await _held_block(db_session, admin)
    other = IPSpace(name=f"other-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.flush()
    # Released and another space's holds never hide a candidate; an expired
    # but still active hold does (assert_not_held: it is never freed by itself).
    db_session.add_all(
        [
            SubnetHold(
                space_id=block.space_id, network="10.0.1.0/24", reason="", status="released"
            ),
            SubnetHold(space_id=other.id, network="10.0.2.0/24", reason=""),
            SubnetHold(
                space_id=block.space_id,
                network="10.0.3.0/24",
                reason="",
                expires_at=datetime.now(UTC) - timedelta(days=1),
            ),
        ]
    )
    await db_session.commit()
    assert await _available(client, admin, block, 24) == [
        "10.0.1.0/24",
        "10.0.2.0/24",
        "10.0.4.0/24",
    ]


async def test_hold_larger_than_block_and_ipv6(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    space = IPSpace(name=f"sp6-{uuid.uuid4().hex[:6]}")
    db_session.add(space)
    await db_session.flush()
    b6 = IPBlock(space_id=space.id, network="2001:db8:1::/48", name="b6")
    small = IPBlock(space_id=space.id, network="10.9.0.0/24", name="small")
    db_session.add_all([b6, small])
    db_session.add_all(
        [
            SubnetHold(space_id=space.id, network="2001:db8:1::/64", reason=""),
            SubnetHold(space_id=space.id, network="10.9.0.0/16", reason=""),
        ]
    )
    await db_session.commit()
    assert await _available(client, admin, b6, 64, 2) == [
        "2001:db8:1:1::/64",
        "2001:db8:1:2::/64",
    ]
    assert await _available(client, admin, small, 26) == []
