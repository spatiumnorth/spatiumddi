"""Find Free and Plan allocation leave out held CIDRs (#5696, #4492).

create_subnet refuses a CIDR inside an active hold, so a dialog that offers
one leads to a 409. Both dialogs must treat a hold as occupied.
"""

from __future__ import annotations

import uuid

import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace
from app.models.subnet_hold import SubnetHold


@pytest_asyncio.fixture
async def auth_headers(db_session: AsyncSession) -> dict:
    user = User(
        username=f"fs-{uuid.uuid4().hex[:8]}",
        email=f"fs-{uuid.uuid4().hex[:8]}@t.io",
        display_name="fs admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _held_block(db: AsyncSession, status: str = "active") -> tuple[IPSpace, IPBlock]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.60.0.0/20", name="b")
    db.add(block)
    await db.flush()
    db.add(
        SubnetHold(
            space_id=space.id,
            block_id=block.id,
            network="10.60.0.0/22",
            reason="falcon",
            status=status,
        )
    )
    await db.commit()
    return space, block


async def test_find_free_skips_held_range(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    space, _ = await _held_block(db_session)
    r = await client.post(
        f"/api/v1/ipam/spaces/{space.id}/find-free",
        json={"prefix_length": 24, "count": 3},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    assert [c["cidr"] for c in r.json()["candidates"]] == [
        "10.60.4.0/24",
        "10.60.5.0/24",
        "10.60.6.0/24",
    ]


async def test_find_free_offers_released_hold(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    space, _ = await _held_block(db_session, status="released")
    r = await client.post(
        f"/api/v1/ipam/spaces/{space.id}/find-free",
        json={"prefix_length": 24, "count": 1},
        headers=auth_headers,
    )
    assert r.json()["candidates"][0]["cidr"] == "10.60.0.0/24"


async def test_plan_allocation_avoids_held_range(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    _, block = await _held_block(db_session)
    r = await client.post(
        f"/api/v1/ipam/blocks/{block.id}/plan-allocation",
        json={"items": [{"prefix_len": 28, "count": 4}]},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert [a["network"] for a in body["allocations"]] == [
        "10.60.4.0/28",
        "10.60.4.16/28",
        "10.60.4.32/28",
        "10.60.4.48/28",
    ]
    remaining = [x["network"] for x in body["remaining_free"]]
    assert all(
        not c.startswith(("10.60.0.", "10.60.1.", "10.60.2.", "10.60.3.")) for c in remaining
    )


async def test_block_free_space_leaves_out_held_range(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    """The band's free ranges are clickable into Create Subnet, so a held
    range must not be one."""
    _, block = await _held_block(db_session)
    r = await client.get(f"/api/v1/ipam/blocks/{block.id}/free-space", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [x["network"] for x in r.json()] == ["10.60.4.0/22", "10.60.8.0/21"]


async def test_block_free_space_ignores_released_hold(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    _, block = await _held_block(db_session, status="released")
    r = await client.get(f"/api/v1/ipam/blocks/{block.id}/free-space", headers=auth_headers)
    assert [x["network"] for x in r.json()] == ["10.60.0.0/20"]


async def test_hold_larger_than_block_and_other_space(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    space, block = await _held_block(db_session)
    other = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.flush()
    other_block = IPBlock(space_id=other.id, network="10.60.0.0/20", name="o")
    db_session.add(other_block)
    # A /16 hold covers the whole block in `space`, but not the same CIDR in `other`.
    db_session.add(SubnetHold(space_id=space.id, block_id=block.id, network="10.60.0.0/16"))
    await db_session.commit()
    r = await client.get(f"/api/v1/ipam/blocks/{block.id}/free-space", headers=auth_headers)
    assert r.json() == []
    r = await client.get(f"/api/v1/ipam/blocks/{other_block.id}/free-space", headers=auth_headers)
    assert [x["network"] for x in r.json()] == ["10.60.0.0/20"]
    r = await client.post(
        f"/api/v1/ipam/spaces/{space.id}/find-free",
        json={"prefix_length": 24, "count": 1},
        headers=auth_headers,
    )
    assert r.json()["candidates"] == []
