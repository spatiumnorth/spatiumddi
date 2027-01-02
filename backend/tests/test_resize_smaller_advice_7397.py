"""A resize to a smaller size names the way that keeps the content (#7397).

The refusal said to delete the subnet and recreate it, which takes its
addresses, DNS records and DHCP reservations along and leaves Restore refused.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock, IPSpace, Subnet
from tests.test_ipam_static_dhcp_1628 import _admin


async def _tree(db: AsyncSession, block: str, subnet: str) -> tuple[uuid.UUID, uuid.UUID]:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    blk = IPBlock(space_id=space.id, network=block, name="b")
    db.add(blk)
    await db.flush()
    sub = Subnet(space_id=space.id, block_id=blk.id, network=subnet, name="n")
    db.add(sub)
    await db.flush()
    ids = blk.id, sub.id
    await db.commit()
    return ids


async def _preview(client: AsyncClient, h: dict[str, str], path: str, new_cidr: str) -> str:
    r = await client.post(
        f"/api/v1/ipam/{path}/resize/preview", headers=h, json={"new_cidr": new_cidr}
    )
    assert r.status_code == 200, r.text
    (conflict,) = [c for c in r.json()["conflicts"] if c["type"] == "validation"]
    return str(conflict["detail"])


@pytest.mark.parametrize(
    ("block", "subnet", "smaller", "parts"),
    [
        ("198.51.100.0/24", "198.51.100.0/26", "198.51.100.0/27", "/27"),
        ("198.51.100.0/24", "198.51.100.0/26", "198.51.100.32/30", "/30"),
        ("2001:db8::/48", "2001:db8::/64", "2001:db8::/66", "/66"),
    ],
)
async def test_subnet_points_to_split(
    client: AsyncClient,
    db_session: AsyncSession,
    block: str,
    subnet: str,
    smaller: str,
    parts: str,
) -> None:
    _, h = await _admin(db_session)
    _, subnet_id = await _tree(db_session, block, subnet)

    detail = await _preview(client, h, f"subnets/{subnet_id}", smaller)

    assert f"Split… into {parts} parts" in detail, detail
    assert "recreate" not in detail, detail


@pytest.mark.parametrize(
    "smaller",
    # Too small for Split, and outside the subnet's range.
    ["198.51.100.0/31", "198.51.100.128/27"],
)
async def test_subnet_split_cannot_make_is_not_offered(
    client: AsyncClient, db_session: AsyncSession, smaller: str
) -> None:
    _, h = await _admin(db_session)
    _, subnet_id = await _tree(db_session, "198.51.100.0/24", "198.51.100.0/26")

    detail = await _preview(client, h, f"subnets/{subnet_id}", smaller)

    assert "Split cannot make" in detail and "DHCP reservations" in detail, detail
    assert "Split…" not in detail and "recreate" not in detail, detail


async def test_block_says_what_a_delete_takes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _admin(db_session)
    block_id, _ = await _tree(db_session, "198.51.100.0/24", "198.51.100.0/26")

    detail = await _preview(client, h, f"blocks/{block_id}", "198.51.100.0/25")

    assert "cannot be split" in detail and "takes every block and subnet" in detail, detail
    assert "recreate" not in detail, detail


async def test_the_same_size_elsewhere_gets_no_advice(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _admin(db_session)
    _, subnet_id = await _tree(db_session, "198.51.100.0/24", "198.51.100.0/26")

    detail = await _preview(client, h, f"subnets/{subnet_id}", "198.51.100.64/26")

    assert "grow-only" in detail and "Split" not in detail, detail
