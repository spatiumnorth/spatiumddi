"""Split / Merge previews name the Wake-on-LAN schedules they re-point (#5615)."""

from __future__ import annotations

import uuid

import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.wol_schedule import WolSchedule


@pytest_asyncio.fixture
async def auth_headers(db_session: AsyncSession) -> dict:
    user = User(
        username=f"wolnm-{uuid.uuid4().hex[:8]}",
        email=f"wolnm-{uuid.uuid4().hex[:8]}@t.io",
        display_name="wol names admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _subnets(db: AsyncSession, *cidrs: str) -> list[Subnet]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    await db.flush()
    out = [
        Subnet(space_id=space.id, block_id=block.id, network=c, name="s", total_ips=254)
        for c in cidrs
    ]
    db.add_all(out)
    await db.commit()
    return out


def _schedule(name: str, subnet: Subnet) -> WolSchedule:
    return WolSchedule(
        name=name, enabled=False, target_selector={"mode": "subnet", "subnet_ids": [str(subnet.id)]}
    )


async def test_split_preview_names_the_schedules(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    (parent,) = await _subnets(db_session, "10.0.0.0/24")
    db_session.add(_schedule("Lab morning wake", parent))
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/subnets/{parent.id}/split/preview",
        json={"new_prefix_length": 25},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    line = next(w for w in r.json()["warnings"] if "Wake-on-LAN" in w)
    assert '"Lab morning wake"' in line


async def test_merge_preview_names_the_schedules(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    a, b = await _subnets(db_session, "10.0.0.0/25", "10.0.0.128/25")
    db_session.add(_schedule("Classroom wake", b))
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/subnets/{a.id}/merge/preview",
        json={"sibling_subnet_ids": [str(b.id)]},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    line = next(w for w in r.json()["warnings"] if "Wake-on-LAN" in w)
    assert '"Classroom wake"' in line
