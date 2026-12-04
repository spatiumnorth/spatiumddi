"""The public-facing warning names only the zone / server group the caller can read."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet

_IPAM = [
    {"action": "admin", "resource_type": "subnet"},
    {"action": "admin", "resource_type": "ip_address"},
]


async def _user(db: AsyncSession, perms: list[dict[str, Any]]) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="T",
        hashed_password=hash_password("x" * 12),
    )
    role = Role(name=f"r-{tag}", permissions=perms)
    group = Group(name=f"g-{tag}")
    group.roles = [role]
    user.groups = [group]
    db.add_all([role, group, user])
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _seed(db: AsyncSession) -> tuple[Subnet, DNSZone, DNSServerGroup]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.44.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.44.0.0/24", name="s")
    grp = DNSServerGroup(name=f"edge-grp-{uuid.uuid4().hex[:6]}", is_public_facing=True)
    db.add_all([subnet, grp])
    await db.flush()
    zone = DNSZone(group_id=grp.id, name=f"pub{uuid.uuid4().hex[:6]}.example.", zone_type="primary")
    db.add(zone)
    await db.flush()
    await db.commit()
    return subnet, zone, grp


@pytest.mark.asyncio
async def test_writer_without_dns_read_gets_nameless_warning(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, zone, grp = await _seed(db_session)
    # The writer holds no DNS permission: the zone is the subnet's own.
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    await db_session.commit()
    hdr = await _user(db_session, _IPAM)
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.5", "hostname": "h1"},
    )
    assert resp.status_code == 409, resp.text
    warns = [
        w for w in resp.json()["detail"]["warnings"] if w["type"] == "public_facing_private_ip"
    ]
    assert len(warns) == 1
    assert warns[0]["field"] == "extra_zone_ids"
    assert warns[0]["zone"] is None and warns[0]["group"] is None
    assert grp.name not in resp.text and zone.name not in resp.text
    # The confirmation path still goes through.
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.5", "hostname": "h1", "force": True},
    )
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
async def test_dns_reader_gets_full_names(client: AsyncClient, db_session: AsyncSession) -> None:
    subnet, zone, grp = await _seed(db_session)
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    await db_session.commit()
    hdr = await _user(
        db_session,
        _IPAM
        + [{"action": "read", "resource_type": "dns_zone"}]
        + [{"action": "read", "resource_type": "dns_group"}],
    )
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.6", "hostname": "h2"},
    )
    assert resp.status_code == 409, resp.text
    w = [w for w in resp.json()["detail"]["warnings"] if w["type"] == "public_facing_private_ip"][0]
    assert w["zone"] == zone.name and w["group"] == grp.name
    assert zone.name in w["message"] and grp.name in w["message"]
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.6", "hostname": "h2", "force": True},
    )
    assert resp.status_code == 201, resp.text
