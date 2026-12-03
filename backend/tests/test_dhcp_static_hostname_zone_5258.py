"""A reservation's hostname is checked against the subnet's zone (#5258)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet


async def _setup(db: AsyncSession) -> tuple[uuid.UUID, dict[str, str]]:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    space = IPSpace(name=f"sp-{tag}", description="")
    group = DHCPServerGroup(name=f"g-{tag}")
    dgrp = DNSServerGroup(name=f"dg-{tag}")
    db.add_all([user, space, group, dgrp])
    await db.flush()
    zone = DNSZone(
        group_id=dgrp.id,
        name=f"z{tag}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns=f"ns1.z{tag}.example.",
        admin_email=f"admin.z{tag}.example.",
    )
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="root")
    db.add_all([zone, block])
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.61.0.0/24",
        name="lan",
        dns_zone_id=str(zone.id),
        dns_group_ids=[str(dgrp.id)],
        dns_inherit_settings=False,
    )
    db.add(subnet)
    db.add(DHCPServer(name=f"s-{tag}", driver="kea", host="127.0.0.1", server_group_id=group.id))
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc", address_family="ipv4")
    db.add(scope)
    await db.flush()
    await db.refresh(user, ["groups"])
    scope_id = scope.id
    token = create_access_token(str(user.id))
    await db.commit()
    return scope_id, {"Authorization": f"Bearer {token}"}


def _long_name() -> str:
    return ".".join(["a" * 60] * 4)


@pytest.mark.asyncio
async def test_create_refuses_name_the_zone_cannot_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    scope_id, headers = await _setup(db_session)
    url = f"/api/v1/dhcp/scopes/{scope_id}/statics"
    ok = await client.post(
        url,
        headers=headers,
        json={"ip_address": "10.61.0.10", "mac_address": "02:00:00:00:52:10", "hostname": "ok"},
    )
    assert ok.status_code == 201, ok.text
    bad = await client.post(
        url,
        headers=headers,
        json={
            "ip_address": "10.61.0.11",
            "mac_address": "02:00:00:00:52:11",
            "hostname": _long_name(),
        },
    )
    assert bad.status_code == 422, bad.text
    assert "253" in bad.json()["detail"]
    listed = await client.get(url, headers=headers)
    assert [s["ip_address"] for s in listed.json()] == ["10.61.0.10"]


@pytest.mark.asyncio
async def test_update_refuses_name_the_zone_cannot_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    scope_id, headers = await _setup(db_session)
    created = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=headers,
        json={"ip_address": "10.61.0.12", "mac_address": "02:00:00:00:52:12", "hostname": "ok"},
    )
    assert created.status_code == 201, created.text
    sid = created.json()["id"]
    bad = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"hostname": _long_name()}
    )
    assert bad.status_code == 422, bad.text
    assert "253" in bad.json()["detail"]
    fine = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"hostname": "renamed"}
    )
    assert fine.status_code == 200, fine.text
