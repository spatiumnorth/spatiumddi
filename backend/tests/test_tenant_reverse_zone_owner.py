"""A reverse zone stays with the subnet that owns it, whichever tenant asks.

Two tenants, one IP space each, both spaces on one DNS server group, and the
same ranges in both. Which subnet owns a reverse zone is a fact about the
install: a tenant's session filter must not make another tenant's subnet read
as deleted.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock
from tests._tenancy_helpers import Side, bearer, make_side, make_user, reset_scope, send

NET = "198.51.100.0/24"
ADDR = "198.51.100.10"


@dataclass
class World:
    a: Side
    b: Side
    group: DNSServerGroup
    admin: dict[str, str]
    blocks: dict[str, str]


async def _group(db: AsyncSession) -> tuple[DNSServerGroup, DNSZone]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(group_id=group.id, name=f"z{uuid.uuid4().hex[:6]}.test.", zone_type="primary")
    db.add(zone)
    await db.flush()
    return group, zone


@pytest.fixture
async def world(db_session: AsyncSession) -> World:
    a = await make_side(db_session, "Acme")
    b = await make_side(db_session, "Beta")
    group, zone = await _group(db_session)
    blocks = {}
    for side in (a, b):
        side.space.dns_group_ids = [str(group.id)]
        side.space.dns_zone_id = str(zone.id)
        block = IPBlock(space_id=side.space.id, network=NET, name=f"{side.tenant.name}-doc")
        db_session.add(block)
        await db_session.flush()
        blocks[side.tenant.name] = str(block.id)
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    reset_scope(db_session)
    return World(a, b, group, bearer(admin), blocks)


async def _subnet(client, db, world: World, side: Side, headers, network: str = NET) -> str:
    r = await send(
        client,
        db,
        "POST",
        "/api/v1/ipam/subnets",
        headers,
        json={
            "space_id": str(side.space.id),
            "block_id": world.blocks[side.tenant.name],
            "network": network,
            "name": f"{side.tenant.name}-{network}",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _address(client, db, subnet_id, headers, address, hostname, **extra):
    return await send(
        client,
        db,
        "POST",
        f"/api/v1/ipam/subnets/{subnet_id}/addresses",
        headers,
        json={"address": address, "hostname": hostname, **extra},
    )


async def _reverse_zones(db: AsyncSession) -> list[tuple[str, str | None]]:
    reset_scope(db)
    rows = (await db.execute(select(DNSZone).where(DNSZone.kind == "reverse"))).scalars().all()
    return sorted((z.name, str(z.linked_subnet_id) if z.linked_subnet_id else None) for z in rows)


async def _ptrs(db: AsyncSession) -> list[tuple[str, str]]:
    reset_scope(db)
    rows = (
        (await db.execute(select(DNSRecord).where(DNSRecord.record_type == "PTR"))).scalars().all()
    )
    return sorted((r.name, r.value.split(".")[0]) for r in rows)


async def test_zone_keeps_its_owner_when_both_tenants_use_the_range(
    client: AsyncClient, db_session: AsyncSession, world: World
) -> None:
    a_net = await _subnet(client, db_session, world, world.a, world.admin)
    r = await _address(client, db_session, a_net, world.a.headers, ADDR, "alpha")
    assert r.status_code == 201, r.text
    zones = await _reverse_zones(db_session)
    assert zones == [("100.51.198.in-addr.arpa.", a_net)]

    b_net = await _subnet(client, db_session, world, world.b, world.b.headers)
    assert await _reverse_zones(db_session) == zones

    # Same address: nothing about the first tenant's record, and no PTR.
    r = await _address(client, db_session, b_net, world.b.headers, ADDR, "bravo")
    assert r.status_code == 201, r.text
    assert "alpha" not in r.text
    assert await _reverse_zones(db_session) == zones
    assert ("10", "alpha") in await _ptrs(db_session)
    assert all(host != "bravo" for _, host in await _ptrs(db_session))

    # And the second tenant's delete leaves the zone and its records alone.
    r = await send(client, db_session, "DELETE", f"/api/v1/ipam/subnets/{b_net}", world.b.headers)
    assert r.status_code == 204, r.text
    assert await _reverse_zones(db_session) == zones
    assert ("10", "alpha") in await _ptrs(db_session)


async def test_delete_keeps_a_zone_another_tenants_subnet_lives_in(
    client: AsyncClient, db_session: AsyncSession, world: World
) -> None:
    low = await _subnet(client, db_session, world, world.a, world.admin, "198.51.100.0/25")
    high = await _subnet(client, db_session, world, world.b, world.admin, "198.51.100.128/25")
    r = await _address(client, db_session, high, world.b.headers, "198.51.100.130", "bravo")
    assert r.status_code == 201, r.text
    assert await _reverse_zones(db_session) == [("100.51.198.in-addr.arpa.", low)]

    r = await send(client, db_session, "DELETE", f"/api/v1/ipam/subnets/{low}", world.a.headers)
    assert r.status_code == 204, r.text
    assert await _reverse_zones(db_session) == [("100.51.198.in-addr.arpa.", high)]
    assert ("130", "bravo") in await _ptrs(db_session)


@pytest.mark.parametrize("who", ["tenant", "operator"])
async def test_ptr_warning_in_an_ownerless_zone(
    client: AsyncClient, db_session: AsyncSession, world: World, who: str
) -> None:
    """A reverse zone an operator made takes both tenants' PTRs; the warning
    names the record to a caller who may read it and to nobody else."""
    zone = DNSZone(
        group_id=world.group.id,
        name="100.51.198.in-addr.arpa.",
        zone_type="primary",
        kind="reverse",
    )
    db_session.add(zone)
    await db_session.commit()
    a_net = await _subnet(client, db_session, world, world.a, world.admin)
    b_net = await _subnet(client, db_session, world, world.b, world.admin)
    r = await _address(client, db_session, a_net, world.a.headers, ADDR, "alpha")
    assert r.status_code == 201, r.text

    headers = world.b.headers if who == "tenant" else world.admin
    r = await _address(client, db_session, b_net, headers, ADDR, "bravo")
    assert r.status_code == 409, r.text
    [warning] = [w for w in r.json()["detail"]["warnings"] if w["kind"] == "ptr_collision"]
    assert warning["ptr_name"] == "10"
    assert ("existing_value" in warning) is (who == "operator")
    assert ("existing_record_id" in warning) is (who == "operator")
    assert ("alpha" in r.text) is (who == "operator")

    # The caller's own record is still described to it.
    r = await _address(client, db_session, b_net, headers, ADDR, "bravo", force=True)
    assert r.status_code == 201, r.text


# ── A tenant user's write creates no reverse zone ────────────────────────────


@pytest.mark.parametrize("own_group", [False, True])
async def test_tenant_subnet_creates_no_reverse_zone(
    client: AsyncClient, db_session: AsyncSession, world: World, own_group: bool
) -> None:
    if own_group:
        group, zone = await _group(db_session)
        world.a.space = await db_session.merge(world.a.space)
        world.a.space.dns_group_ids = [str(group.id)]
        world.a.space.dns_zone_id = str(zone.id)
        await db_session.commit()
        reset_scope(db_session)

    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/subnets",
        world.a.headers,
        json={
            "space_id": str(world.a.space.id),
            "block_id": world.blocks["Acme"],
            "network": NET,
            "name": "tenant-made",
        },
    )
    assert r.status_code == 201, r.text
    [warning] = r.json()["warnings"]
    assert "ask an administrator" in warning
    subnet_id = r.json()["id"]
    # Nor does the catch-up on an address write.
    r = await _address(client, db_session, subnet_id, world.a.headers, ADDR, "alpha")
    assert r.status_code == 201, r.text
    assert await _reverse_zones(db_session) == []

    # An operator creates it, and the tenant's PTRs then land in it.
    r = await send(
        client,
        db_session,
        "POST",
        f"/api/v1/ipam/subnets/{subnet_id}/reverse-zones/backfill",
        world.admin,
    )
    assert r.status_code == 200, r.text
    assert await _reverse_zones(db_session) == [("100.51.198.in-addr.arpa.", subnet_id)]
    r = await _address(client, db_session, subnet_id, world.a.headers, "198.51.100.11", "alpha2")
    assert r.status_code == 201, r.text
    assert ("11", "alpha2") in await _ptrs(db_session)


async def test_tenant_uses_a_zone_that_already_covers_its_subnet(
    client: AsyncClient, db_session: AsyncSession, world: World
) -> None:
    db_session.add(
        DNSZone(
            group_id=world.group.id,
            name="100.51.198.in-addr.arpa.",
            zone_type="primary",
            kind="reverse",
        )
    )
    await db_session.commit()
    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/subnets",
        world.a.headers,
        json={
            "space_id": str(world.a.space.id),
            "block_id": world.blocks["Acme"],
            "network": NET,
            "name": "tenant-made",
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["warnings"] == []
    r2 = await _address(client, db_session, r.json()["id"], world.a.headers, ADDR, "alpha")
    assert r2.status_code == 201, r2.text
    assert ("10", "alpha") in await _ptrs(db_session)


async def test_tenant_resize_creates_no_reverse_zone(
    client: AsyncClient, db_session: AsyncSession, world: World
) -> None:
    net = await _subnet(client, db_session, world, world.a, world.admin, "198.51.100.0/25")
    block = await db_session.get(IPBlock, uuid.UUID(world.blocks["Acme"]))
    assert block is not None
    block.network = "198.51.100.0/23"
    await db_session.commit()
    before = await _reverse_zones(db_session)
    path = f"/api/v1/ipam/subnets/{net}/resize"
    body = {"new_cidr": "198.51.100.0/23"}

    r = await send(client, db_session, "POST", f"{path}/preview", world.a.headers, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["reverse_zones_will_be_created"] == []
    r = await send(client, db_session, "POST", path, world.a.headers, json=body)
    assert r.status_code == 200, r.text
    assert any("ask an administrator" in w for w in r.json()["subnet"]["warnings"])
    assert await _reverse_zones(db_session) == before
