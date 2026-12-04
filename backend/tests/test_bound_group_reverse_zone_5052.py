"""A subnet that keeps a stored DNS binding (``dns_group_id`` on create) while
its effective groups are empty gets the same reverse-zone resolution as any
other: PTRs in the shared zone, a preview that names it, the DDNS candidates.
"""

from __future__ import annotations

import ipaddress
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dns.sync_check import load_reverse_candidates, pick_reverse_zone
from tests.test_reverse_zone_survivor_group_space import _ptr_zones
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers, _zone_row

ZONE = "22.77.10.in-addr.arpa."


async def _env(db: AsyncSession) -> dict:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    fwd = DNSZone(
        group_id=grp.id,
        name="example.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
    )
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db.add_all([fwd, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.77.0.0/16", name="b")
    db.add(block)
    await db.commit()
    return dict(g=str(grp.id), f=str(fwd.id), s=str(space.id), k=str(block.id))


async def _group_only_subnet(
    client: AsyncClient, headers: dict[str, str], e: dict, network: str
) -> str:
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": e["s"],
            "block_id": e["k"],
            "network": network,
            "dns_group_id": e["g"],
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _add(
    client: AsyncClient, headers: dict[str, str], e: dict, subnet: str, ip: str, host: str
) -> dict:
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet}/addresses",
        headers=headers,
        json={"address": ip, "hostname": host, "status": "allocated", "dns_zone_id": e["f"]},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _preview(client: AsyncClient, headers: dict[str, str], subnet: str) -> dict:
    resp = await client.get(f"/api/v1/ipam/subnets/{subnet}/dns-sync/preview", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_group_only_second_subnet_gets_ptr_preview_and_sync(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    a = await _group_only_subnet(client, headers, e, "10.77.22.0/25")
    b = await _group_only_subnet(client, headers, e, "10.77.22.128/25")
    zone = await _zone_row(db_session, e["g"], ZONE)
    assert zone is not None and str(zone.linked_subnet_id) == a

    # Step 5: the PTR lands in the shared zone, for the unlinked subnet too.
    await _add(client, headers, e, a, "10.77.22.11", "h11")
    row = await _add(client, headers, e, b, "10.77.22.141", "h141")
    assert row["reverse_zone_id"] == str(zone.id)
    assert await _ptr_zones(db_session, "10.77.22.141") == [zone.id]

    # Step 6: a PTR lost from the zone shows up as missing, and the preview
    # names the zone.
    await db_session.execute(
        delete(DNSRecord).where(DNSRecord.record_type == "PTR", DNSRecord.name == "141")
    )
    await db_session.commit()
    pv = await _preview(client, headers, b)
    assert pv["reverse_zone_id"] == str(zone.id)
    assert pv["reverse_zone_names"] == [ZONE]
    missing = [m for m in pv["missing"] if m["record_type"] == "PTR"]
    assert [m["ip_address"] for m in missing] == ["10.77.22.141"]

    # Step 7: the zone passes to B on A's delete, and sync writes the PTR.
    assert (await client.delete(f"/api/v1/ipam/subnets/{a}", headers=headers)).status_code == 204
    pv = await _preview(client, headers, b)
    assert [m["ip_address"] for m in pv["missing"] if m["record_type"] == "PTR"] == ["10.77.22.141"]
    commit = await client.post(
        f"/api/v1/ipam/subnets/{b}/dns-sync/commit",
        headers=headers,
        json={"create_for_ip_ids": [row["id"]]},
    )
    assert commit.status_code == 200, commit.text
    assert await _ptr_zones(db_session, "10.77.22.141") == [zone.id]


@pytest.mark.asyncio
async def test_ddns_candidates_for_a_group_only_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """DDNS loads the candidates with the effective groups (empty here)."""
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    await _group_only_subnet(client, headers, e, "10.77.22.0/25")
    b = await _group_only_subnet(client, headers, e, "10.77.22.128/25")
    subnet = (
        await db_session.execute(select(Subnet).where(Subnet.id == uuid.UUID(b)))
    ).scalar_one()
    zone = await _zone_row(db_session, e["g"], ZONE)
    cands = await load_reverse_candidates(db_session, subnet, [])
    picked = pick_reverse_zone(subnet, ipaddress.ip_address("10.77.22.141"), cands)
    assert zone is not None and picked is not None and picked.id == zone.id


@pytest.mark.asyncio
async def test_unbound_subnet_still_gets_no_reverse_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """No binding at all: nothing to resolve, and no skip reason is invented."""
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={"space_id": e["s"], "block_id": e["k"], "network": "10.77.30.0/24"},
    )
    assert resp.status_code == 201, resp.text
    pv = await _preview(client, headers, resp.json()["id"])
    assert pv["reverse_zone_id"] is None
    assert pv["reverse_zone_skipped_reason"] is None


@pytest.mark.asyncio
async def test_bound_subnet_with_no_reverse_zone_says_why(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    a = await _group_only_subnet(client, headers, e, "10.77.22.0/24")
    zone = await _zone_row(db_session, e["g"], ZONE)
    assert zone is not None
    await db_session.execute(
        DNSZone.__table__.update().where(DNSZone.id == zone.id).values(kind="forward")
    )
    await db_session.commit()
    pv = await _preview(client, headers, a)
    assert pv["reverse_zone_id"] is None
    assert pv["reverse_zone_skipped_reason"]


@pytest.mark.asyncio
async def test_trash_restore_keeps_both_subnets_ptrs(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    a = await _group_only_subnet(client, headers, e, "10.77.22.0/25")
    b = await _group_only_subnet(client, headers, e, "10.77.22.128/25")
    await _add(client, headers, e, b, "10.77.22.141", "h141")
    assert (await client.delete(f"/api/v1/ipam/subnets/{a}", headers=headers)).status_code == 204
    restored = await client.post(f"/api/v1/admin/trash/subnet/{a}/restore", headers=headers)
    assert restored.status_code == 200, restored.text

    zone = await _zone_row(db_session, e["g"], ZONE)
    assert zone is not None and zone.deleted_at is None
    await _add(client, headers, e, a, "10.77.22.12", "h12")
    await _add(client, headers, e, b, "10.77.22.142", "h142")
    for ip in ("10.77.22.141", "10.77.22.12", "10.77.22.142"):
        assert await _ptr_zones(db_session, ip) == [zone.id], ip
    for sub in (a, b):
        pv = await _preview(client, headers, sub)
        assert pv["reverse_zone_id"] == str(zone.id)
        assert not [m for m in pv["missing"] if m["record_type"] == "PTR"]


@pytest.mark.asyncio
async def test_ddns_entry_point_writes_ptr_for_a_group_only_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The real DDNS entry point (not just the candidate loader) puts the
    lease's PTR in the shared zone."""
    from app.models.ipam import IPAddress
    from app.services.dns.ddns import apply_ddns_for_lease

    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    await _group_only_subnet(client, headers, e, "10.77.22.0/25")
    b = await _group_only_subnet(client, headers, e, "10.77.22.128/25")
    subnet = (
        await db_session.execute(select(Subnet).where(Subnet.id == uuid.UUID(b)))
    ).scalar_one()
    subnet.ddns_enabled = True
    subnet.ddns_inherit_settings = False
    subnet.ddns_hostname_policy = "client_or_generated"
    subnet.ddns_domain_override = "example.test"
    row = IPAddress(
        subnet_id=subnet.id, address="10.77.22.150", status="dhcp", auto_from_lease=True
    )
    db_session.add(row)
    await db_session.flush()
    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="lease150"
    )
    await db_session.commit()
    zone = await _zone_row(db_session, e["g"], ZONE)
    assert zone is not None
    assert await _ptr_zones(db_session, "10.77.22.150") == [zone.id]


@pytest.mark.asyncio
async def test_stale_stored_group_does_not_widen_effective_groups(db_session: AsyncSession) -> None:
    """A subnet whose effective groups are non-empty keeps searching only
    those: a stale stored binding to another group adds no reverse zone."""
    g_old = DNSServerGroup(name=f"old-{uuid.uuid4().hex[:6]}")
    g_new = DNSServerGroup(name=f"new-{uuid.uuid4().hex[:6]}")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db_session.add_all([g_old, g_new, space])
    await db_session.flush()
    block = IPBlock(
        space_id=space.id,
        network="10.77.0.0/16",
        name="b",
        dns_group_ids=[str(g_new.id)],
        dns_inherit_settings=False,
    )
    db_session.add(block)
    await db_session.flush()
    other = Subnet(space_id=space.id, block_id=block.id, network="10.77.22.0/25", name="o")
    mine = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.77.22.128/25",
        name="m",
        dns_group_ids=[str(g_old.id)],
        dns_inherit_settings=True,
    )
    db_session.add_all([other, mine])
    await db_session.flush()
    db_session.add(
        DNSZone(
            group_id=g_old.id,
            name=ZONE,
            zone_type="primary",
            kind="reverse",
            primary_ns="ns1.example.test.",
            admin_email="admin.example.test.",
            linked_subnet_id=other.id,
        )
    )
    await db_session.commit()
    cands = await load_reverse_candidates(db_session, mine, [str(g_new.id)])
    assert pick_reverse_zone(mine, ipaddress.ip_address("10.77.22.141"), cands) is None


@pytest.mark.asyncio
async def test_trash_restore_ptrs_of_addresses_from_before_the_delete(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A's own addresses, written before it was deleted, still have their PTRs
    after the restore (or the preview lists them missing, never silently)."""
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    a = await _group_only_subnet(client, headers, e, "10.77.22.0/25")
    await _group_only_subnet(client, headers, e, "10.77.22.128/25")
    await _add(client, headers, e, a, "10.77.22.11", "h11")
    assert (await client.delete(f"/api/v1/ipam/subnets/{a}", headers=headers)).status_code == 204
    restored = await client.post(f"/api/v1/admin/trash/subnet/{a}/restore", headers=headers)
    assert restored.status_code == 200, restored.text
    zone = await _zone_row(db_session, e["g"], ZONE)
    assert zone is not None
    ptrs = await _ptr_zones(db_session, "10.77.22.11")
    if ptrs:
        assert ptrs == [zone.id]
    else:
        pv = await _preview(client, headers, a)
        assert pv["reverse_zone_id"] == str(zone.id)
        assert [m["ip_address"] for m in pv["missing"] if m["record_type"] == "PTR"] == [
            "10.77.22.11"
        ]
