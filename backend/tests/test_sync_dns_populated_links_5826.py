"""#5826: Sync DNS reads an address Populate from DNS linked to an operator
record as in sync when the record is scoped to a DNS view or its AAAA is
spelled another way, and Apply writes nothing beside it."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers


async def _env(db: AsyncSession) -> dict:
    grp = DNSServerGroup(name=f"g5826-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    va = DNSView(group_id=grp.id, name="a")
    vb = DNSView(group_id=grp.id, name="b")
    zone = DNSZone(
        group_id=grp.id,
        name="example.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
    )
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db.add_all([va, vb, zone, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    block6 = IPBlock(space_id=space.id, network="2001:db8::/32", name="b6")
    db.add_all([block, block6])
    await db.commit()
    return dict(g=grp.id, va=va.id, vb=vb.id, z=zone.id, s=space.id, k=block.id, k6=block6.id)


async def _subnet(client: AsyncClient, h: dict, e: dict, block: uuid.UUID, net: str) -> str:
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=h,
        json={
            "space_id": str(e["s"]),
            "block_id": str(block),
            "network": net,
            "dns_group_id": str(e["g"]),
            "dns_zone_id": str(e["z"]),
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _linked(
    db: AsyncSession, e: dict, sid: str, addr: str, name: str, rtype: str, value: str, **kw
) -> DNSRecord:
    rec = DNSRecord(
        zone_id=e["z"],
        name=name,
        fqdn=f"{name}.example.test.",
        record_type=rtype,
        value=value,
        auto_generated=False,
        **kw,
    )
    db.add(rec)
    await db.flush()
    db.add(
        IPAddress(
            subnet_id=uuid.UUID(sid),
            address=addr,
            status="allocated",
            hostname=name,
            forward_zone_id=e["z"],
            dns_record_id=rec.id,
        )
    )
    await db.commit()
    return rec


async def _missing_fwd(client: AsyncClient, h: dict, sid: str) -> list[dict]:
    resp = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=h)
    assert resp.status_code == 200, resp.text
    return [m for m in resp.json()["missing"] if m["record_type"] in ("A", "AAAA")]


async def _forward_records(db: AsyncSession, e: dict, name: str) -> list[DNSRecord]:
    db.expire_all()
    res = await db.execute(
        select(DNSRecord).where(DNSRecord.zone_id == e["z"], DNSRecord.name == name)
    )
    return list(res.scalars().all())


@pytest.mark.asyncio
async def test_view_scoped_linked_record_is_in_sync_and_apply_leaves_views_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin_headers(db_session)
    e = await _env(db_session)
    sid = await _subnet(client, h, e, e["k"], "10.0.0.0/24")
    await _linked(db_session, e, sid, "10.0.0.10", "pv1", "A", "10.0.0.10", view_id=e["va"])
    db_session.add(
        DNSRecord(
            zone_id=e["z"],
            name="pv1",
            fqdn="pv1.example.test.",
            record_type="A",
            value="198.51.100.10",
            auto_generated=False,
            view_id=e["vb"],
        )
    )
    await db_session.commit()

    assert [m for m in await _missing_fwd(client, h, sid) if m["expected_name"] == "pv1"] == []
    resp = await client.post(f"/api/v1/ipam/subnets/{sid}/dns-sync/commit", headers=h, json={})
    assert resp.status_code == 200, resp.text
    rows = await _forward_records(db_session, e, "pv1")
    assert sorted((r.value, r.view_id) for r in rows) == sorted(
        [("10.0.0.10", e["va"]), ("198.51.100.10", e["vb"])]
    )


@pytest.mark.asyncio
async def test_aaaa_in_another_spelling_is_in_sync_and_apply_adds_no_twin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin_headers(db_session)
    e = await _env(db_session)
    sid = await _subnet(client, h, e, e["k6"], "2001:db8:0:1::/64")
    await _linked(db_session, e, sid, "2001:db8:0:1::10", "pv2", "AAAA", "2001:DB8:0:1:0:0:0:10")

    assert await _missing_fwd(client, h, sid) == []
    resp = await client.post(f"/api/v1/ipam/subnets/{sid}/dns-sync/commit", headers=h, json={})
    assert resp.status_code == 200, resp.text
    rows = await _forward_records(db_session, e, "pv2")
    assert [r.value for r in rows] == ["2001:DB8:0:1:0:0:0:10"]


@pytest.mark.asyncio
async def test_linked_record_with_a_stale_value_still_reads_as_missing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # The address was renumbered after Populate linked it: the record no longer
    # says what IPAM expects, so it must not hide the drift.
    h = await _admin_headers(db_session)
    e = await _env(db_session)
    sid = await _subnet(client, h, e, e["k"], "10.0.0.0/24")
    await _linked(db_session, e, sid, "10.0.0.11", "pv4", "A", "10.0.0.99", view_id=e["va"])

    missing = await _missing_fwd(client, h, sid)
    assert [(m["expected_name"], m["expected_value"]) for m in missing] == [("pv4", "10.0.0.11")]


@pytest.mark.asyncio
async def test_trashed_linked_record_does_not_count(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from datetime import UTC, datetime

    h = await _admin_headers(db_session)
    e = await _env(db_session)
    sid = await _subnet(client, h, e, e["k"], "10.0.0.0/24")
    rec = await _linked(db_session, e, sid, "10.0.0.12", "pv5", "A", "10.0.0.12", view_id=e["va"])
    rec.deleted_at = datetime.now(UTC)
    await db_session.commit()

    missing = await _missing_fwd(client, h, sid)
    assert [m["expected_name"] for m in missing] == ["pv5"]
