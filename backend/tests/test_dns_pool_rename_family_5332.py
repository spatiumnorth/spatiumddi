"""#5332 — a pool record-name rename moves its records; #5333 — a member address
must match the pool record type."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import (
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSRecordOp,
    DNSServer,
    DNSServerGroup,
    DNSZone,
)


async def _setup(db: AsyncSession) -> tuple[dict, uuid.UUID, uuid.UUID]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    server = DNSServer(
        group_id=grp.id, name="ns1", driver="bind9", host="10.0.0.1", is_primary=True
    )
    zone = DNSZone(
        group_id=grp.id,
        name="example.com.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.com.",
        admin_email="admin.example.com.",
    )
    db.add_all([server, zone])
    await db.flush()
    pool = DNSPool(
        group_id=grp.id,
        zone_id=zone.id,
        name="web",
        record_name="www",
        record_type="A",
        ttl=30,
        enabled=True,
    )
    db.add(pool)
    await db.flush()
    for addr in ("192.0.2.1", "192.0.2.2"):
        m = DNSPoolMember(pool_id=pool.id, address=addr, enabled=True, last_check_state="healthy")
        db.add(m)
        await db.flush()
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name="www",
                fqdn="www.example.com.",
                record_type="A",
                value=addr,
                ttl=30,
                pool_member_id=m.id,
            )
        )
    await db.commit()
    h = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return h, pool.id, server.id


async def _records(db: AsyncSession, pool_id: uuid.UUID) -> list[DNSRecord]:
    db.expire_all()
    res = await db.execute(
        select(DNSRecord)
        .join(DNSPoolMember, DNSRecord.pool_member_id == DNSPoolMember.id)
        .where(DNSPoolMember.pool_id == pool_id)
    )
    return list(res.scalars().all())


async def _ops(db: AsyncSession, server_id: uuid.UUID) -> list[DNSRecordOp]:
    res = await db.execute(select(DNSRecordOp).where(DNSRecordOp.server_id == server_id))
    return list(res.scalars().all())


@pytest.mark.asyncio
async def test_rename_moves_records(client: AsyncClient, db_session: AsyncSession) -> None:
    h, pool_id, server_id = await _setup(db_session)
    r = await client.put(f"/api/v1/dns/pools/{pool_id}", headers=h, json={"record_name": "api"})
    assert r.status_code == 200, r.text
    assert r.json()["record_name"] == "api"
    recs = await _records(db_session, pool_id)
    assert {(x.name, x.fqdn) for x in recs} == {("api", "api.example.com.")}
    ops = await _ops(db_session, server_id)
    assert sorted((o.op, o.record["name"]) for o in ops) == [
        ("create", "api"),
        ("create", "api"),
        ("delete", "www"),
        ("delete", "www"),
    ]
    audit = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == "dns.pool.update")))
        .scalars()
        .one()
    )
    assert audit.old_value == {"record_name": "www"}
    assert audit.new_value == {"record_name": "api"}


@pytest.mark.asyncio
async def test_rename_validates_and_refuses_collisions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    pool = await db_session.get(DNSPool, pool_id)
    other = DNSPool(group_id=pool.group_id, zone_id=pool.zone_id, name="other", record_name="taken")
    db_session.add(other)
    db_session.add(
        DNSRecord(
            zone_id=pool.zone_id,
            name="alias",
            fqdn="alias.example.com.",
            record_type="CNAME",
            value="x.example.net.",
            ttl=300,
        )
    )
    await db_session.commit()
    url = f"/api/v1/dns/pools/{pool_id}"
    assert (await client.put(url, headers=h, json={"record_name": "taken"})).status_code == 409
    assert (await client.put(url, headers=h, json={"record_name": "alias"})).status_code == 409
    assert (await client.put(url, headers=h, json={"record_name": "bad name!"})).status_code == 422
    assert (await client.put(url, headers=h, json={"record_name": None})).status_code == 422
    # the same name again is no change and no collision with itself
    assert (await client.put(url, headers=h, json={"record_name": "www"})).status_code == 200
    db_session.expire_all()
    assert (await db_session.get(DNSPool, pool_id)).record_name == "www"


@pytest.mark.asyncio
async def test_member_family_must_match_record_type(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    r = await client.post(
        f"/api/v1/dns/pools/{pool_id}/members", headers=h, json={"address": "2001:db8::5"}
    )
    assert r.status_code == 422, r.text
    assert "IPv6" in r.text and "A" in r.text
    r = await client.post(
        f"/api/v1/dns/pools/{pool_id}/members", headers=h, json={"address": "192.0.2.9"}
    )
    assert r.status_code == 201, r.text
    mid = r.json()["id"]
    r = await client.put(
        f"/api/v1/dns/pool-members/{mid}", headers=h, json={"address": "2001:db8::6"}
    )
    assert r.status_code == 422, r.text
    r = await client.put(
        f"/api/v1/dns/pool-members/{mid}", headers=h, json={"address": "192.0.2.10"}
    )
    assert r.status_code == 200, r.text
    assert r.json()["family_mismatch"] is False


@pytest.mark.asyncio
async def test_create_refuses_wrong_family_member(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    pool = await db_session.get(DNSPool, pool_id)
    url = f"/api/v1/dns/groups/{pool.group_id}/zones/{pool.zone_id}/pools"
    body = {
        "name": "v6",
        "record_name": "v6",
        "record_type": "AAAA",
        "hc_type": "none",
        "members": [{"address": "192.0.2.1"}],
    }
    r = await client.post(url, headers=h, json=body)
    assert r.status_code == 422, r.text
    assert "AAAA" in r.text and "IPv4" in r.text
    body["members"] = [{"address": "2001:db8::1"}]
    assert (await client.post(url, headers=h, json=body)).status_code == 201


@pytest.mark.asyncio
async def test_existing_wrong_family_row_still_readable_and_flagged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    bad = DNSPoolMember(pool_id=pool_id, address="2001:db8::7", enabled=True)
    db_session.add(bad)
    await db_session.commit()
    r = await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)
    assert r.status_code == 200, r.text
    flags = {m["address"]: m["family_mismatch"] for m in r.json()["members"]}
    assert flags == {"192.0.2.1": False, "192.0.2.2": False, "2001:db8::7": True}
    # an unrelated edit of the bad row is not refused
    r = await client.put(f"/api/v1/dns/pool-members/{bad.id}", headers=h, json={"enabled": False})
    assert r.status_code == 200, r.text
    assert r.json()["family_mismatch"] is True
