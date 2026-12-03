"""#5262 — Edit pool saves the pool and its members in one transaction.

The dialog used to send a request per change, so a refused member add left
the pool's fields and removed members already saved.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSPool, DNSPoolMember
from tests.test_dns_pool_update_reconcile_1974 import _records, _setup


async def _members(db: AsyncSession, pool_id: uuid.UUID) -> dict[str, DNSPoolMember]:
    db.expire_all()
    res = await db.execute(select(DNSPoolMember).where(DNSPoolMember.pool_id == pool_id))
    return {m.address: m for m in res.scalars().all()}


@pytest.mark.asyncio
async def test_refused_member_add_leaves_pool_unchanged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    before = await _members(db_session, pool_id)
    r = await client.put(
        f"/api/v1/dns/pools/{pool_id}/edit",
        headers=h,
        json={
            "pool": {"ttl": 120},
            "remove_member_ids": [str(before["192.0.2.2"].id)],
            "add_members": [{"address": "192.0.2.20"}, {"address": "192.0.2.20"}],
        },
    )
    assert r.status_code == 409, r.text
    assert "192.0.2.20" in r.json()["detail"]
    db_session.expire_all()
    assert (await db_session.get(DNSPool, pool_id)).ttl == 30
    assert sorted(await _members(db_session, pool_id)) == ["192.0.2.1", "192.0.2.2"]
    assert len(await _records(db_session, pool_id)) == 2
    audits = await db_session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "dns.pool.update")
    )
    assert audits == 0


@pytest.mark.asyncio
async def test_unknown_member_refused_nothing_saved(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    r = await client.put(
        f"/api/v1/dns/pools/{pool_id}/edit",
        headers=h,
        json={"pool": {"ttl": 120}, "remove_member_ids": [str(uuid.uuid4())]},
    )
    assert r.status_code == 404, r.text
    db_session.expire_all()
    assert (await db_session.get(DNSPool, pool_id)).ttl == 30


@pytest.mark.asyncio
async def test_clean_edit_applies_everything_and_audits_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, pool_id, _ = await _setup(db_session)
    before = await _members(db_session, pool_id)
    r = await client.put(
        f"/api/v1/dns/pools/{pool_id}/edit",
        headers=h,
        json={
            "pool": {"ttl": 120},
            "remove_member_ids": [str(before["192.0.2.2"].id)],
            "update_members": [{"id": str(before["192.0.2.1"].id), "weight": 5}],
            "add_members": [{"address": "192.0.2.20"}],
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ttl"] == 120
    assert sorted(m["address"] for m in body["members"]) == ["192.0.2.1", "192.0.2.20"]
    after = await _members(db_session, pool_id)
    assert after["192.0.2.1"].weight == 5
    # The removed member's rendered record is withdrawn, the TTL restamped.
    recs = await _records(db_session, pool_id)
    assert [(x.value, x.ttl) for x in recs] == [("192.0.2.1", 120)]
    audits = await db_session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "dns.pool.update")
    )
    assert audits == 1


@pytest.mark.asyncio
async def test_edit_requires_superadmin(client: AsyncClient, db_session: AsyncSession) -> None:
    _, pool_id, _ = await _setup(db_session)
    r = await client.put(f"/api/v1/dns/pools/{pool_id}/edit", json={"pool": {"ttl": 9}})
    assert r.status_code in (401, 403)
