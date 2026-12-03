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

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSPool, DNSPoolMember, DNSRecordOp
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


@pytest.mark.asyncio
async def test_refusal_after_withdraw_rolls_back_records_and_ops(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A refusal found only after the removal ran (an unknown Site on an added
    member) leaves no member gone, no record withdrawn and no op queued."""
    h, pool_id, _ = await _setup(db_session)
    before = await _members(db_session, pool_id)
    r = await client.put(
        f"/api/v1/dns/pools/{pool_id}/edit",
        headers=h,
        json={
            "pool": {"ttl": 120},
            "remove_member_ids": [str(before["192.0.2.2"].id)],
            "add_members": [{"address": "192.0.2.20", "site_id": str(uuid.uuid4())}],
        },
    )
    assert r.status_code == 404, r.text
    assert "Site" in r.json()["detail"]
    # The test client shares one session with the handler; the real get_db
    # closes it without a commit, which rolls back. Do the same here.
    await db_session.rollback()
    assert (await db_session.get(DNSPool, pool_id)).ttl == 30
    assert sorted(await _members(db_session, pool_id)) == ["192.0.2.1", "192.0.2.2"]
    assert len(await _records(db_session, pool_id)) == 2
    assert await db_session.scalar(select(func.count()).select_from(DNSRecordOp)) == 0


@pytest.mark.asyncio
async def test_edit_refused_for_non_superadmin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Same gate as PUT /pools/{id} and the member routes it replaces."""
    _, pool_id, _ = await _setup(db_session)
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="N",
        hashed_password=hash_password("x"),
        is_superadmin=False,
    )
    db_session.add(user)
    await db_session.commit()
    h = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    r = await client.put(f"/api/v1/dns/pools/{pool_id}/edit", headers=h, json={"pool": {"ttl": 9}})
    assert r.status_code == 403, r.text
    db_session.expire_all()
    assert (await db_session.get(DNSPool, pool_id)).ttl == 30


@pytest.mark.asyncio
async def test_audit_names_the_members_changed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """One audit row replaces a row per member, so it carries the addresses."""
    h, pool_id, _ = await _setup(db_session)
    before = await _members(db_session, pool_id)
    r = await client.put(
        f"/api/v1/dns/pools/{pool_id}/edit",
        headers=h,
        json={
            "remove_member_ids": [str(before["192.0.2.2"].id)],
            "update_members": [{"id": str(before["192.0.2.1"].id), "weight": 5}],
            "add_members": [{"address": "192.0.2.20"}],
        },
    )
    assert r.status_code == 200, r.text
    row = await db_session.scalar(select(AuditLog).where(AuditLog.action == "dns.pool.update"))
    assert row is not None
    assert row.new_value["members_added"] == ["192.0.2.20"]
    assert row.new_value["members_removed"] == ["192.0.2.2"]
    assert row.new_value["members_updated"] == ["192.0.2.1"]


@pytest.mark.asyncio
async def test_geo_change_with_weight_change_wakes_group(db_session: AsyncSession) -> None:
    """A weight change reconciles the pool but queues no record op, so it
    wakes nothing; a serving-scope change in the same edit still must
    (as update_member does), or agents converge only on the safety tick."""
    from app.api.v1.dns.pool_router import PoolEditWrite, edit_pool
    from app.core.agent_wake import _wake_collector, dns_group_channel

    _, pool_id, _ = await _setup(db_session)
    pool = await db_session.get(DNSPool, pool_id)
    assert pool is not None
    channel = dns_group_channel(pool.group_id)
    before = await _members(db_session, pool_id)  # expires the session
    user = await db_session.scalar(select(User).where(User.is_superadmin.is_(True)))
    body = PoolEditWrite.model_validate(
        {
            "update_members": [
                {
                    "id": str(before["192.0.2.1"].id),
                    "weight": 5,
                    "serving_cidrs": ["203.0.113.0/24"],
                }
            ]
        }
    )
    token = _wake_collector.set(set())
    try:
        await edit_pool(pool_id, body, db_session, user)
        woke = set(_wake_collector.get() or set())
    finally:
        _wake_collector.reset(token)
    assert channel in woke
