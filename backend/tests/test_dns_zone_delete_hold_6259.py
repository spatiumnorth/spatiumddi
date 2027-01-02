"""A write to a DNS zone that waits out its command timeout on a large
permanent address delete is answered 423 with what holds it, not the 503 of a
dependency that did not answer (#6259).
"""

# ruff: noqa: F811  (pytest fixtures imported from the sibling modules)

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dhcp.agents import _auth_agent
from app.api.v1.ipam import router
from app.main import app
from app.models.auth import User
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress
from app.services.dns import zone_delete_hold
from tests.test_dhcp_import_long_run_6152 import short_timeout_db  # noqa: F401
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401  (fixtures)
    Net,
    _superadmin_token,
    add_address,
    engine,
    make_net,
)

pytestmark = pytest.mark.asyncio


async def _zone(engine: AsyncEngine, net: Net) -> DNSZone:
    async with AsyncSession(engine, expire_on_commit=False) as db:
        zone_id = await db.scalar(
            select(DNSRecord.zone_id)
            .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
            .where(IPAddress.subnet_id == net.subnet_id, DNSRecord.record_type == "A")
            .limit(1)
        )
        zone = await db.get(DNSZone, zone_id)
        assert zone is not None
        return zone


async def _write_record(client: AsyncClient, db: AsyncSession, zone: DNSZone) -> Any:
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    await db.commit()
    return await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records",
        headers=h,
        json={"name": "byhand", "record_type": "A", "value": "10.9.9.9"},
    )


@pytest.mark.parametrize("kind", ["bulk_delete", "purge"])
async def test_a_write_waiting_on_a_large_delete_is_told_so(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    short_timeout_db: None,
    kind: str,
) -> None:
    net = await make_net(client, db_session, 108)
    ids = [await add_address(engine, net, host) for host in (20, 21)]
    zone = await _zone(engine, net)
    if kind == "purge":
        # An orphan that still has its records, as an old one can: its purge
        # retracts them, and so holds the zone.
        async with AsyncSession(engine) as db:
            await db.execute(update(IPAddress).where(IPAddress.id.in_(ids)).values(status="orphan"))
            await db.commit()
    holding, release = asyncio.Event(), asyncio.Event()
    real = router._delete_address_rows

    async def _held(db: AsyncSession, rows: list[IPAddress]) -> None:
        await real(db, rows)
        holding.set()
        await release.wait()

    monkeypatch.setattr(router, "_delete_address_rows", _held)

    async def _delete() -> None:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            user = await db.get(User, net.user_id)
            if kind == "purge":
                await router.purge_orphans(
                    net.subnet_id, router.PurgeOrphansRequest(ip_ids=ids), user, db
                )
            else:
                await router.bulk_delete_addresses(
                    router.IPAddressBulkDeleteRequest(ip_ids=ids, permanent=True), user, db, None
                )

    deleting = asyncio.create_task(_delete())
    try:
        await asyncio.wait_for(holding.wait(), 30)
        blocked = await _write_record(client, db_session, zone)
    finally:
        release.set()
        await asyncio.wait_for(deleting, 30)

    assert blocked.status_code == 423, blocked.text
    assert blocked.json()["detail"] == zone_delete_hold.DETAIL
    assert blocked.headers["Retry-After"] == zone_delete_hold.RETRY_AFTER_S
    # Nothing is left marked once the delete has committed.
    assert (await _write_record(client, db_session, zone)).status_code == 201


async def test_a_write_waiting_on_another_lock_keeps_the_old_answer(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    short_timeout_db: None,
) -> None:
    net = await make_net(client, db_session, 109)
    await add_address(engine, net, 20)
    zone = await _zone(engine, net)

    async with AsyncSession(engine) as holder:
        await holder.execute(select(DNSZone.id).where(DNSZone.id == zone.id).with_for_update())
        # A delete marks another zone meanwhile: that one is not what is waited on.
        await zone_delete_hold.mark_zones_held_by_delete(holder, [uuid.uuid4()])
        blocked = await _write_record(client, db_session, zone)
        await holder.rollback()

    assert blocked.status_code == 503, blocked.text
    assert "large delete" not in blocked.json()["detail"]


async def test_an_agent_is_answered_503_so_it_sends_the_report_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The agents' spools drop a batch on any 4xx they do not know."""

    async def _held(_exc: BaseException) -> str:
        return zone_delete_hold.DETAIL

    def _timed_out() -> None:
        raise TimeoutError

    monkeypatch.setattr(zone_delete_hold, "zone_delete_hold_detail", _held)
    monkeypatch.setitem(app.dependency_overrides, _auth_agent, _timed_out)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        r = await ac.post("/api/v1/dhcp/agents/lease-events", json={"leases": []})

    assert r.status_code == 503, r.text
    assert r.json()["detail"] == zone_delete_hold.DETAIL
    assert r.headers["Retry-After"] == zone_delete_hold.RETRY_AFTER_S
