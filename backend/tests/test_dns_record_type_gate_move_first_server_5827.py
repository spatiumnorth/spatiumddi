"""#5827 — a group with no server accepts ALIAS / LUA records; the two doors
that later give them a driver (Move zone, the group's first server) must say so."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone


async def _token(db: AsyncSession) -> str:
    u = User(
        username=f"root{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="root",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return create_access_token(str(u.id))


async def _group(db: AsyncSession, driver: str | None) -> DNSServerGroup:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(g)
    await db.flush()
    if driver:
        db.add(
            DNSServer(
                group_id=g.id,
                name=f"ns-{uuid.uuid4().hex[:4]}",
                driver=driver,
                host="192.0.2.1",
                port=53,
                roles=["authoritative"],
                status="active",
            )
        )
        await db.flush()
    return g


async def _zone_with(db: AsyncSession, group: DNSServerGroup, rtype: str) -> DNSZone:
    z = DNSZone(group_id=group.id, name="l2.example.test.", zone_type="primary")
    db.add(z)
    await db.flush()
    db.add(
        DNSRecord(
            zone_id=z.id,
            name="al",
            fqdn="al.l2.example.test.",
            record_type=rtype,
            value="t.example.test.",
            ttl=300,
        )
    )
    await db.flush()
    return z


def _h(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_move_into_bind9_group_refused_for_alias(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    src = await _group(db_session, None)
    dst = await _group(db_session, "bind9")
    zone = await _zone_with(db_session, src, "ALIAS")
    base = f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move"

    prev = await client.post(
        f"{base}/preview", json={"target_group_id": str(dst.id)}, headers=_h(token)
    )
    assert prev.status_code == 200, prev.text
    assert "ALIAS" in prev.json()["record_type_refusal"]

    resp = await client.post(
        f"{base}/commit",
        json={
            "target_group_id": str(dst.id),
            "confirmation_zone_name": zone.name,
            "acknowledgements": [],
        },
        headers=_h(token),
    )
    assert resp.status_code == 422, resp.text
    assert "ALIAS" in resp.text
    await db_session.refresh(zone)
    assert zone.group_id == src.id


@pytest.mark.asyncio
async def test_move_into_powerdns_group_keeps_alias(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    src = await _group(db_session, None)
    dst = await _group(db_session, "powerdns")
    zone = await _zone_with(db_session, src, "ALIAS")
    prev = await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(dst.id)},
        headers=_h(token),
    )
    assert prev.status_code == 200, prev.text
    assert prev.json()["record_type_refusal"] is None


@pytest.mark.asyncio
async def test_first_bind9_server_refused_when_group_holds_alias(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    grp = await _group(db_session, None)
    await _zone_with(db_session, grp, "ALIAS")
    resp = await client.post(
        f"/api/v1/dns/groups/{grp.id}/servers",
        json={"name": "ns1", "driver": "bind9", "host": "ns1"},
        headers=_h(token),
    )
    assert resp.status_code == 422, resp.text
    assert "ALIAS" in resp.text

    ok = await client.post(
        f"/api/v1/dns/groups/{grp.id}/servers",
        json={"name": "ns2", "driver": "powerdns", "host": "ns2"},
        headers=_h(token),
    )
    assert ok.status_code == 201, ok.text


@pytest.mark.asyncio
async def test_agentless_target_still_only_warns(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A Windows / cloud target keeps its old behaviour: no hard refusal here."""
    token = await _token(db_session)
    src = await _group(db_session, None)
    dst = await _group(db_session, "windows_dns")
    zone = await _zone_with(db_session, src, "ALIAS")
    prev = await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(dst.id)},
        headers=_h(token),
    )
    assert prev.status_code == 200, prev.text
    assert prev.json()["record_type_refusal"] is None


@pytest.mark.asyncio
async def test_trashed_record_does_not_block(client: AsyncClient, db_session: AsyncSession) -> None:
    from datetime import UTC, datetime

    token = await _token(db_session)
    src = await _group(db_session, None)
    dst = await _group(db_session, "bind9")
    zone = await _zone_with(db_session, src, "ALIAS")
    rec = (
        await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
    ).scalar_one()
    rec.deleted_at = datetime.now(UTC)
    await db_session.flush()
    prev = await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(dst.id)},
        headers=_h(token),
    )
    assert prev.json()["record_type_refusal"] is None


@pytest.mark.asyncio
async def test_driver_change_in_place_refused_when_group_holds_alias(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    grp = await _group(db_session, "powerdns")
    await _zone_with(db_session, grp, "ALIAS")
    srv = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == grp.id))
    ).scalar_one()
    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/servers/{srv.id}",
        json={"driver": "bind9"},
        headers=_h(token),
    )
    assert resp.status_code == 422, resp.text
    assert "ALIAS" in resp.text
