"""An additional zone added while a CNAME holds the address's name (#6230).

The hold keeps the published records on the old name. It also kept a zone with
no record of the address from getting one, and Sync DNS did not offer it.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from tests.test_ipam_alias_follows_rename_6028 import ADDR
from tests.test_ipam_cname_held_name_6090 import _held, _import
from tests.test_ipam_cname_held_review_6090 import _in_zones, _zone


async def _held_in_ipam(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], str, DNSZone, str]:
    """The address is ``held`` in IPAM and still ``cam-12`` in DNS."""
    headers, sid, zone, ip_id, _scope, _before = await _held(client, db)
    await _import(client, headers, sid, f"{ADDR},held\n")
    return headers, sid, zone, ip_id


async def _add_zone(
    client: AsyncClient, headers: dict[str, str], ip_id: str, zone: DNSZone
) -> None:
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}",
        headers=headers,
        json={"extra_zone_ids": [str(zone.id)], "force": True},
    )
    assert r.status_code == 200, r.text


async def _sync(client: AsyncClient, headers: dict[str, str], sid: str) -> dict:
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    assert r.status_code == 200, r.text
    return dict(r.json())


@pytest.mark.asyncio
async def test_a_zone_added_during_the_hold_gets_the_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, zone, ip_id = await _held_in_ipam(client, db_session)
    other = await _zone(db_session, zone)

    await _add_zone(client, headers, ip_id, other)

    # The held zone keeps the old name; the new zone has nothing to keep.
    assert await _in_zones(db_session, ip_id) == {("cam-12", zone.id), ("held", other.id)}


@pytest.mark.asyncio
async def test_sync_dns_offers_and_writes_the_missing_one(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id = await _held_in_ipam(client, db_session)
    other = await _zone(db_session, zone)
    await _add_zone(client, headers, ip_id, other)
    await _drop_record(db_session, ip_id, other)

    preview = await _sync(client, headers, sid)

    offered = [
        (m["expected_name"], m["zone_id"]) for m in preview["missing"] if m["record_type"] == "A"
    ]
    assert offered == [("held", str(other.id))], preview
    await _commit(client, headers, sid, ip_id)
    assert await _in_zones(db_session, ip_id) == {("cam-12", zone.id), ("held", other.id)}


@pytest.mark.asyncio
async def test_a_cname_in_the_added_zone_is_left_alone_with_a_reason(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id = await _held_in_ipam(client, db_session)
    other = await _zone(db_session, zone)
    await _add_zone(client, headers, ip_id, other)
    await _drop_record(db_session, ip_id, other)
    db_session.add(
        DNSRecord(
            zone_id=other.id,
            name="held",
            fqdn=f"held.{other.name.rstrip('.')}",
            record_type="CNAME",
            value="elsewhere.example.",
        )
    )
    await db_session.commit()

    preview = await _sync(client, headers, sid)
    await _commit(client, headers, sid, ip_id)

    assert [m for m in preview["missing"] if m["record_type"] == "A"] == [], preview
    assert str(other.id) in {b["zone_id"] for b in preview["blocked"]}, preview
    assert await _in_zones(db_session, ip_id) == {("cam-12", zone.id)}


async def _commit(client: AsyncClient, headers: dict[str, str], sid: str, ip_id: str) -> None:
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"create_for_ip_ids": [ip_id]},
    )
    assert r.status_code == 200, r.text


async def _drop_record(db: AsyncSession, ip_id: str, zone: DNSZone) -> None:
    record = (
        await db.execute(
            select(DNSRecord).where(
                DNSRecord.ip_address_id == uuid.UUID(ip_id), DNSRecord.zone_id == zone.id
            )
        )
    ).scalar_one()
    await db.delete(record)
    await db.commit()
