"""What is left to see and undo while a CNAME holds an address's name (#6205).

The summary called such a subnet in sync, a record stayed in an additional zone
taken away from an address with nothing published in its own, and Sync DNS
offered an alias change towards the held name.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress
from tests.test_ipam_alias_follows_rename_6028 import ADDR, _fqdn, _leave_behind, _value
from tests.test_ipam_cname_held_name_6090 import _held, _import, _preview
from tests.test_ipam_cname_held_review_6090 import _in_zones, _put, _zone

NEW = "10.98.5.61"


async def _summary(client: AsyncClient, headers: dict[str, str], sid: str) -> dict:
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/summary", headers=headers)
    assert r.status_code == 200, r.text
    return dict(r.json())


async def _drop_host_records(db: AsyncSession, ip_id: str) -> None:
    ip = await db.get(IPAddress, uuid.UUID(ip_id), populate_existing=True)
    assert ip is not None
    ip.dns_record_id = None
    ip.reverse_zone_id = None
    await db.execute(
        delete(DNSRecord).where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.ip_alias.is_(False),
        )
    )
    await db.commit()


async def _delete_cname(db: AsyncSession, zone: DNSZone, name: str) -> None:
    await db.execute(
        delete(DNSRecord).where(
            DNSRecord.zone_id == zone.id,
            DNSRecord.name == name,
            DNSRecord.record_type == "CNAME",
        )
    )
    await db.commit()


async def _unpublished(
    client: AsyncClient, db: AsyncSession, extras: int
) -> tuple[dict[str, str], str, DNSZone, list[DNSZone], str]:
    """An address imported at a CNAME's name, then given ``extras`` more zones."""
    headers, sid, zone, _ip_id, _scope, _before = await _held(client, db)
    await _import(client, headers, sid, f"{NEW},held\n")
    listed = (await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)).json()
    ip_id = next(a["id"] for a in listed if a["address"] == NEW)
    others = [await _zone(db, zone) for _ in range(extras)]
    await _put(client, headers, ip_id, extra_zone_ids=[str(z.id) for z in others], force=True)
    assert await _in_zones(db, ip_id) == {("held", z.id) for z in others}
    return headers, sid, zone, others, ip_id


@pytest.mark.asyncio
async def test_the_summary_counts_a_held_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone_, _ip_id, _scope, _before = await _held(client, db_session)
    # The subnet's gateway has no PTR yet: publish it, so nothing else drifts.
    gateway = [m["ip_id"] for m in (await _preview(client, headers, sid))["missing"]]
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"create_for_ip_ids": gateway},
    )
    assert r.status_code == 200, r.text
    assert (await _summary(client, headers, sid))["has_drift"] is False

    await _import(client, headers, sid, f"{ADDR},held\n")

    summary = await _summary(client, headers, sid)
    assert (summary["has_drift"], summary["blocked"], summary["total"]) == (True, 1, 1), summary


@pytest.mark.asyncio
async def test_an_additional_zone_taken_away_takes_its_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, (one, two), ip_id = await _unpublished(client, db_session, 2)

    # The reason names the record that is served, with its zone.
    report = await _preview(client, headers, sid)
    (blocked,) = report["blocked"]
    assert blocked["published_name"] in {f"held.{z.name[:-1]}" for z in (one, two)}, blocked
    assert blocked["published_name"] in blocked["reason"]

    await _put(client, headers, ip_id, extra_zone_ids=[str(two.id)])
    assert await _in_zones(db_session, ip_id) == {("held", two.id)}

    await _put(client, headers, ip_id, extra_zone_ids=[])
    assert await _in_zones(db_session, ip_id) == set()
    (blocked,) = (await _preview(client, headers, sid))["blocked"]
    assert blocked["published_name"] is None and "keeps its records" not in blocked["reason"]
    row = (await client.get(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)).json()
    assert row["fqdn"] == _fqdn("held", zone)[:-1]


@pytest.mark.asyncio
@pytest.mark.parametrize("query", ["", "?permanent=true"])
async def test_deleting_it_leaves_no_record_in_an_additional_zone(
    client: AsyncClient, db_session: AsyncSession, query: str
) -> None:
    headers, _sid, _zone_, _others, ip_id = await _unpublished(client, db_session, 2)

    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}{query}", headers=headers)

    assert r.status_code == 204, r.text
    assert await _in_zones(db_session, ip_id) == set()


@pytest.mark.asyncio
async def test_no_alias_change_is_offered_towards_a_held_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, _scope, _before = await _held(client, db_session)
    await _import(client, headers, sid, f"{ADDR},held\n")
    # What an earlier release leaves: nothing published, www on a former name.
    await _drop_host_records(db_session, ip_id)
    await _leave_behind(db_session, zone, _fqdn("older", zone))

    report = await _preview(client, headers, sid)

    assert [b["ip_id"] for b in report["blocked"]] == [ip_id]
    assert [m for m in report["mismatched"] if m["record_type"] == "CNAME"] == []

    # Once the CNAME is gone the alias is offered, and applying it repairs it.
    await _delete_cname(db_session, zone, "held")
    report = await _preview(client, headers, sid)
    (alias,) = [m for m in report["mismatched"] if m["current_name"] == "www"]
    assert alias["expected_value"] == _fqdn("held", zone)
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={
            "create_for_ip_ids": [ip_id],
            "update_record_ids": [m["record_id"] for m in report["mismatched"]],
        },
    )
    assert r.status_code == 200 and r.json()["errors"] == [], r.text
    assert await _value(db_session, zone.id, "www") == _fqdn("held", zone)


@pytest.mark.asyncio
async def test_clearing_the_zone_in_bulk_or_applying_sync_leaves_none_behind(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone_, (one, two), ip_id = await _unpublished(client, db_session, 2)

    # What Sync DNS and the scheduled sync run for the address adds none back.
    await _put(client, headers, ip_id, extra_zone_ids=[str(two.id)])
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"create_for_ip_ids": [ip_id]},
    )
    assert r.status_code == 200, r.text
    assert await _in_zones(db_session, ip_id) == {("held", two.id)}

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [ip_id], "changes": {"dns_zone_id": ""}},
    )
    assert r.status_code == 200, r.text
    assert await _in_zones(db_session, ip_id) == set()


@pytest.mark.asyncio
async def test_the_reason_names_a_record_in_a_zone_the_address_no_longer_lists(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone_, (one,), ip_id = await _unpublished(client, db_session, 1)
    ip = await db_session.get(IPAddress, uuid.UUID(ip_id), populate_existing=True)
    assert ip is not None
    ip.extra_zone_ids = []  # the record left behind without this fix
    await db_session.commit()

    (blocked,) = (await _preview(client, headers, sid))["blocked"]

    assert blocked["published_name"] == f"held.{one.name[:-1]}", blocked


@pytest.mark.asyncio
async def test_the_reason_names_the_old_name_whichever_record_is_read_first(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#7540 — the query has no order; the new name in the additional zone is
    not the one that waits for the CNAME."""
    headers, sid, zone, ip_id, _scope, _before = await _held(client, db_session)
    await _import(client, headers, sid, f"{ADDR},held\n")
    other = await _zone(db_session, zone)
    await _put(client, headers, ip_id, extra_zone_ids=[str(other.id)], force=True)
    assert await _in_zones(db_session, ip_id) == {("cam-12", zone.id), ("held", other.id)}

    for name in ("cam-12", "held"):
        # A row that is taken out and put in again is read last.
        where = (DNSRecord.ip_address_id == uuid.UUID(ip_id), DNSRecord.name == name)
        table = DNSRecord.__table__
        row = dict((await db_session.execute(select(table).where(*where))).mappings().one())
        await db_session.execute(delete(DNSRecord).where(*where))
        await db_session.execute(insert(table).values(**row))
        await db_session.commit()
        (blocked,) = (await _preview(client, headers, sid))["blocked"]
        assert blocked["published_name"] == _fqdn("cam-12", zone)[:-1], name
