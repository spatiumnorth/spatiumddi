"""A Sync DNS commit creates no record for a held-back address (#6306).

The report lists a free address that still carries a released client's MAC or
DUID under ``held_back`` (#6134), but the commit published it when the request
named it in ``create_for_ip_ids``.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.tasks.ipam_dns_sync import _plan_subnet, _sync_batch
from tests.test_ipam_alias_cname_exclusive_2080 import _setup

HELD = "10.98.5.41"
OTHER = "10.98.5.42"
MAC = "02:63:06:00:00:01"


async def _reverse_zone(db: AsyncSession, forward: DNSZone) -> DNSZone:
    zone = DNSZone(
        group_id=forward.group_id,
        name="5.98.10.in-addr.arpa.",
        zone_type="primary",
        kind="reverse",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db.add(zone)
    await db.commit()
    return zone


async def _row(
    db: AsyncSession,
    sid: str,
    zone: DNSZone,
    address: str,
    host: str,
    status: str = "available",
    mac: str | None = MAC,
) -> IPAddress:
    row = IPAddress(
        subnet_id=uuid.UUID(sid),
        address=address,
        status=status,
        hostname=host,
        mac_address=mac,
        forward_zone_id=zone.id,
    )
    db.add(row)
    await db.commit()
    return row


async def _published(db: AsyncSession) -> list[tuple[str, str]]:
    rows = (
        await db.execute(
            select(DNSRecord.record_type, DNSRecord.name)
            .where(DNSRecord.auto_generated.is_(True))
            .execution_options(populate_existing=True)
        )
    ).all()
    return sorted((str(t), str(n)) for t, n in rows)


async def _serials(db: AsyncSession, *zones: DNSZone) -> list[int]:
    out = []
    for zone in zones:
        await db.refresh(zone)
        out.append(zone.last_serial)
    return out


async def _sync_audits(db: AsyncSession) -> int:
    rows = await db.execute(select(AuditLog.id).where(AuditLog.action == "dns-sync"))
    return len(rows.all())


async def _commit_url(client: AsyncClient, headers: dict[str, str], sid: str, scope: str) -> str:
    if scope == "subnets":
        return f"/api/v1/ipam/subnets/{sid}/dns-sync/commit"
    subnet = (await client.get(f"/api/v1/ipam/subnets/{sid}", headers=headers)).json()
    owner = subnet["block_id" if scope == "blocks" else "space_id"]
    return f"/api/v1/ipam/{scope}/{owner}/dns-sync/commit"


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["subnets", "blocks", "spaces"])
async def test_a_held_back_id_is_skipped_and_the_rest_is_applied(
    client: AsyncClient, db_session: AsyncSession, scope: str
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    reverse = await _reverse_zone(db_session, zone)
    held = await _row(db_session, sid, zone, HELD, "gone")
    url = await _commit_url(client, headers, sid, scope)
    before = await _serials(db_session, zone, reverse)

    r = await client.post(url, headers=headers, json={"create_for_ip_ids": [str(held.id)]})

    assert r.status_code == 200, r.text
    assert (r.json()["created"], r.json()["updated"]) == (0, 0)
    assert len(r.json()["errors"]) == 1
    assert r.json()["errors"][0].startswith(f"{HELD}: no record created.")
    assert await _published(db_session) == []
    assert await _serials(db_session, zone, reverse) == before
    assert await _sync_audits(db_session) == 0

    other = await _row(db_session, sid, zone, OTHER, "nas", status="allocated")
    r = await client.post(
        url, headers=headers, json={"create_for_ip_ids": [str(held.id), str(other.id)]}
    )

    assert r.status_code == 200, r.text
    assert r.json()["created"] == 1
    assert len(r.json()["errors"]) == 1
    assert await _published(db_session) == [("A", "nas"), ("PTR", "42")]
    assert await _sync_audits(db_session) == 1


@pytest.mark.asyncio
async def test_an_address_freed_between_report_and_commit_is_held_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    row = await _row(db_session, sid, zone, HELD, "gone", status="allocated")
    base = f"/api/v1/ipam/subnets/{sid}/dns-sync"
    report = (await client.get(f"{base}/preview", headers=headers)).json()
    assert [m["ip_id"] for m in report["missing"]] == [str(row.id)]

    r = await client.put(
        f"/api/v1/ipam/addresses/{row.id}", headers=headers, json={"status": "available"}
    )
    assert r.status_code == 200, r.text

    r = await client.post(
        f"{base}/commit", headers=headers, json={"create_for_ip_ids": [str(row.id)]}
    )
    assert (r.json()["created"], len(r.json()["errors"])) == (0, 1), r.text
    assert await _published(db_session) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "mac"),
    [("allocated", MAC), ("reserved", MAC), ("available", None)],
)
async def test_an_address_the_report_lists_as_missing_is_still_published(
    client: AsyncClient, db_session: AsyncSession, status: str, mac: str | None
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    row = await _row(db_session, sid, zone, HELD, "prn", status=status, mac=mac)

    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"create_for_ip_ids": [str(row.id)]},
    )

    assert (r.json()["created"], r.json()["errors"]) == (1, []), r.text
    assert await _published(db_session) == [("A", "prn")]


async def _published_then_renamed(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], str, IPAddress, DNSRecord]:
    """A held-back address with an A under its old name and no PTR."""
    headers, sid, zone = await _setup(client, db)
    await _reverse_zone(db, zone)
    row = await _row(db, sid, zone, HELD, "new")
    record = DNSRecord(
        zone_id=zone.id,
        name="old",
        fqdn=f"old.{zone.name}",
        record_type="A",
        value=HELD,
        auto_generated=True,
        ip_address_id=row.id,
    )
    db.add(record)
    await db.commit()
    return headers, sid, row, record


@pytest.mark.asyncio
@pytest.mark.parametrize("named_for_create", [False, True])
async def test_updating_a_record_of_a_held_back_address_creates_no_other(
    client: AsyncClient, db_session: AsyncSession, named_for_create: bool
) -> None:
    headers, sid, row, record = await _published_then_renamed(client, db_session)
    base = f"/api/v1/ipam/subnets/{sid}/dns-sync"
    report = (await client.get(f"{base}/preview", headers=headers)).json()
    assert [m["record_id"] for m in report["mismatched"]] == [str(record.id)]
    # (The subnet's gateway row has its own missing PTR.)
    assert [m for m in report["missing"] if m["ip_address"] == HELD] == []

    r = await client.post(
        f"{base}/commit",
        headers=headers,
        json={
            "update_record_ids": [str(record.id)],
            "create_for_ip_ids": [str(row.id)] if named_for_create else [],
        },
    )

    assert (r.json()["created"], r.json()["updated"]) == (0, 1), r.text
    assert len(r.json()["errors"]) == int(named_for_create)
    assert await _published(db_session) == [("A", "new")]


@pytest.mark.asyncio
async def test_the_scheduled_sync_creates_no_record_for_a_held_back_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, sid, _, _ = await _published_then_renamed(client, db_session)
    units = await _plan_subnet(db_session, uuid.UUID(sid), delete_stale=False)
    errors: list[str] = []

    created, updated, _, _ = await _sync_batch(db_session, uuid.UUID(sid), units, errors=errors)
    await db_session.commit()

    # The one create is the gateway row's PTR (".1"); none is ".41".
    assert (created, updated, errors) == (1, 1, [])
    assert await _published(db_session) == [("A", "new"), ("PTR", "1")]


@pytest.mark.asyncio
async def test_bulk_edit_with_the_zone_it_already_has_does_not_publish_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    row = await _row(db_session, sid, zone, HELD, "gone")

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [str(row.id)], "changes": {"dns_zone_id": str(zone.id)}},
    )

    assert r.status_code == 200, r.text
    assert await _published(db_session) == []


@pytest.mark.asyncio
async def test_a_reverse_zone_the_commit_creates_takes_no_ptr_for_a_held_back_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The report lists no missing PTR where no reverse zone exists yet, and
    the sync behind a ticked record creates that zone on the way."""
    headers, sid, zone = await _setup(client, db_session)
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    assert subnet is not None
    subnet.skip_reverse_zone = False
    row = await _row(db_session, sid, zone, HELD, "new")
    record = DNSRecord(
        zone_id=zone.id,
        name="old",
        fqdn=f"old.{zone.name}",
        record_type="A",
        value=HELD,
        auto_generated=True,
        ip_address_id=row.id,
    )
    db_session.add(record)
    await db_session.commit()

    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"update_record_ids": [str(record.id)]},
    )

    assert (r.json()["updated"], r.json()["errors"]) == (1, []), r.text
    assert await _published(db_session) == [("A", "new")]
    reverse = await db_session.execute(select(DNSZone.name).where(DNSZone.kind == "reverse"))
    assert list(reverse.scalars().all()) == ["5.98.10.in-addr.arpa."]
