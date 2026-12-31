"""#6797 — an MX / SRV record saved with its numbers inside the value.

The export wrote the priority and then the value, so the number stood there
twice and nothing could read the file; several drivers sent it that way too.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns._cloud_base import compose_structured_rdata
from app.drivers.dns.base import RecordData
from app.drivers.dns.windows import _format_rdata
from app.models.dns import DNSRecord, DNSZone
from app.services.ai.operations import CreateDNSRecordArgs
from app.services.dns.pull_from_server import _key
from app.services.dns.record_ops import record_op_payload
from app.services.dns.rrset import _fold, _member
from app.services.dns_import.canonical import ImportedRecord, ImportedZone
from app.services.dns_import.commit import _build_records_for_zone
from app.services.dns_io import parse_zone_file
from tests.test_dns_import_export import _admin_auth, _make_zone


def _fields(row: dict) -> tuple:
    return (row["value"], row["priority"], row["weight"], row["port"])


async def _setup(db: AsyncSession) -> tuple[str, DNSZone, dict[str, str]]:
    headers = await _admin_auth(db)
    group, zone = await _make_zone(db)
    return f"/api/v1/dns/groups/{group.id}/zones/{zone.id}", zone, headers


@pytest.mark.parametrize(
    ("sent", "stored"),
    [
        (
            {"record_type": "MX", "value": "10 mail.example.com.", "priority": 10},
            ("mail.example.com.", 10, None, None),
        ),
        # The number in the value wins: it is what BIND9 serves.
        (
            {"record_type": "MX", "value": "30 mail.example.com.", "priority": 5},
            ("mail.example.com.", 30, None, None),
        ),
        ({"record_type": "MX", "value": "0 ."}, (".", 0, None, None)),
        (
            {
                "record_type": "SRV",
                "value": "10 5 5060 sip.example.com.",
                "priority": 1,
                "weight": 1,
                "port": 1,
            },
            ("sip.example.com.", 10, 5, 5060),
        ),
        (
            {"record_type": "SRV", "value": "10 5 5060 sip.example.com."},
            ("sip.example.com.", 10, 5, 5060),
        ),
    ],
)
@pytest.mark.asyncio
async def test_create_moves_the_numbers_to_their_fields(
    client: AsyncClient, db_session: AsyncSession, sent: dict, stored: tuple
) -> None:
    base, _, headers = await _setup(db_session)
    made = await client.post(f"{base}/records", json={"name": "@", **sent}, headers=headers)
    assert made.status_code == 201, made.text
    assert _fields(made.json()) == stored


@pytest.mark.asyncio
async def test_edit_and_bulk_create(client: AsyncClient, db_session: AsyncSession) -> None:
    base, _, headers = await _setup(db_session)
    made = await client.post(
        f"{base}/records",
        json={"name": "@", "record_type": "MX", "value": "mail.example.com."},
        headers=headers,
    )
    rid = made.json()["id"]
    edited = await client.put(
        f"{base}/records/{rid}",
        json={"value": "20 mail.example.com.", "priority": 10},
        headers=headers,
    )
    assert edited.status_code == 200, edited.text
    assert _fields(edited.json()) == ("mail.example.com.", 20, None, None)

    # The same record typed the other way is not stored a second time.
    bulk = await client.post(
        f"{base}/records/bulk-create",
        json={"records": [{"name": "@", "record_type": "MX", "value": "20 mail.example.com."}]},
        headers=headers,
    )
    assert bulk.status_code in (200, 201), bulk.text
    assert bulk.json()["created"] == 0


async def _old_row(db: AsyncSession, zone: DNSZone) -> DNSRecord:
    row = DNSRecord(
        zone_id=zone.id,
        name="@",
        fqdn="example.com.",
        record_type="MX",
        value="30 mail.example.com.",
        priority=5,
    )
    db.add(row)
    await db.commit()
    return row


@pytest.mark.asyncio
async def test_a_row_stored_before_exports_once_and_reimports_as_no_change(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    base, zone, headers = await _setup(db_session)
    await _old_row(db_session, zone)

    text = (await client.get(f"{base}/export", headers=headers)).text
    assert "MX\t30 mail.example.com." in text
    assert [(r.value, r.priority) for r in parse_zone_file(text, "example.com.").records] == [
        ("mail.example.com.", 30)
    ]
    preview = await client.post(
        f"{base}/import/preview",
        json={"zone_file": text, "zone_name": "example.com.", "conflict_strategy": "replace"},
        headers=headers,
    )
    assert preview.status_code == 200, preview.text
    assert [preview.json()[k] for k in ("to_create", "to_update", "to_delete")] == [[], [], []]

    sheet = await client.get(f"{base}/export?format=csv", headers=headers)
    assert sheet.status_code == 200, sheet.text
    plan = await client.post(
        f"{base}/import/spreadsheet/preview",
        files={"file": ("zone.csv", sheet.content, "text/csv")},
        data={"mode": "merge"},
        headers=headers,
    )
    assert plan.status_code == 200, plan.text
    assert [plan.json()[k] for k in ("to_create", "to_update", "errors")] == [[], [], []]


@pytest.mark.asyncio
async def test_a_priority_edit_of_a_row_stored_before_takes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    base, zone, headers = await _setup(db_session)
    rid = str((await _old_row(db_session, zone)).id)
    # The dialog sends the value back unchanged beside the new number.
    edited = await client.put(
        f"{base}/records/{rid}",
        json={"value": "30 mail.example.com.", "priority": 20},
        headers=headers,
    )
    assert edited.status_code == 200, edited.text
    db_session.expire_all()
    row = (await db_session.execute(select(DNSRecord).where(DNSRecord.id == rid))).scalar_one()
    assert (row.value, row.priority) == ("mail.example.com.", 20)


@pytest.mark.asyncio
async def test_drivers_ops_and_sync_see_one_set_of_numbers(db_session: AsyncSession) -> None:
    _, zone, _ = await _setup(db_session)
    row = await _old_row(db_session, zone)

    data = RecordData(name="@", record_type="MX", value=row.value, priority=row.priority)
    assert compose_structured_rdata(data) == "30 mail.example.com."
    assert _format_rdata(data) == "30 mail.example.com."

    payload = record_op_payload(row)
    assert (payload["value"], payload["priority"]) == ("mail.example.com.", 30)
    # An op for the record folds onto its own row, not beside it.
    members = [_member("MX", row.value, None, row)]
    assert len(_fold("update", payload, members)) == 1

    wire = RecordData(name="@", record_type="MX", value="mail.example.com.", priority=30)
    assert _key(row, zone.name, relative_targets=True) == _key(
        wire, zone.name, relative_targets=True
    )


def test_copilot() -> None:
    args = CreateDNSRecordArgs(zone_id="x", name="@", record_type="MX", value="0 mail.example.com.")
    assert (args.value, args.priority) == ("mail.example.com.", 0)


@pytest.mark.asyncio
async def test_a_server_import_stores_the_same_form(db_session: AsyncSession) -> None:
    _, zone, _ = await _setup(db_session)
    parsed = ImportedZone(
        name=zone.name,
        zone_type="primary",
        kind="forward",
        soa=None,
        records=[
            ImportedRecord(name="@", record_type="MX", value="30 mail.example.net.", priority=5),
            ImportedRecord(name="shop", record_type="CNAME", value="münchen.example."),
        ],
    )
    rows, skipped = await _build_records_for_zone(
        db_session,
        zone_id=zone.id,
        zone_fqdn=zone.name,
        parsed=parsed,
        source="bind9",
        now=datetime.now(UTC),
    )
    assert skipped == []
    assert [(r.value, r.priority) for r in rows] == [
        ("mail.example.net.", 30),
        ("xn--mnchen-3ya.example.", None),
    ]
