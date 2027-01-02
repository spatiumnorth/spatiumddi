"""An NS record at a wildcard owner is refused (#6098).

BIND refuses the whole zone that holds one (``invalid NS owner name
(wildcard)``), so a new server answered SERVFAIL for every name in it.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import bind_check_names_error
from app.core.security import create_access_token, hash_password
from app.drivers.dns.base import RecordData
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns.pull_from_server import _additive_import
from app.services.dns_names_report import scan_name_conformance


@pytest.mark.parametrize("owner", ["*.example.com.", "*.x.example.com."])
def test_wildcard_ns_is_refused(owner: str) -> None:
    err = bind_check_names_error("NS", owner, "ns1.example.net.", origin="example.com.")
    assert err is not None and "wildcard" in err


@pytest.mark.parametrize(
    ("rtype", "value"),
    [
        ("A", "192.0.2.1"),
        ("CNAME", "www"),
        ("DNAME", "example.net."),
        ("MX", "mail.example.net."),
        ("TXT", "x"),
    ],
)
def test_other_types_stay_allowed_at_a_wildcard(rtype: str, value: str) -> None:
    assert bind_check_names_error(rtype, "*.x.example.com.", value, origin="example.com.") is None


def test_an_edit_that_leaves_the_name_alone_is_not_judged_on_it() -> None:
    assert (
        bind_check_names_error(
            "NS", "*.x.example.com.", "ns1.example.net.", origin="example.com.", check_owner=False
        )
        is None
    )


async def _setup(db: AsyncSession) -> tuple[str, dict[str, str], DNSZone]:
    user = User(
        username=f"u{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="u",
        hashed_password=hash_password("x" * 20),
        is_superadmin=True,
    )
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add_all([user, grp])
    await db.flush()
    db.add(
        DNSServer(
            group_id=grp.id,
            driver="bind9",
            host="192.0.2.53",
            name=f"ns-{uuid.uuid4().hex[:6]}",
            is_primary=True,
        )
    )
    zone = DNSZone(
        group_id=grp.id,
        name="example.com.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.net.",
        admin_email="admin.example.com.",
    )
    db.add(zone)
    await db.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}", headers, zone


def _ns(name: str) -> dict[str, str]:
    return {"name": name, "record_type": "NS", "value": "ns1.example.net."}


@pytest.mark.parametrize("name", ["*", "*.x"])
async def test_the_record_api_refuses_it(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    base, headers, _zone = await _setup(db_session)

    resp = await client.post(f"{base}/records", headers=headers, json=_ns(name))
    assert resp.status_code == 422, resp.text
    assert "wildcard" in resp.json()["detail"]

    bulk = await client.post(
        f"{base}/records/bulk-create", headers=headers, json={"records": [_ns(name)]}
    )
    assert bulk.status_code == 422, bulk.text

    # A delegation renamed onto a wildcard is the same record.
    good = await client.post(f"{base}/records", headers=headers, json=_ns("sub"))
    assert good.status_code == 201, good.text
    renamed = await client.put(
        f"{base}/records/{good.json()['id']}", headers=headers, json={"name": name}
    )
    assert renamed.status_code == 422, renamed.text


async def test_zone_file_import_leaves_it_out(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    base, headers, _zone = await _setup(db_session)
    zone_file = (
        "$ORIGIN example.com.\n$TTL 300\n" "*.x IN NS ns1.example.net.\nwww IN A 192.0.2.1\n"
    )
    resp = await client.post(
        f"{base}/import/commit",
        headers=headers,
        json={"zone_file": zone_file, "conflict_strategy": "merge"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["created"] == 1
    assert any("wildcard" in s for s in resp.json()["skipped"])


async def test_a_stored_row_is_reported_edited_and_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    base, headers, zone = await _setup(db_session)
    rows = [
        DNSRecord(
            zone_id=zone.id,
            name=name,
            fqdn=f"{name}.example.com",
            record_type="NS",
            value="ns1.example.net.",
        )
        for name in ("*.x", "*.y")
    ]
    db_session.add_all(rows)
    await db_session.commit()
    first, second = (str(r.id) for r in rows)

    report = await scan_name_conformance(db_session)
    records = next(c for c in report["categories"] if c["category"] == "dns_record_name")
    assert records["total"] == 2

    ttl = await client.put(f"{base}/records/{first}", headers=headers, json={"ttl": 60})
    assert ttl.status_code == 200, ttl.text
    fixed = await client.put(f"{base}/records/{first}", headers=headers, json={"name": "x"})
    assert fixed.status_code == 200, fixed.text
    gone = await client.delete(f"{base}/records/{second}", headers=headers)
    assert gone.status_code == 204, gone.text


async def test_a_pull_from_the_server_leaves_it_out(db_session: AsyncSession) -> None:
    _base, _headers, zone = await _setup(db_session)
    on_wire = [
        RecordData(name="*.x", record_type="NS", value="ns1.example.net."),
        RecordData(name="sub", record_type="NS", value="ns1.example.net."),
    ]

    result = _additive_import(db_session, zone, on_wire, set(), apply=True, relative_targets=False)

    assert [r["name"] for r in result.imported_records] == ["sub"]
    assert result.skipped_unsupported == 1
