"""Logs -> DHCP Activity export (#4171), following the DNS query log export.

The export selects exactly the rows the paged read selects, streams them as
CSV or JSON Lines, caps them, quotes spreadsheet formula characters, is gated
like the activity log read, and leaves an audit row naming the filter used.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.logs import router as logs_router
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.logs import DHCPLogEntry

pytestmark = pytest.mark.asyncio

_NOW = datetime.now(UTC)
_URL = "/api/v1/logs/dhcp-activity/export"


def _tag() -> str:
    return uuid.uuid4().hex[:6]


async def _user(db: AsyncSession, permissions: list[dict] | None) -> str:
    u = User(
        username=f"u-{_tag()}",
        email=f"{_tag()}@example.test",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=permissions is None,
    )
    db.add(u)
    await db.flush()
    if permissions is not None:
        role = Role(name=f"r-{_tag()}", description="", permissions=permissions)
        db.add(role)
        await db.flush()
        grp = Group(name=f"g-{_tag()}", description="")
        grp.roles = [role]
        grp.users = [u]
        db.add(grp)
        await db.flush()
    return create_access_token(str(u.id))


def _h(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _estate(db: AsyncSession) -> dict:
    g = DHCPServerGroup(name=f"grp-{_tag()}")
    db.add(g)
    await db.flush()
    srv = DHCPServer(server_group_id=g.id, name=f"kea-{_tag()}", driver="kea", host="192.0.2.1")
    other = DHCPServer(server_group_id=g.id, name=f"kea2-{_tag()}", driver="kea", host="192.0.2.2")
    db.add_all([srv, other])
    await db.flush()
    rows = [
        ("INFO", "DHCP4_LEASE_ALLOC", "aa:bb:cc:00:00:01", "192.0.2.10", "lease allocated"),
        ("WARN", "DHCP4_PACKET_DROP", "aa:bb:cc:00:00:02", "192.0.2.11", "packet dropped"),
        ("ERROR", "DHCP4_LEASE_ALLOC_FAIL", "aa:bb:cc:00:00:03", "192.0.2.12", "no free lease"),
        ("INFO", "DHCP4_LEASE_ALLOC", "aa:bb:cc:00:00:01", "192.0.2.10", "=HYPERLINK(1) lease"),
    ]
    for i, (sev, code, mac, ip, raw) in enumerate(rows):
        db.add(
            DHCPLogEntry(
                server_id=srv.id,
                ts=_NOW - timedelta(minutes=10 - i),
                severity=sev,
                code=code,
                mac_address=mac,
                ip_address=ip,
                transaction_id=f"0x{i:08x}",
                raw=raw,
            )
        )
    db.add(DHCPLogEntry(server_id=other.id, ts=_NOW, severity="INFO", raw="elsewhere"))
    await db.commit()
    return {"g": g, "srv": srv, "other": other}


def _csv_rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


async def test_csv_export_matches_filter_and_columns(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()

    r = await client.get(
        f"{_URL}.csv",
        params={"server_id": str(e["srv"].id), "severity": "warn", "code": "dhcp4_packet_drop"},
        headers=_h(token),
    )
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["x-export-truncated"] == "false"
    assert r.headers["x-export-rows"] == "1"
    disp = r.headers["content-disposition"]
    assert f"dhcp-activity-{e['srv'].name}-" in disp and ".csv" in disp
    rows = _csv_rows(r.text)
    assert len(rows) == 1
    row = rows[0]
    assert list(row) == list(logs_router.DHCP_EXPORT_COLUMNS)
    assert row["server"] == e["srv"].name
    assert row["severity"] == "WARN" and row["code"] == "DHCP4_PACKET_DROP"
    assert row["mac_address"] == "aa:bb:cc:00:00:02" and row["ip_address"] == "192.0.2.11"
    assert row["ts"].endswith("Z") and row["raw"] == "packet dropped"


async def test_export_equals_paged_read_for_same_filter(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()

    paged = await client.post(
        "/api/v1/logs/dhcp-activity",
        json={"server_id": str(e["srv"].id), "mac_address": "aa:bb:cc:00:00:01"},
        headers=_h(token),
    )
    exp = await client.get(
        f"{_URL}.csv",
        params={"server_id": str(e["srv"].id), "mac_address": "aa:bb:cc:00:00:01"},
        headers=_h(token),
    )
    assert [ev["raw"] for ev in paged.json()["events"]] == [
        x["raw"].removeprefix("'") for x in _csv_rows(exp.text)
    ]
    assert len(paged.json()["events"]) == 2


async def test_csv_neutralises_formula_cells(client: AsyncClient, db_session: AsyncSession) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()
    db_session.add(
        DHCPLogEntry(server_id=e["srv"].id, ts=_NOW, severity="INFO", code="+SUM", raw="@cmd -x")
    )
    await db_session.commit()

    r = await client.get(
        f"{_URL}.csv", params={"server_id": str(e["srv"].id), "q": "HYPERLINK"}, headers=_h(token)
    )
    rows = _csv_rows(r.text)
    assert len(rows) == 1
    assert rows[0]["raw"] == "'=HYPERLINK(1) lease"

    r = await client.get(
        f"{_URL}.csv", params={"server_id": str(e["srv"].id), "code": "+SUM"}, headers=_h(token)
    )
    rows = _csv_rows(r.text)
    assert rows[0]["code"] == "'+SUM" and rows[0]["raw"] == "'@cmd -x"
    assert not any(c.startswith(("=", "+", "-", "@")) for row in rows for c in row.values())


async def test_jsonl_export_is_one_object_per_line(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()

    r = await client.get(
        f"{_URL}.jsonl",
        params={"group_id": str(e["g"].id), "severity": "ERROR"},
        headers=_h(token),
    )
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/x-ndjson")
    assert f"dhcp-activity-{e['g'].name}-" in r.headers["content-disposition"]
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert len(lines) == 1
    assert lines[0]["code"] == "DHCP4_LEASE_ALLOC_FAIL"
    assert set(lines[0]) == set(logs_router.DHCP_EXPORT_COLUMNS)


async def test_cap_truncates_and_streams_in_batches(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()
    monkeypatch.setattr(logs_router, "EXPORT_ROW_CAP", 2)

    r = await client.get(f"{_URL}.csv", params={"server_id": str(e["srv"].id)}, headers=_h(token))
    assert r.status_code == 200
    assert r.headers["x-export-truncated"] == "true"
    assert r.headers["x-export-row-cap"] == "2"
    got = _csv_rows(r.text)
    assert len(got) == 2
    # Newest rows win, so the cap drops the oldest.
    assert got[0]["raw"] == "'=HYPERLINK(1) lease"
    audit = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == "export")))
        .scalars()
        .all()
    )
    assert audit[-1].new_value["truncated"] is True


async def test_export_is_streamed_not_buffered(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rows come through the server-side-cursor helper, not a list read."""
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()
    called: list[int] = []
    real = logs_router.stream_dhcp_activity

    def spy(*a, **kw):  # type: ignore[no-untyped-def]
        called.append(kw["limit"])
        return real(*a, **kw)

    monkeypatch.setattr(logs_router, "stream_dhcp_activity", spy)
    r = await client.get(f"{_URL}.jsonl", params={"server_id": str(e["srv"].id)}, headers=_h(token))
    assert r.status_code == 200 and len(r.text.splitlines()) == 4
    assert called == [logs_router.EXPORT_ROW_CAP]


async def test_export_writes_audit_row_with_filter(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, None)
    await db_session.commit()

    r = await client.get(
        f"{_URL}.jsonl",
        params={"server_id": str(e["srv"].id), "severity": "INFO", "q": "lease"},
        headers=_h(token),
    )
    assert r.status_code == 200
    row = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "export", AuditLog.resource_type == "dhcp_activity_log"
            )
        )
    ).scalar_one()
    assert row.resource_id == str(e["srv"].id)
    assert row.new_value["filter"] == {"severity": "INFO", "q": "lease"}
    assert row.new_value["format"] == "jsonl" and row.new_value["rows"] == 2


async def test_export_refused_without_read_on_server(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    token = await _user(db_session, [{"action": "read", "resource_type": "subnet"}])
    await db_session.commit()

    for fmt in ("csv", "jsonl"):
        r = await client.get(
            f"{_URL}.{fmt}", params={"server_id": str(e["srv"].id)}, headers=_h(token)
        )
        assert r.status_code == 403
    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.resource_type == "dhcp_activity_log")
            )
        )
        .scalars()
        .all()
    )
    assert audit == []


async def test_scoped_grant_only_exports_its_server(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    token = await _user(
        db_session,
        [{"action": "read", "resource_type": "server", "resource_id": str(e["srv"].id)}],
    )
    await db_session.commit()

    r = await client.get(f"{_URL}.jsonl", headers=_h(token))
    assert r.status_code == 200, r.text
    raws = {json.loads(x)["raw"] for x in r.text.splitlines()}
    assert "elsewhere" not in raws and "packet dropped" in raws

    r = await client.get(f"{_URL}.csv", params={"server_id": str(e["other"].id)}, headers=_h(token))
    assert r.status_code == 403


@pytest.mark.parametrize("fmt", ["csv", "jsonl"])
async def test_export_error_statuses_never_500(
    client: AsyncClient, db_session: AsyncSession, fmt: str
) -> None:
    await _estate(db_session)
    admin = await _user(db_session, None)
    await db_session.commit()
    url = f"{_URL}.{fmt}"
    missing = str(uuid.uuid4())

    r = await client.get(url, params={"server_id": missing}, headers=_h(admin))
    assert r.status_code == 404, r.text
    r = await client.get(url, params={"group_id": missing}, headers=_h(admin))
    assert r.status_code == 404, r.text
    for bad in (
        {"since": "yesterday-ish"},
        {"ip_address": "not an ip!"},
        {"mac_address": "zz:zz"},
        {"q": "x" * 300},
    ):
        r = await client.get(url, params=bad, headers=_h(admin))
        assert r.status_code == 422, (bad, r.text)
    r = await client.get(url)
    assert r.status_code in (401, 403)
