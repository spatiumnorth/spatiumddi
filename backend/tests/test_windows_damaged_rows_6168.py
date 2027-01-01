"""Rows an earlier version stored damaged never overwrite a Windows record.

Before 1.1.2 a TXT was read as its first string only (#6166) and non-ASCII
text as U+FFFD or ``?`` (#6168). Sync with Servers repairs such a row from the
server, and every record-set write keeps the server's value.
"""

from __future__ import annotations

import base64
import json
import re
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.drivers.dns import windows
from app.drivers.dns._damaged import txt_text
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember
from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns import pull_from_server as pull
from app.services.dns.pull_from_server import (
    pull_zone_from_server,
    restore_zone_records_to_server,
    sync_zone_with_server,
)
from app.services.dns.zone_move import _unread_source_refusal

ZONE = "z6168.example."
SPF = "v=spf1 " + " ".join(f"ip4:10.0.{i}.0/24" for i in range(28)) + " -all"
SPF_FIRST = SPF[:250]
SPF_WIRE = [SPF[:250], SPF[250:]]
DKIM = "v=DKIM1; k=rsa; p=" + "A" * 400
CAFE = "Zürich café"
CAFE_FFFD = "Z\ufffdrich caf\ufffd"
CAFE_Q = "Z?rich caf?"
SERVER = SimpleNamespace(id="s1", name="w1", host="dc1", credentials_encrypted=b"x")


def _txt(name: str, *strings: str) -> dict[str, Any]:
    return {"HostName": name, "Type": "TXT", "TTL": 300, "Strings": list(strings)}


def _a(name: str, value: str) -> dict[str, Any]:
    return {"HostName": name, "Type": "A", "TTL": 300, "Value": value}


class _Windows:
    """Stands in for ``_run_ps``: answers reads from ``records`` and keeps the
    write scripts."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.writes: list[str] = []

    def __call__(self, server: Any, creds: Any, script: str) -> str:
        if "ConvertTo-Json -Compress -Depth 4" in script:
            return json.dumps(self.records) if self.records else ""
        self.writes.append(script)
        blob = re.search(r"FromBase64String\('([^']+)'\)", script)
        if blob:
            ops = json.loads(base64.b64decode(blob.group(1)))
            return json.dumps([{"change_index": o["i"], "ok": True} for o in ops])
        ids = re.findall(r"change_index=(\d+)", script)
        return json.dumps([{"change_index": int(i), "ok": True} for i in ids])

    def written(self) -> str:
        """Everything a write would add, without the restore-on-failure part."""
        return "\n".join(w.split("catch{$f=$_", 1)[0] for w in self.writes)


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    fake = _Windows()
    monkeypatch.setattr(windows, "_run_ps", fake)
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return fake


def _change(
    new: str,
    members: list[str],
    *,
    name: str = "town",
    rtype: str = "TXT",
    op: str = "update",
) -> RecordChange:
    return RecordChange(
        op=op,  # type: ignore[arg-type]
        zone_name=ZONE,
        record=RecordData(name=name, record_type=rtype, value=new, ttl=300),
        target_serial=1,
        rrset=RRsetData(ttl=300, members=tuple(RRsetMember(value=m) for m in members)),
    )


async def _write(change: RecordChange) -> None:
    await windows.WindowsDNSDriver().apply_record_change(SERVER, change)


def _quoted(value: str) -> str:
    return f"'{value}'"


# ── the write of a record set ────────────────────────────────────────


@pytest.mark.parametrize("stored", [CAFE_FFFD, CAFE_Q])
async def test_editing_a_sibling_keeps_the_servers_text(win: _Windows, stored: str) -> None:
    win.records = [_txt("town", CAFE), _txt("town", "plain-one")]
    await _write(_change("plain-two", [stored, "plain-two"]))
    assert _quoted(CAFE) in win.written()
    assert stored not in win.written()


@pytest.mark.parametrize("full", [SPF_WIRE, [DKIM[:250], DKIM[250:]], [SPF[:254], SPF[254:]]])
async def test_editing_a_sibling_keeps_every_string_of_a_long_txt(
    win: _Windows, full: list[str]
) -> None:
    win.records = [_txt("town", *full), _txt("town", "old")]
    await _write(_change("new", [full[0], "new"]))
    written = win.written()
    assert full[1][-20:] in written, written[-600:]


async def test_a_delete_keeps_the_other_servers_text(win: _Windows) -> None:
    win.records = [_txt("town", CAFE), _txt("town", "plain-one")]
    await _write(_change("plain-one", [CAFE_FFFD], op="delete"))
    assert _quoted(CAFE) in win.written()
    assert "\ufffd" not in win.written()


async def test_a_new_value_that_could_not_be_read_is_refused(win: _Windows) -> None:
    win.records = [_txt("town", "plain-one")]
    with pytest.raises(RuntimeError, match="U\\+FFFD"):
        await _write(_change(CAFE_FFFD, [CAFE_FFFD]))
    assert win.writes == []


async def test_writing_a_cut_value_back_is_refused(win: _Windows) -> None:
    win.records = [_txt("town", *SPF_WIRE)]
    with pytest.raises(RuntimeError, match="Sync with Servers"):
        await _write(_change(SPF_FIRST, [SPF_FIRST]))
    assert win.writes == []


async def test_an_ambiguous_stored_value_is_refused(win: _Windows) -> None:
    win.records = [_txt("town", "Zürich café"), _txt("town", "Zérich café")]
    with pytest.raises(RuntimeError, match="Sync with Servers"):
        await _write(_change("new", [CAFE_FFFD, "new"]))
    assert win.writes == []


async def test_an_unmatched_unreadable_sibling_is_not_written(win: _Windows) -> None:
    win.records = [_txt("town", "old")]
    await _write(_change("new", [CAFE_FFFD, "new"]))
    assert "\ufffd" not in win.written()
    assert _quoted("new") in win.written()


async def test_ordinary_accented_and_question_text_is_written(win: _Windows) -> None:
    win.records = [_txt("town", "what?")]
    await _write(_change("café?", ["what?", "café?", "Zürich €"]))
    for value in ("what?", "café?", "Zürich €"):
        assert _quoted(value) in win.written()


async def test_a_cmdlet_type_keeps_the_servers_text(win: _Windows) -> None:
    win.records = [{"HostName": "town", "Type": "CNAME", "TTL": 300, "Value": "bücher.example."}]
    with pytest.raises(RuntimeError, match="Sync with Servers"):
        await _write(_change("b?cher.example.", ["b?cher.example."], rtype="CNAME"))
    assert win.writes == []
    (result,) = await windows.WindowsDNSDriver().apply_record_changes(
        SERVER, [_change("b?cher.example.", ["b?cher.example."], rtype="CNAME")]
    )
    assert not result.ok
    assert win.writes == []


async def test_a_name_that_could_not_be_read_is_not_created(win: _Windows) -> None:
    with pytest.raises(RuntimeError, match="U\\+FFFD"):
        await _write(_change("10.1.1.5", ["10.1.1.5"], name="b\ufffdcher", rtype="A"))
    assert win.writes == []


@pytest.mark.parametrize("name", ["b\ufffdcher", "b?cher"])
async def test_deleting_an_unreadable_name_writes_nothing(win: _Windows, name: str) -> None:
    await _write(_change("10.1.1.5", [], name=name, rtype="A", op="delete"))
    (result,) = await windows.WindowsDNSDriver().apply_record_changes(
        SERVER, [_change("10.1.1.5", [], name=name, rtype="A", op="delete")]
    )
    assert result.ok
    assert win.writes == []


async def test_deleting_a_damaged_value_removes_what_it_stands_for(win: _Windows) -> None:
    win.records = [_txt("town", CAFE), _txt("town", "keep")]
    await _write(_change(CAFE_FFFD, ["keep"], op="delete"))
    assert CAFE not in win.written()
    assert _quoted("keep") in win.written()


async def test_deleting_an_ambiguous_damaged_value_is_refused(win: _Windows) -> None:
    win.records = [_txt("town", "Zürich café"), _txt("town", "Zérich café")]
    with pytest.raises(RuntimeError, match="Sync with Servers"):
        await _write(_change(CAFE_FFFD, [], op="delete"))
    assert win.writes == []


# ── Sync with Servers and the scheduled pull ─────────────────────────


async def _zone(db: AsyncSession, rows: list[tuple[str, str, str]]) -> DNSZone:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(
        DNSServer(
            group_id=group.id,
            driver="windows_dns",
            host="192.0.2.10",
            name="win1",
            is_primary=True,
            is_enabled=True,
            credentials_encrypted=encrypt_dict({"username": "u", "password": "p"}),
        )
    )
    zone = DNSZone(group_id=group.id, name=ZONE, zone_type="primary", kind="forward")
    db.add(zone)
    await db.flush()
    for name, rtype, value in rows:
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name=name,
                fqdn=f"{name}.{ZONE.rstrip('.')}",
                record_type=rtype,
                value=value,
            )
        )
    await db.flush()
    return zone


async def _values(db: AsyncSession, zone: DNSZone) -> list[tuple[str, str]]:
    rows = (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).scalars()
    return sorted((r.name, r.value) for r in rows)


DAMAGED = [
    ("spf", "TXT", SPF_FIRST),
    ("dkim", "TXT", DKIM[:250]),
    ("town", "TXT", CAFE_FFFD),
    ("city", "TXT", CAFE_Q),
    ("b\ufffdcher", "A", "10.1.1.5"),
]
ON_WINDOWS = [
    _txt("spf", *SPF_WIRE),
    _txt("dkim", DKIM[:250], DKIM[250:]),
    _txt("town", CAFE),
    _txt("city", CAFE),
    _a("bücher", "10.1.1.5"),
]


async def test_sync_repairs_the_rows_and_sends_nothing(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, DAMAGED)
    win.records = ON_WINDOWS
    result = await sync_zone_with_server(db_session, zone, apply=True)

    assert win.writes == []
    assert result.pull.imported == 0
    assert [e["action"] for e in result.pull.repaired_records] == ["repaired"] * 5
    stored = dict(await _values(db_session, zone))
    assert stored["town"] == stored["city"] == CAFE
    assert stored["bücher"] == "10.1.1.5"
    assert txt_text(stored["spf"]) == SPF
    assert txt_text(stored["dkim"]) == DKIM
    audits = (
        await db_session.execute(select(AuditLog).where(AuditLog.resource_type == "dns_record"))
    ).scalars()
    assert len(list(audits)) == 5

    again = await sync_zone_with_server(db_session, zone, apply=True)
    assert (again.pull.imported, again.push.pushed, again.pull.repaired_records) == (0, 0, [])
    assert win.writes == []


async def test_preview_says_what_it_would_do_and_writes_nothing(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, DAMAGED)
    win.records = ON_WINDOWS
    before = await _values(db_session, zone)
    result = await sync_zone_with_server(db_session, zone, apply=False)
    assert len(result.pull.repaired_records) == 5
    assert (result.pull.imported, result.push.pushed) == (0, 0)
    assert await _values(db_session, zone) == before
    assert win.writes == []


async def test_the_scheduled_pull_repairs_too(db_session: AsyncSession, win: _Windows) -> None:
    zone = await _zone(db_session, DAMAGED)
    win.records = ON_WINDOWS
    result = await pull_zone_from_server(db_session, zone)
    assert result.imported == 0
    assert len(result.repaired_records) == 5


async def test_a_damaged_row_beside_the_right_one_is_removed(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(
        db_session, [("town", "TXT", CAFE), ("town", "TXT", CAFE_FFFD), ("town", "TXT", CAFE_Q)]
    )
    win.records = [_txt("town", CAFE)]
    result = await sync_zone_with_server(db_session, zone, apply=True)
    assert [e["action"] for e in result.pull.repaired_records] == ["removed", "removed"]
    assert await _values(db_session, zone) == [("town", CAFE)]
    assert win.writes == []


async def test_an_ambiguous_row_is_left_and_not_sent(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, [("town", "TXT", CAFE_FFFD)])
    win.records = [_txt("town", "Zürich café"), _txt("town", "Zérich café")]
    result = await sync_zone_with_server(db_session, zone, apply=True)
    assert result.push.pushed == 0
    assert "more than one" in result.push.push_errors[0]
    assert ("town", CAFE_FFFD) in await _values(db_session, zone)
    assert win.writes == []


async def test_what_is_not_damaged_is_pushed_and_left_alone(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(
        db_session,
        [("spf", "TXT", "short"), ("q", "TXT", "really?"), ("new", "A", "10.9.9.9")],
    )
    win.records = [_txt("spf", "short"), _txt("spf", *SPF_WIRE), _txt("q", "really?")]
    result = await sync_zone_with_server(db_session, zone, apply=True)
    assert result.pull.repaired_records == []
    assert result.push.pushed == 1
    assert ("spf", "short") in await _values(db_session, zone)
    assert [r["name"] for r in result.push.pushed_records] == ["new"]


async def test_an_unreadable_row_with_no_match_is_never_sent(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, [("gone", "TXT", CAFE_FFFD)])
    result = await sync_zone_with_server(db_session, zone, apply=True)
    assert result.push.pushed == 0
    assert "U+FFFD" in result.push.push_errors[0]
    assert win.writes == []


async def test_restore_to_server_sends_no_damaged_row(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, DAMAGED)
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == zone.group_id))
    ).scalar_one()
    win.records = ON_WINDOWS
    result = await restore_zone_records_to_server(
        db_session, server, windows.WindowsDNSDriver(), zone
    )
    assert result.pushed == 0
    assert win.writes == []


async def test_a_zone_move_is_refused_while_rows_are_damaged(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, DAMAGED)
    win.records = ON_WINDOWS
    ids = {
        r.id
        for r in (
            await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
        ).scalars()
    }
    refusal = await _unread_source_refusal(db_session, zone, ids)
    assert refusal is not None
    assert "stored damaged" in refusal


def test_a_large_zone_is_not_compared_pair_by_pair(monkeypatch: pytest.MonkeyPatch) -> None:
    count = 20_000
    rows = [
        DNSRecord(id=uuid.uuid4(), name=f"db{i}", record_type=rtype, value=value)
        for i, (rtype, value) in enumerate(
            [("A", "10.0.0.1"), ("TXT", "mine"), ("CNAME", "b?cher.example.")] * (count // 3)
        )
    ]
    rows.append(DNSRecord(id=uuid.uuid4(), name="town", record_type="TXT", value=CAFE_FFFD))
    rows.append(DNSRecord(id=uuid.uuid4(), name="b\ufffdcher", record_type="A", value="10.1.1.5"))
    wire = [
        RecordData(name=f"w{i}", record_type=rtype, value=value)
        for i, (rtype, value) in enumerate(
            [("A", "10.0.0.2"), ("TXT", "theirs"), ("CNAME", "other.example.")] * (count // 3)
        )
    ]
    wire.append(RecordData(name="town", record_type="TXT", value=CAFE))
    wire.append(RecordData(name="bücher", record_type="A", value="10.1.1.5"))
    calls = 0
    real = pull._key

    def counting(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(pull, "_key", counting)
    plan = pull._damaged_rows(
        SimpleNamespace(**vars(SERVER), driver="windows_dns"), rows, wire, ZONE
    )
    assert sorted(w.name for _, w in plan.repairs) == ["bücher", "town"]
    assert calls <= len(rows) + len(wire)
