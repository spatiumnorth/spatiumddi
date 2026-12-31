"""A TXT of several strings can be cut to its first one (#7417).

The result looks like what 1.1.1 stored by reading the first string only
(#6166). What tells them apart is what the row held before the edit.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import windows
from app.drivers.dns.base import RecordData
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer
from app.services.dns import record_ops
from app.services.dns.pull_from_server import pull_zone_from_server, sync_zone_with_server
from tests import test_windows_damaged_rows_6168 as damaged_rows
from tests.test_dhcp_windows_failover_manage import _auth, _token
from tests.test_windows_damaged_rows_6168 import (
    ZONE,
    _change,
    _txt,
    _values,
    _Windows,
    _write,
    _zone,
)

win = damaged_rows.win

FULL = '"Rack 12" "Owner: Facilities"'
CUT = "Rack 12"
ON_WINDOWS = [_txt("sw1", "Rack 12", "Owner: Facilities")]


async def test_the_edit_reaches_windows(
    client: AsyncClient, db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, [("sw1", "TXT", FULL)])
    await db_session.commit()
    record = (
        await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
    ).scalar_one()
    win.records = ON_WINDOWS
    response = await client.put(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records/{record.id}",
        json={"value": CUT},
        headers=_auth(await _token(db_session)),
    )
    assert response.status_code == 200, response.text
    assert response.json()["provider_warning"] is None
    assert "'Rack 12'" in win.written()


async def test_a_cut_row_nobody_edited_is_still_refused(win: _Windows) -> None:
    change = _change(CUT, [CUT], name="sw1")
    win.records = ON_WINDOWS
    try:
        await _write(change)
    except RuntimeError as exc:
        assert "cut or garbled" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("the cut copy was written")
    assert win.writes == []


async def _failed_edit(db: AsyncSession) -> object:
    """The row after an edit that was given up on: Windows still holds ``FULL``."""
    zone = await _zone(db, [("sw1", "TXT", CUT)])
    server = (
        await db.execute(select(DNSServer).where(DNSServer.group_id == zone.group_id))
    ).scalar_one()
    db.add(
        DNSRecordOp(
            server_id=server.id,
            zone_id=zone.id,
            zone_name=ZONE,
            op="update",
            record={
                "name": "sw1",
                "type": "TXT",
                "value": CUT,
                "rrset": {"ttl": 300, "members": [{"value": CUT}]},
                "replaces": [{"value": FULL}],
            },
            state="failed",
            created_at=datetime.now(UTC),
        )
    )
    await db.flush()
    return zone


async def test_sync_sends_the_edit_that_never_arrived(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _failed_edit(db_session)
    win.records = ON_WINDOWS
    result = await sync_zone_with_server(db_session, zone, apply=True)
    assert result.pull.repaired_records == [] and result.pull.imported == 0
    assert (result.push.pushed, result.push.push_errors) == (1, [])
    assert await _values(db_session, zone) == [("sw1", CUT)]
    assert "'Rack 12'" in win.written()


async def test_the_scheduled_pull_leaves_the_typed_value(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _failed_edit(db_session)
    win.records = ON_WINDOWS
    result = await pull_zone_from_server(db_session, zone, apply=True)
    assert result.repaired_records == [] and result.imported == 0
    assert await _values(db_session, zone) == [("sw1", CUT)]


def test_a_queued_edit_keeps_what_it_replaced() -> None:
    op = DNSRecordOp(
        zone_name=ZONE,
        op="update",
        record={"name": "sw1", "type": "TXT", "value": CUT, "replaces": [{"value": FULL}]},
    )
    change = record_ops._change_from_op_row(op)
    assert change is not None
    assert [m.value for m in change.replaces] == [FULL]
    assert isinstance(change.record, RecordData)


async def test_an_edit_that_had_to_wait_still_reaches_windows(
    client: AsyncClient, db_session: AsyncSession, win: _Windows, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The server is away for the edit; a later TTL change sends the name, and
    what the first edit replaced still goes with it."""
    zone = await _zone(db_session, [("sw1", "TXT", FULL)])
    await db_session.commit()
    record = (
        await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
    ).scalar_one()
    url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records/{record.id}"
    headers = _auth(await _token(db_session))
    win.records = ON_WINDOWS

    def away(*_args: Any) -> str:
        raise RuntimeError("the server is away")

    monkeypatch.setattr(windows, "_run_ps", away)
    assert (await client.put(url, json={"value": CUT}, headers=headers)).status_code == 200
    monkeypatch.setattr(windows, "_run_ps", win)
    response = await client.put(url, json={"ttl": 600}, headers=headers)
    assert response.json()["provider_warning"] is None, response.text
    assert "'Rack 12'" in win.written()
