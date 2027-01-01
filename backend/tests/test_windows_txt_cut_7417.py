"""A TXT of several strings can be cut to its first one (#7417).

The result looks like what 1.1.1 stored by reading the first string only
(#6166). What tells them apart is what the row held before the edit.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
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
from app.tasks.prune_logs import _sweep_with_session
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


async def _put_back(db: AsyncSession, zone: Any) -> None:
    """Windows holds both strings again: Sync takes them, and writes nothing."""
    result = await sync_zone_with_server(db, zone, apply=True)
    assert result.push.pushed == 0
    assert await _values(db, zone) == [("sw1", FULL)]


@pytest.mark.parametrize("op", ["update", "create"])
async def test_an_edit_that_arrived_later_is_not_sent_again(
    db_session: AsyncSession, win: _Windows, op: str
) -> None:
    zone = await _failed_edit(db_session)
    edit = (await db_session.scalars(select(DNSRecordOp))).one()
    db_session.add(
        DNSRecordOp(
            server_id=edit.server_id,
            zone_id=edit.zone_id,
            zone_name=ZONE,
            op=op,
            record={"name": "SW1", "type": "txt", "value": CUT, "ttl": 600},
            state="applied",
            created_at=edit.created_at + timedelta(minutes=5),
        )
    )
    await db_session.flush()
    win.records = ON_WINDOWS
    await _put_back(db_session, zone)
    assert win.writes == []


async def test_an_earlier_change_does_not_close_the_edit(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _failed_edit(db_session)
    edit = (await db_session.scalars(select(DNSRecordOp))).one()
    for name, minutes in (("sw1", -5), ("sw2", 5)):
        db_session.add(
            DNSRecordOp(
                server_id=edit.server_id,
                zone_id=edit.zone_id,
                zone_name=ZONE,
                op="update",
                record={"name": name, "type": "TXT", "value": "x"},
                state="applied",
                created_at=edit.created_at + timedelta(minutes=minutes),
            )
        )
    await db_session.flush()
    win.records = ON_WINDOWS
    assert (await sync_zone_with_server(db_session, zone, apply=True)).push.pushed == 1


async def test_a_sync_that_sent_the_edit_closes_it(db_session: AsyncSession, win: _Windows) -> None:
    zone = await _failed_edit(db_session)
    win.records = ON_WINDOWS
    assert (await sync_zone_with_server(db_session, zone, apply=True)).push.pushed == 1
    await db_session.commit()
    sent = len(win.writes)
    await _put_back(db_session, zone)
    assert len(win.writes) == sent


async def test_the_cleanup_of_old_changes_does_not_open_an_edit_again(
    db_session: AsyncSession, win: _Windows
) -> None:
    """The applied change is removed after 7 days, the failed one after 30."""
    zone = await _failed_edit(db_session)
    edit = (await db_session.scalars(select(DNSRecordOp))).one()
    old = datetime.now(UTC) - timedelta(days=8)
    edit.created_at = edit.updated_at = old
    db_session.add(
        DNSRecordOp(
            server_id=edit.server_id,
            zone_id=edit.zone_id,
            zone_name=ZONE,
            op="update",
            record={"name": "sw1", "type": "TXT", "value": CUT},
            state="applied",
            created_at=old + timedelta(minutes=5),
            updated_at=old + timedelta(minutes=5),
        )
    )
    await db_session.commit()
    assert (await _sweep_with_session(db_session))["dns_record_op_removed"] == 1
    win.records = ON_WINDOWS
    await _put_back(db_session, zone)
    assert win.writes == []


async def test_another_record_at_the_name_brings_the_edit_along(
    client: AsyncClient, db_session: AsyncSession, win: _Windows
) -> None:
    """So that a later change at the name may count as the edit's arrival."""
    zone: Any = await _failed_edit(db_session)
    await db_session.commit()
    win.records = ON_WINDOWS
    response = await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records",
        json={"name": "sw1", "record_type": "TXT", "value": "second"},
        headers=_auth(await _token(db_session)),
    )
    assert response.status_code == 201, response.text
    assert response.json()["provider_warning"] is None
    assert "'Rack 12'" in win.written() and "'second'" in win.written()
