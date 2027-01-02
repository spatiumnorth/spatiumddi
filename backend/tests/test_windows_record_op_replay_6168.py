"""A refused record op is not retried, and no old value comes back on Windows.

An edit of a damaged row is refused (#6168). Retried once the server's copy
had changed, the same stale value would no longer look like a damaged copy.
That a failed op does not undo a newer one is #7083's job; the cases here
hold it for Windows.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import windows
from app.models.dns import DNSRecord, DNSServer, DNSZone
from app.services.dns.record_ops import (
    apply_pending_agentless_ops,
    enqueue_record_op,
    record_op_payload,
)
from tests.test_dns_agentless_retry_1538 import _FlakyDriver, _group_and_zone, _patch_driver
from tests.test_windows_damaged_rows_6168 import SPF, SPF_FIRST, SPF_WIRE, _txt, _Windows, _zone


class _Failing(_Windows):
    """A fake Windows whose writes fail while ``down`` is set."""

    down = False

    def __call__(self, server: Any, creds: Any, script: str) -> str:
        if self.down and "ConvertTo-Json -Compress -Depth 4" not in script:
            raise RuntimeError("WinRM operation timed out")
        return super().__call__(server, creds, script)


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Failing:
    fake = _Failing()
    monkeypatch.setattr(windows, "_run_ps", fake)
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return fake


async def _row(db: AsyncSession, zone: DNSZone) -> DNSRecord:
    return (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).scalar_one()


async def _edit(db: AsyncSession, zone: DNSZone, row: DNSRecord, value: str) -> Any:
    row.value = value
    await db.flush()
    op = await enqueue_record_op(db, zone, "update", record_op_payload(row))
    await db.commit()
    assert op is not None
    return op


async def _sweep(db: AsyncSession) -> None:
    later = datetime.now(UTC) + timedelta(hours=2)
    await apply_pending_agentless_ops(db, now=later)


async def test_a_refused_edit_is_not_replayed_over_the_correction(
    db_session: AsyncSession, win: _Failing
) -> None:
    zone = await _zone(db_session, [("spf", "TXT", SPF_FIRST)])
    row = await _row(db_session, zone)
    win.records = [_txt("spf", *SPF_WIRE)]

    refused = await _edit(db_session, zone, row, SPF_FIRST)
    assert refused.state == "failed"
    assert "Sync with Servers" in refused.last_error
    assert refused.next_attempt_at is None
    assert win.writes == []

    fixed = await _edit(db_session, zone, row, "v=spf1 -all")
    assert fixed.state == "applied"
    win.records = [_txt("spf", "v=spf1 -all")]
    writes = len(win.writes)
    await _sweep(db_session)
    assert len(win.writes) == writes
    assert SPF != SPF_FIRST
    assert refused.state == "failed"


async def test_a_refused_edit_is_not_retried_once_the_server_copy_changes(
    db_session: AsyncSession, win: _Failing
) -> None:
    zone = await _zone(db_session, [("spf", "TXT", SPF_FIRST)])
    row = await _row(db_session, zone)
    win.records = [_txt("spf", *SPF_WIRE)]
    refused = await _edit(db_session, zone, row, SPF_FIRST)

    win.records = [_txt("spf", "v=spf1 -all")]  # edited at the server
    await _sweep(db_session)
    await db_session.refresh(refused)
    assert refused.state == "failed"
    assert win.writes == []


async def test_a_failed_write_is_not_replayed_over_a_newer_one(
    db_session: AsyncSession, win: _Failing
) -> None:
    zone = await _zone(db_session, [("h", "A", "10.0.0.1")])
    row = await _row(db_session, zone)
    win.down = True
    old = await _edit(db_session, zone, row, "10.0.0.2")
    assert old.state == "pending"
    win.down = False
    new = await _edit(db_session, zone, row, "10.0.0.3")
    assert new.state == "applied"

    writes = len(win.writes)
    await _sweep(db_session)
    await db_session.refresh(old)
    assert old.state == "superseded"
    assert old.superseded_by == new.id
    assert len(win.writes) == writes


async def test_a_failed_write_with_nothing_newer_is_still_retried(
    db_session: AsyncSession, win: _Failing
) -> None:
    zone = await _zone(db_session, [("h", "A", "10.0.0.1")])
    row = await _row(db_session, zone)
    win.down = True
    op = await _edit(db_session, zone, row, "10.0.0.2")
    win.down = False
    await _sweep(db_session)
    await db_session.refresh(op)
    assert op.state == "applied"
    assert "10.0.0.2" in win.written()


async def test_of_two_due_ops_for_a_name_only_the_newer_is_sent(
    db_session: AsyncSession, win: _Failing
) -> None:
    zone = await _zone(db_session, [("h", "A", "10.0.0.1")])
    row = await _row(db_session, zone)
    win.down = True
    old = await _edit(db_session, zone, row, "10.0.0.2")
    new = await _edit(db_session, zone, row, "10.0.0.3")
    assert (old.state, new.state) == ("pending", "pending")
    win.down = False
    await _sweep(db_session)
    await db_session.refresh(old)
    await db_session.refresh(new)
    assert (old.state, new.state) == ("superseded", "applied")
    assert "10.0.0.2" not in win.written()


async def test_another_agentless_driver_behaves_as_before(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    server, zone = await _group_and_zone(db_session, driver="technitium_api")
    assert isinstance(server, DNSServer)
    driver = _FlakyDriver()
    _patch_driver(monkeypatch, driver)
    ops = []
    for value in ("10.0.0.2", "10.0.0.3"):
        ops.append(
            await enqueue_record_op(
                db_session, zone, "create", {"name": "h", "type": "A", "value": value}
            )
        )
        await db_session.commit()
    driver.fail = False
    await _sweep(db_session)
    for op in ops:
        await db_session.refresh(op)
    assert [op.state for op in ops] == ["applied", "applied"]
