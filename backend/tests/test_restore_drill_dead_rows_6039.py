"""A drill whose process died no longer reads ``running`` for good (#6039)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.audit import AuditLog
from app.models.backup import BackupTarget, RestoreDrill
from app.services.backup import drill as drill_mod
from app.services.backup.drill import STALE_IN_PROGRESS_SECONDS, reap_dead_drill_rows
from app.tasks import backup_drill
from tests.test_restore_drills import _make_target, _make_user

_OLD = timedelta(seconds=STALE_IN_PROGRESS_SECONDS + 120)


async def _running(db: AsyncSession, target: BackupTarget, *, age: timedelta) -> RestoreDrill:
    row = RestoreDrill(
        target_id=target.id,
        state="running",
        triggered_by="schedule",
        started_at=datetime.now(UTC) - age,
    )
    db.add(row)
    await db.flush()
    return row


async def _audits(db: AsyncSession) -> list[AuditLog]:
    rows = await db.execute(select(AuditLog).where(AuditLog.action == "backup_restore_drill"))
    return list(rows.scalars().all())


async def test_the_sweep_closes_the_row_of_a_disabled_destination(
    db_session: AsyncSession,
) -> None:
    target = await _make_target(db_session, name="off", drill_enabled=False)
    target.enabled = False
    target.drill_last_status = "in_progress"
    target.drill_last_at = datetime.now(UTC) - _OLD
    row = await _running(db_session, target, age=_OLD)
    await db_session.commit()

    result = await backup_drill._sweep()

    assert result["reaped_dead_drills"] == 1
    await db_session.refresh(row)
    await db_session.refresh(target)
    assert row.state == "error"
    assert "never finished" in (row.error or "")
    assert row.finished_at is not None
    assert target.drill_last_status == "error"
    (audit,) = await _audits(db_session)
    assert audit.result == "failure"
    assert audit.new_value["drill_id"] == str(row.id)

    assert (await backup_drill._sweep())["reaped_dead_drills"] == 0
    assert len(await _audits(db_session)) == 1


async def test_run_now_closes_a_row_whose_claim_a_later_drill_released(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: Any
) -> None:
    _, token = await _make_user(db_session, username="deadrow")
    target = await _make_target(db_session, name="later-passed")
    target.drill_last_status = "passed"
    target.drill_last_at = datetime.now(UTC)
    row = await _running(db_session, target, age=_OLD)
    await db_session.commit()

    async def _fake_execute(_target: Any, *, live_db_url: str) -> Any:
        return drill_mod.DrillOutcome(state="passed", assertions=[])

    monkeypatch.setattr(drill_mod, "_execute", _fake_execute)
    res = await client.post(
        f"/api/v1/backup/drills/run/{target.id}",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert res.status_code == 200
    assert res.json()["state"] == "passed"
    await db_session.refresh(row)
    assert row.state == "error"


async def test_a_young_running_row_is_left_alone(db_session: AsyncSession) -> None:
    target = await _make_target(db_session, name="young")
    target.drill_last_status = "in_progress"
    # A claim stamped by a clock far behind does not age the row.
    target.drill_last_at = datetime.now(UTC) - _OLD
    row = await _running(db_session, target, age=timedelta(minutes=5))
    await db_session.commit()

    assert await reap_dead_drill_rows(db_session) == 0

    await db_session.refresh(row)
    await db_session.refresh(target)
    assert (row.state, target.drill_last_status) == ("running", "in_progress")


async def test_a_row_whose_lock_is_held_is_left_alone_however_old(
    db_session: AsyncSession,
) -> None:
    target = await _make_target(db_session, name="slow")
    row = await _running(db_session, target, age=_OLD * 10)
    await db_session.commit()
    engine, conn = await drill_mod._hold_drill_row_lock(
        row.id, live_db_url=str(settings.database_url)
    )
    try:
        assert await reap_dead_drill_rows(db_session) == 0
    finally:
        await drill_mod._close_maintenance(engine, conn)

    # The lock went with the connection, as with a killed process.
    assert await reap_dead_drill_rows(db_session) == 1


async def test_a_drill_still_running_past_the_stale_age_keeps_its_row(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    from app.db import task_session

    target = await _make_target(db_session, name="very-slow")
    await db_session.commit()
    seen: list[int] = []

    async def _slow_execute(_target: Any, *, live_db_url: str) -> Any:
        # Another worker's sweep, long after this drill started.
        async with task_session() as other:
            await other.execute(update(RestoreDrill).values(started_at=datetime.now(UTC) - _OLD))
            await other.commit()
            seen.append(await reap_dead_drill_rows(other))
        return drill_mod.DrillOutcome(state="passed", assertions=[])

    monkeypatch.setattr(drill_mod, "_execute", _slow_execute)
    row = await drill_mod.run_drill_for_target(db_session, target=target, triggered_by="schedule")
    await db_session.commit()

    assert seen == [0]
    await db_session.refresh(row)
    assert row.state == "passed"
    assert await reap_dead_drill_rows(db_session) == 0
    assert [a.result for a in await _audits(db_session)] == ["success"]


async def test_a_drill_reaped_while_still_running_keeps_no_reaper_text(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    """The lock can be lost under a live drill (a database failover). Its own
    verdict wins, with nothing of the reaper's left on the row."""
    from app.db import task_session

    target = await _make_target(db_session, name="lost-lock")
    await db_session.commit()

    async def _no_lock(_drill_id: Any, *, live_db_url: str) -> tuple[None, None]:
        return None, None

    async def _slow_execute(_target: Any, *, live_db_url: str) -> Any:
        async with task_session() as other:
            await other.execute(update(RestoreDrill).values(started_at=datetime.now(UTC) - _OLD))
            await other.commit()
            assert await reap_dead_drill_rows(other) == 1
        return drill_mod.DrillOutcome(state="passed", assertions=[])

    monkeypatch.setattr(drill_mod, "_hold_drill_row_lock", _no_lock)
    monkeypatch.setattr(drill_mod, "_execute", _slow_execute)
    row = await drill_mod.run_drill_for_target(db_session, target=target, triggered_by="schedule")

    await db_session.refresh(row)
    await db_session.refresh(target)
    assert (row.state, row.error, target.drill_last_status) == ("passed", None, "passed")


async def test_two_reapers_at_once_stamp_a_row_once(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    from app.db import task_session

    target = await _make_target(db_session, name="twice")
    target.drill_last_status = "in_progress"
    target.drill_last_at = datetime.now(UTC) - _OLD
    row = await _running(db_session, target, age=_OLD)
    await db_session.commit()

    holding, resume = asyncio.Event(), asyncio.Event()
    real_connect = drill_mod._connect_maintenance

    async def _paused_connect(live_db_url: str) -> tuple[Any, Any]:
        # The first reaper has selected (and row-locked) the dead row.
        if not holding.is_set():
            holding.set()
            await resume.wait()
        return await real_connect(live_db_url)

    monkeypatch.setattr(drill_mod, "_connect_maintenance", _paused_connect)

    async def _reap() -> int:
        async with task_session() as db:
            return await reap_dead_drill_rows(db)

    first = asyncio.create_task(_reap())
    await asyncio.wait_for(holding.wait(), timeout=30)
    try:
        # Skips the locked row instead of waiting for it or stamping it too.
        assert await asyncio.wait_for(_reap(), timeout=30) == 0
    finally:
        resume.set()
    assert await asyncio.wait_for(first, timeout=30) == 1

    await db_session.refresh(row)
    await db_session.refresh(target)
    assert (row.state, target.drill_last_status) == ("error", "error")
    assert len(await _audits(db_session)) == 1


async def test_the_verdict_is_committed_before_the_row_lock_is_released(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    """Released first, a reaper would find an unlocked ``running`` row."""
    from app.db import task_session

    target = await _make_target(db_session, name="order")
    await db_session.commit()
    seen: list[str] = []
    real_close = drill_mod._close_maintenance

    async def _spy_close(engine: Any, conn: Any) -> None:
        async with task_session() as other:
            seen.append((await other.execute(select(RestoreDrill.state))).scalar_one())
        await real_close(engine, conn)

    async def _fake_execute(_target: Any, *, live_db_url: str) -> Any:
        return drill_mod.DrillOutcome(state="passed", assertions=[])

    monkeypatch.setattr(drill_mod, "_execute", _fake_execute)
    monkeypatch.setattr(drill_mod, "_close_maintenance", _spy_close)
    await drill_mod.run_drill_for_target(db_session, target=target, triggered_by="schedule")

    assert seen == ["passed"]
