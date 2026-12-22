"""A drill whose process died no longer reads ``running`` for good (#6039)."""

from __future__ import annotations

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
