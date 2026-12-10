"""Beat sweep for scheduled report email (issue #4494).

Idempotent under retries and two beat replicas (non-negotiable #9): a due
schedule is *claimed* with a compare-and-set ``UPDATE`` that moves
``next_run_at`` to the next occurrence in the same statement, and only the
caller whose ``UPDATE`` matched a row sends. A second sweep, or a retry,
finds the row no longer due. The cost is at-most-once delivery: a claim
whose send then fails is recorded as ``failed`` on the row and is not
retried until the next occurrence (the operator can use "Send now").
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select, update

from app.celery_app import celery_app
from app.core.maintenance_mode import is_maintenance_mode
from app.db import task_session
from app.models.audit import AuditLog
from app.models.report_schedule import ReportSchedule
from app.services.report_schedules import execute_schedule, schedule_next_run
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)

_BATCH = 50


async def _sweep() -> dict[str, int]:
    sent = failed = 0
    async with task_session() as db:
        if await is_maintenance_mode(db):
            # Leave every schedule due; it sends once the window closes.
            return {"due": 0, "sent": 0, "failed": 0}
        now = datetime.now(UTC)
        due = (
            await db.execute(
                select(ReportSchedule.id)
                .where(ReportSchedule.enabled.is_(True))
                .where(ReportSchedule.next_run_at.is_not(None))
                .where(ReportSchedule.next_run_at <= now)
                .order_by(ReportSchedule.next_run_at)
                .limit(_BATCH)
            )
        ).scalars()
        due_ids = list(due)
        await db.rollback()

    for sched_id in due_ids:
        async with task_session() as db:
            sched = await db.get(ReportSchedule, sched_id)
            if sched is None or sched.next_run_at is None or not sched.enabled:
                continue
            claimed = await db.execute(
                update(ReportSchedule)
                .where(
                    ReportSchedule.id == sched_id,
                    ReportSchedule.enabled.is_(True),
                    ReportSchedule.next_run_at == sched.next_run_at,
                    ReportSchedule.next_run_at <= now,
                )
                .values(next_run_at=schedule_next_run(sched, now))
            )
            await db.commit()
            if claimed.rowcount != 1:
                continue  # another sweep claimed it
            await db.refresh(sched)
            status, error = await execute_schedule(db, sched)
            db.add(
                AuditLog(
                    user_id=None,
                    user_display_name="system",
                    auth_source="system",
                    action="report_schedule_run",
                    resource_type="report_schedule",
                    resource_id=str(sched.id),
                    resource_display=sched.name,
                    new_value={"trigger": "schedule", "status": status, "error": error},
                    result="success" if status == "ok" else "failure",
                )
            )
            await db.commit()
            if status == "ok":
                sent += 1
            else:
                failed += 1
    return {"due": len(due_ids), "sent": sent, "failed": failed}


@celery_app.task(name="app.tasks.report_schedules.send_due_reports")
@module_gated("reports.top_n")
def send_due_reports() -> dict[str, Any]:
    """Celery entry point. Idempotent — safe to retry."""
    result = asyncio.run(_sweep())
    logger.info("report_schedules_sweep_complete", **result)
    return result
