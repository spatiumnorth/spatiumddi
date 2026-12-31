"""Nmap scans that have no job (#7253).

A scan is stored as ``queued``, and its Celery job runs it. One whose job was
never sent, or was lost with Redis, would wait for good: nothing starts it
again, and a scan of an address in IPAM holds a profiling place of its subnet.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.celery_dispatch import dispatch
from app.models.nmap import NmapScan
from app.services.nmap.runner import OPEN_STATUSES

logger = structlog.get_logger(__name__)

JOB_NOT_SENT = (
    "The scan was not started: the job queue (Redis) did not answer. Start it again in a minute."
)
_GIVEN_UP = (
    "This scan had no result after two days and was given up. "
    "Start it again if you still need it."
)

# Longer than a scan waits or runs. A subnet scan asks for its turn for a little
# over a day (``_MAX_QUEUE_DEFERS``), and none runs for more than half an hour.
GIVE_UP_AFTER = timedelta(days=2)


async def send_scan_job(db: AsyncSession, scan: NmapScan) -> bool:
    """Send the job of a stored scan. False when it could not be sent: the scan
    has then ended as ``failed``, with :data:`JOB_NOT_SENT` as its reason.

    A send can fail after the job went out. A scan that a worker has taken up
    by now is left to it, and a job that comes later leaves an ended scan alone.
    """
    from app.tasks.nmap import run_scan_task  # noqa: PLC0415

    try:
        await dispatch(run_scan_task, str(scan.id))
        return True
    except Exception as exc:  # noqa: BLE001 — whatever the broker raises
        logger.warning("nmap_scan_dispatch_failed", scan_id=str(scan.id), error=str(exc))
    ended = await db.execute(
        update(NmapScan)
        .where(NmapScan.id == scan.id, NmapScan.status == "queued")
        .values(status="failed", error_message=JOB_NOT_SENT, finished_at=datetime.now(UTC))
        .returning(NmapScan.id)
    )
    taken_up = ended.scalar_one_or_none() is None
    await db.commit()
    await db.refresh(scan)
    return taken_up


async def end_lost_scans(db: AsyncSession) -> int:
    """End every scan that has waited, or run, for more than two days."""
    now = datetime.now(UTC)
    # The bulk cancel of the Nmap page locks one scan after the other. This does
    # not wait for a scan that somebody has locked, so the two cannot lock each
    # other out. The next hour's run looks at such a scan again.
    lost = (
        select(NmapScan.id)
        .where(
            NmapScan.status.in_(OPEN_STATUSES),
            func.coalesce(NmapScan.started_at, NmapScan.created_at) < now - GIVE_UP_AFTER,
        )
        .with_for_update(skip_locked=True)
    )
    ended = await db.execute(
        update(NmapScan)
        .where(NmapScan.id.in_(lost))
        .values(status="failed", error_message=_GIVEN_UP, finished_at=now)
        .returning(NmapScan.id)
    )
    count = len(ended.all())
    await db.commit()
    return count
