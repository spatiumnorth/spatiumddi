"""Celery wrapper for on-demand nmap scans.

The runner in :mod:`app.services.nmap.runner` does all the real work;
this module exists purely so the API can dispatch a scan onto a
worker and return 202 immediately. A *started* scan is never retried —
re-running on a worker crash would replay potentially noisy port
traffic without consent. The **only** retries fire before any scan
traffic: a not-yet-visible row (``NmapScanRowMissing``, the
dispatch-before-commit race, #510), and a subnet scan waiting its turn
behind another (#6130).

``end_lost_scans`` ends, every hour, the scans whose job never came or never
ended them (#7253).
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import structlog

from app.celery_app import celery_app
from app.core.task_lock import single_flight
from app.db import task_session
from app.services.nmap.jobs import end_lost_scans
from app.services.nmap.runner import QUEUE_RETRY_SECONDS, NmapScanRowMissing, run_scan
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)

# Turns a queued subnet scan waits for, more than a day's worth: every scan
# ahead of it ends within half an hour.
_MAX_QUEUE_DEFERS = 10_000


@celery_app.task(name="app.tasks.nmap.run_scan", bind=True, max_retries=8)
@single_flight(lambda scan_id_str: scan_id_str)
def run_scan_task(self: Any, scan_id_str: str) -> dict[str, str]:
    """Drive one nmap scan from start to finish.

    The runner persists everything it needs into the row as it goes,
    so this wrapper has no return payload of its own — we just echo
    the scan id back.
    """
    scan_id = uuid.UUID(scan_id_str)
    logger.info("nmap_run_scan_task_started", scan_id=scan_id_str)
    try:
        outcome = asyncio.run(run_scan(scan_id))
    except NmapScanRowMissing as exc:
        # The dispatcher flushed the row but hadn't committed when we picked up
        # the task. Retry with capped exponential backoff — a lease-event
        # dispatch commits at the end of a potentially large batch, so the row
        # can legitimately be invisible for >10s (Copilot review of #510). 8
        # retries at 1,2,4,8,16,30,30,30s cover ~2min before we conclude the
        # caller's transaction rolled back (nothing, and no stuck row, to run).
        # Looked at here: retry(exc=exc) raises ``exc`` itself once the retries
        # are used up, so no MaxRetriesExceededError would arrive (#6363). The
        # count includes the turns a subnet scan waited.
        if self.request.retries >= self.max_retries:
            logger.warning("nmap_run_scan_never_appeared", scan_id=scan_id_str)
            return {"scan_id": scan_id_str, "status": "missing"}
        countdown = min(2**self.request.retries, 30)
        raise self.retry(exc=exc, countdown=countdown) from exc
    if outcome == "deferred":
        raise self.retry(countdown=QUEUE_RETRY_SECONDS, max_retries=_MAX_QUEUE_DEFERS)
    return {"scan_id": scan_id_str}


async def _end_lost_scans() -> dict[str, int]:
    async with task_session() as db:
        ended = await end_lost_scans(db)
    if ended:
        logger.warning("nmap_lost_scans_ended", ended=ended)
    return {"ended": ended}


@celery_app.task(name="app.tasks.nmap.end_lost_scans")
@module_gated("tools.nmap")
def end_lost_scans_task() -> dict[str, int]:
    """End the scans whose job was lost, so that they hold no profiling place (#7253)."""
    return asyncio.run(_end_lost_scans())
