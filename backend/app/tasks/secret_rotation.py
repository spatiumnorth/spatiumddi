"""Scheduled secret rotation sweep (#4738).

Beat fires every 5 minutes. All the work, and the idempotence, is in
``app.services.secret_rotation.run_rotation_sweep``: rows are claimed
``FOR UPDATE SKIP LOCKED`` and a rotated secret is no longer due. The sweep is
skipped while system-wide maintenance mode (#57) is on: a change window
should not mint credentials its operators are not watching. It simply runs on
the first tick after the window closes.
"""

from __future__ import annotations

import asyncio

import structlog

from app.celery_app import celery_app
from app.core.maintenance_mode import get_maintenance_state
from app.db import task_session
from app.services.secret_rotation import run_rotation_sweep

logger = structlog.get_logger(__name__)


async def _sweep() -> dict[str, int]:
    async with task_session() as db:
        enabled, _msg, _since = await get_maintenance_state(db)
        if enabled:
            logger.info("secret_rotation_skipped_maintenance")
            return {"skipped_maintenance": 1}
        return await run_rotation_sweep(db)


@celery_app.task(name="app.tasks.secret_rotation.rotate_due_secrets")
def rotate_due_secrets() -> dict[str, int]:
    """Celery entry point. Idempotent — safe to retry."""
    result = asyncio.run(_sweep())
    logger.info("secret_rotation_sweep_complete", **result)
    return result
