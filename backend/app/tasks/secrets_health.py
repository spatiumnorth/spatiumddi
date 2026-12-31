"""Keeps the unreadable-secrets result current (#7259).

Read-only over the database, so safe to retry and to run twice.
"""

from __future__ import annotations

import asyncio

from celery import shared_task
from celery.signals import worker_ready

from app.config import settings
from app.db import task_session
from app.services.secrets_health import run_check

TASK_NAME = "app.tasks.secrets_health.check_stored_secrets"


async def _run() -> str:
    async with task_session(command_timeout=settings.task_db_long_command_timeout) as db:
        return (await run_check(db)).state


@shared_task(name=TASK_NAME)
def check_stored_secrets() -> str:
    return asyncio.run(_run())


@worker_ready.connect
def _check_on_worker_start(**_: object) -> None:
    # A key only changes with a restart, so look again soon after one rather
    # than serve the result of the old key until the next tick.
    check_stored_secrets.apply_async(countdown=30, queue="default", retry=False)
