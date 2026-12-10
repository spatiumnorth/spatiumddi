"""Scheduled DNS delegation health sweep (#4736).

Beat fires ``sweep_delegation_checks`` every six hours. The task gates on the
``core.dns`` module, on ``PlatformSettings.dns_delegation_check_enabled``
(default off) and on platform maintenance mode, so a disabled install makes
no query at all. Whether a public zone's parent may be looked up in the public
DNS is a second switch, ``dns_delegation_public_lookup_enabled``, read every
run (docs/PRIVACY.md).

Idempotent: each run re-derives every zone's result and replaces its row.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import structlog
from sqlalchemy.exc import SQLAlchemyError

from app.celery_app import celery_app
from app.db import task_session
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)


async def _sweep_async() -> dict[str, Any]:
    from app.core.maintenance_mode import is_maintenance_mode  # noqa: PLC0415
    from app.models.settings import PlatformSettings  # noqa: PLC0415
    from app.services.dns.delegation_health import sweep  # noqa: PLC0415

    async with task_session() as db:
        ps = await db.get(PlatformSettings, 1)
        if ps is None or not ps.dns_delegation_check_enabled:
            return {"status": "disabled"}
        if await is_maintenance_mode(db):
            return {"status": "maintenance"}
        public = bool(ps.dns_delegation_public_lookup_enabled)
        counts = await sweep(db, public_lookup=public)
    logger.info("dns_delegation_sweep_complete", public_lookup=public, **counts)
    return {"status": "ok", **counts}


@celery_app.task(
    name="app.tasks.dns_delegation_check.sweep_delegation_checks",
    bind=True,
    autoretry_for=(SQLAlchemyError, ConnectionError, socket.gaierror, OSError),
    retry_backoff=True,
    retry_backoff_max=600,
    retry_jitter=True,
    max_retries=3,
)
@module_gated("core.dns")
def sweep_delegation_checks(self: object) -> dict[str, Any]:
    """Check every primary zone's delegation against its parent."""
    return asyncio.run(_sweep_async())
