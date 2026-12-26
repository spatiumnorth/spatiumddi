"""Scheduled Certificate Transparency watch task (#4735).

One beat task, ticking every 5 minutes, that looks up at most
``_MAX_LOOKUPS_PER_TICK`` due domains — one at a time with a pause between
them — so a rate-limited crt.sh sees a trickle, not a burst. Per-domain
cadence (default daily) lives on the row (``next_check_at``), jittered, so
the tick is cheap when nothing is due.

Skipped while the ``security.ct_watch`` module is off (its lookups are
off-prem) and while maintenance mode is on (the run writes rows). Safe to
retry: certificates are keyed on ``(domain, issuer, serial)``, so a second
run inserts nothing it already stored and opens no second alert.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import or_, select

from app.celery_app import celery_app
from app.db import task_session
from app.models.audit import AuditLog
from app.models.ct_watch import CTWatchDomain
from app.models.settings import PlatformSettings
from app.services import alerts as alert_service
from app.services.ct_watch.engine import check_domain
from app.services.ct_watch.provider import CrtShProvider, CTProvider
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)

_MAX_LOOKUPS_PER_TICK = 3
_PAUSE_BETWEEN_LOOKUPS_SECONDS = 5.0


def _default_provider() -> CTProvider:
    return CrtShProvider()


async def _run_async(
    provider: CTProvider | None = None, *, pause: float = _PAUSE_BETWEEN_LOOKUPS_SECONDS
) -> dict[str, Any]:
    provider = provider or _default_provider()
    async with task_session() as db:
        ps = await db.get(PlatformSettings, 1)
        if ps is not None and ps.maintenance_mode_enabled:
            return {"status": "maintenance"}
        now = datetime.now(UTC)
        due = list(
            (
                await db.execute(
                    select(CTWatchDomain)
                    .where(
                        CTWatchDomain.enabled.is_(True),
                        or_(
                            CTWatchDomain.next_check_at.is_(None),
                            CTWatchDomain.next_check_at <= now,
                        ),
                    )
                    .order_by(CTWatchDomain.next_check_at.asc().nulls_first(), CTWatchDomain.id)
                    .limit(_MAX_LOOKUPS_PER_TICK)
                )
            )
            .scalars()
            .all()
        )
        checked = failed = alerts_opened = new_certs = 0
        for i, watch in enumerate(due):
            if i:
                await asyncio.sleep(pause)
            try:
                result = await check_domain(db, watch, provider)
                if result.ok and (result.new_certs or result.baselined):
                    db.add(
                        AuditLog(
                            user_display_name="<system>",
                            auth_source="system",
                            action="ct-watch-lookup",
                            resource_type="ct_watch",
                            resource_id=str(watch.id),
                            resource_display=watch.domain,
                            result="success",
                            new_value={
                                "new_certificates": result.new_certs,
                                "alerts_opened": result.alerts_opened,
                                "baseline": result.baselined,
                            },
                        )
                    )
                await db.commit()
            except Exception as exc:  # noqa: BLE001 — isolate one bad domain
                await db.rollback()
                logger.warning("ct_watch_domain_failed", domain=watch.domain, error=str(exc))
                failed += 1
                continue
            checked += 1
            failed += 0 if result.ok else 1
            new_certs += result.new_certs
            alerts_opened += result.alerts_opened
            await alert_service.deliver_deferred(db, result.pending)
        return {
            "status": "ran" if due else "idle",
            "checked": checked,
            "failed": failed,
            "new_certificates": new_certs,
            "alerts_opened": alerts_opened,
        }


@celery_app.task(name="app.tasks.ct_watch.check_due_domains", bind=True)
@module_gated("security.ct_watch")
def check_due_domains(self: object) -> dict[str, Any]:  # type: ignore[type-arg]
    return asyncio.run(_run_async())
