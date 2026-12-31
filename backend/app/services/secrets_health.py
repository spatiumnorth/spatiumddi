"""The stored result of the unreadable-secrets check (#7259).

The check decrypts every stored secret, so it does not run per page load: a
beat task runs it every few minutes (and once when the worker starts), the
console reads the result kept in Redis, and "Check again" and the upgrade
preflight run it on demand.

A check that could not run is ``failed``, never ``ok``. It keeps what the last
finished check found, so a passing database error does not make a warning
disappear.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Literal

import structlog
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.redis_client import make_async_redis
from app.services.encrypted_health import scan_encrypted

logger = structlog.get_logger(__name__)

REDIS_KEY = "spatium:secrets-health"

# Beat runs the check every 10 minutes. A result older than this means the
# schedule has stopped, and the result can no longer be trusted.
STALE_AFTER = timedelta(hours=1)


class UnreadableSecret(BaseModel):
    kind: str
    name: str
    field: str
    remedy: str
    appliance_ca: bool = False


class SecretsHealth(BaseModel):
    # ok: every value checked can be read. affected: some cannot.
    # failed: the check did not run, so nothing is known.
    state: Literal["ok", "affected", "failed"]
    # When the findings below were made; None when no check ever finished.
    checked_at: datetime | None = None
    affected: int = 0
    items: list[UnreadableSecret] = []
    appliance_ca: bool = False
    # ``table.column`` with more rows than were checked: coverage is partial.
    truncated: list[str] = []


async def _load() -> SecretsHealth | None:
    """The stored result. Raises when Redis cannot be read."""
    client = make_async_redis(settings.redis_url, socket_timeout=2)
    try:
        raw = await client.get(REDIS_KEY)
    finally:
        await client.aclose()
    return SecretsHealth.model_validate_json(raw) if raw else None


async def _store(report: SecretsHealth) -> None:
    client = make_async_redis(settings.redis_url, socket_timeout=2)
    try:
        await client.set(REDIS_KEY, report.model_dump_json())
    except Exception as exc:  # noqa: BLE001 — the caller still gets the report
        logger.warning("secrets_health_store_failed", error=str(exc))
    finally:
        await client.aclose()


async def run_check(db: AsyncSession) -> SecretsHealth:
    """Run the check now and keep the result."""
    try:
        scan = await scan_encrypted(db)
    except Exception as exc:  # noqa: BLE001 — reported as ``failed``
        # The class only: a driver's message can quote row contents.
        logger.warning("secrets_health_check_failed", error_class=type(exc).__name__)
        await db.rollback()
        try:
            previous = await _load()
        except Exception:  # noqa: BLE001 — nothing to carry over
            previous = None
        report = (previous or SecretsHealth(state="failed")).model_copy(update={"state": "failed"})
    else:
        report = SecretsHealth(
            state="affected" if scan.affected else "ok",
            checked_at=datetime.now(UTC),
            affected=scan.affected,
            items=[UnreadableSecret(**asdict(i)) for i in scan.items],
            appliance_ca=any(i.appliance_ca for i in scan.items),
            truncated=scan.truncated,
        )
    await _store(report)
    return report


async def current(db: AsyncSession) -> SecretsHealth:
    """The stored result; runs the check only when there is none yet."""
    try:
        report = await _load()
    except Exception as exc:  # noqa: BLE001 — Redis down or a bad entry
        logger.warning("secrets_health_read_failed", error_class=type(exc).__name__)
        return SecretsHealth(state="failed")
    if report is None:
        return await run_check(db)
    if report.checked_at and datetime.now(UTC) - report.checked_at > STALE_AFTER:
        return report.model_copy(update={"state": "failed"})
    return report
