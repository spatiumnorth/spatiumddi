"""DHCP server health check Celery tasks.

Two code paths:

* **Agent-based drivers** (``kea``): trust the agent heartbeat.
  ``agent_last_seen`` is stamped by ``POST /api/v1/dhcp/servers/{id}/heartbeat``;
  if it's fresh we flip status to ``active``, otherwise ``unreachable``.
* **Agentless drivers** (``windows_dhcp``, ``fortigate``): the control plane
  has to do the poking itself. We call ``driver.health_check(server)`` — a
  WinRM round-trip (``Get-DhcpServerVersion``) for Windows, a REST probe (list
  interfaces) for FortiGate — and flip status based on the boolean result.

Either way, ``last_health_check_at`` is always stamped so the dashboard shows
an up-to-date timestamp instead of the "never checked" placeholder.

Uses a per-task async engine + session factory (see
``app.tasks.dhcp_pull_leases`` for the same pattern). Re-using the shared
``AsyncSessionLocal`` from worker code ties its asyncpg connections to the
first event loop that touches it, which causes "Future attached to a
different loop" errors across concurrent Celery tasks.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.db import task_connect_args
from app.drivers.dhcp import get_driver, is_agentless
from app.models.dhcp import DHCPServer
from app.models.settings import PlatformSettings
from app.services.agents.daemon_state import forget_stale_ok
from app.services.dhcp.server_removal import overdue_removals, start_removals
from app.services.feature_modules import is_module_enabled
from app.tasks._interval_gate import interval_skip
from app.tasks.module_gate import module_gated

# If agent hasn't heartbeat'd in this long, mark unreachable.
AGENT_STALE_AFTER = timedelta(seconds=120)

logger = structlog.get_logger(__name__)


async def _probe_agentless(server: DHCPServer) -> tuple[bool, str | None]:
    """The driver round trip for an agentless server, with no session open.

    Any exception from get_driver / health_check is surfaced as unreachable.
    Returns ``(ok, error)``. A driver that reports a failure as ``(False,
    message)`` instead of raising (the Windows driver does) has its message
    returned as the error, so the worker log says why the server is
    unreachable.
    """
    try:
        driver = get_driver(server.driver)
        ok, msg = await driver.health_check(server)
        return ok, None if ok else (msg or "health check failed")
    except Exception as exc:  # noqa: BLE001 — surface any driver error
        return False, str(exc)


async def _check_health(server_id: uuid.UUID) -> None:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dhcp"):
                return
            server = await db.get(DHCPServer, server_id)
            if server is None:
                return

            now = datetime.now(UTC)

            # Issue #182: skip the health probe entirely for paused
            # servers. Status stays at whatever it was at pause time;
            # the UI's amber Maintenance chip is the operator-visible
            # signal while the server is intentionally offline.
            if server.maintenance_mode:
                server.last_health_check_at = now
                await db.commit()
                logger.info(
                    "dhcp_health_skipped_maintenance",
                    server_id=str(server_id),
                    host=server.host,
                )
                return

            agentless = is_agentless(server.driver)
            if agentless:
                # #4775 — end the read transaction before the network call.
                # A WinRM host that answers nothing holds it open for the whole
                # timeout, and an ``idle in transaction`` session keeps
                # AccessShareLock on dhcp_server, which a migration's ALTER
                # TABLE waits behind. ``expire_on_commit=False`` leaves the row
                # readable for the driver; the result is written by a fresh
                # session below.
                await db.commit()
            else:
                # Agent-based: trust the heartbeat.
                last_seen = server.agent_last_seen
                if last_seen is not None and (now - last_seen) <= AGENT_STALE_AFTER:
                    server.status = "active"
                else:
                    server.status = "unreachable"
                    # #2961 — no heartbeat, so no current daemon state: the
                    # last ``ok`` is not evidence of anything any more.
                    forget_stale_ok(server)
                server.last_health_check_at = now
                await db.commit()
                logger.info(
                    "dhcp_health_checked",
                    server_id=str(server_id),
                    driver=server.driver,
                    agentless=False,
                    status=server.status,
                    host=server.host,
                )
                return

        # Agentless: ask the driver to round-trip against the server, with no
        # session open. We still stamp the check timestamp on failure so the
        # dashboard reflects that we did try.
        ok, error = await _probe_agentless(server)
        if error is not None:
            logger.warning(
                "dhcp_health_driver_probe_failed",
                server_id=str(server_id),
                driver=server.driver,
                host=server.host,
                error=error,
            )

        async with session_factory() as db:
            # The server may have been deleted (or the subsystem switched
            # off) while the probe ran.
            fresh = await db.get(DHCPServer, server_id)
            if fresh is None or fresh.maintenance_mode:
                return
            fresh.status = "active" if ok else "unreachable"
            fresh.last_health_check_at = datetime.now(UTC)
            await db.commit()
            logger.info(
                "dhcp_health_checked",
                server_id=str(server_id),
                driver=fresh.driver,
                agentless=True,
                status=fresh.status,
                host=fresh.host,
            )
    finally:
        await engine.dispose()


@celery_app.task(
    name="app.tasks.dhcp_health.check_dhcp_server_health",
    bind=True,
    max_retries=3,
    acks_late=True,
)
def check_dhcp_server_health(self: object, server_id: str) -> None:  # type: ignore[type-arg]
    """Idempotent single-server health check."""
    try:
        asyncio.run(_check_health(uuid.UUID(server_id)))
    except Exception as exc:  # noqa: BLE001
        logger.warning("dhcp_health_check_error", server_id=server_id, error=str(exc))
        raise self.retry(exc=exc, countdown=30) from exc  # type: ignore[attr-defined]


async def _check_many(server_ids: list[uuid.UUID]) -> None:
    """Check agentless servers concurrently inside one worker process (#4829).

    Each probe spends its connect bound (10 s) on a host that answers nothing,
    so N dead servers as N queued tasks hold a worker process for N x 10 s and
    the event outbox and sweeps behind them wait. Gathered, the batch costs
    one bound. One probe failing never stops the others.
    """
    results = await asyncio.gather(
        *(_check_health(sid) for sid in server_ids), return_exceptions=True
    )
    for sid, res in zip(server_ids, results, strict=True):
        if isinstance(res, BaseException):
            logger.warning("dhcp_health_check_error", server_id=str(sid), error=str(res))


@celery_app.task(
    name="app.tasks.dhcp_health.check_agentless_dhcp_servers_health",
    acks_late=True,
)
def check_agentless_dhcp_servers_health(server_ids: list[str]) -> None:
    """Idempotent batch health check for agentless servers (#4829)."""
    asyncio.run(_check_many([uuid.UUID(s) for s in server_ids]))


async def _enqueue_all() -> None:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dhcp"):
                return
            # #6977: a server marked for removal whose task was never started
            # (the broker was away) or failed would stay "Removing…" for good.
            overdue = await overdue_removals(db)
            if overdue:
                logger.warning("dhcp_server_removal_overdue", servers=[str(sid) for sid in overdue])
                await start_removals(overdue)
            result = await db.execute(
                select(DHCPServer.id, DHCPServer.driver).where(DHCPServer.removing_at.is_(None))
            )
            rows = [(str(row[0]), row[1]) for row in result.all()]
            # #4759 — agent-based servers are judged from the heartbeat they
            # already sent (no round trip), so they are evaluated on every
            # tick. Agentless ones cost a WinRM / REST session each and are
            # gated on the operator's interval.
            ids = [sid for sid, drv in rows if not is_agentless(drv)]
            agentless = [sid for sid, drv in rows if is_agentless(drv)]
            due_agentless: list[str] = []
            if agentless:
                ps = await db.get(PlatformSettings, 1)
                now = datetime.now(UTC)
                interval = timedelta(seconds=max(60, ps.dhcp_health_interval_seconds if ps else 60))
                if ps is None or interval_skip(now, ps.dhcp_health_last_run_at, interval) is None:
                    due_agentless = agentless
                    if ps is not None:
                        ps.dhcp_health_last_run_at = now
                        await db.commit()
    finally:
        await engine.dispose()
    for sid in ids:
        check_dhcp_server_health.delay(sid)
    # #4829 — one task for every due agentless server, probed concurrently.
    if due_agentless:
        check_agentless_dhcp_servers_health.delay(due_agentless)


@celery_app.task(name="app.tasks.dhcp_health.check_all_dhcp_servers_health", bind=True)
@module_gated("core.dhcp")
def check_all_dhcp_servers_health(self: object) -> None:  # type: ignore[type-arg]
    """Fan-out task — enqueues one health check per registered DHCP server.

    Scheduled every 60s by Celery beat (see app.celery_app). Agent-based
    servers are enqueued on every tick; agentless servers only once
    ``PlatformSettings.dhcp_health_interval_seconds`` has elapsed (#4759).
    """
    asyncio.run(_enqueue_all())
