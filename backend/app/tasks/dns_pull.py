"""Periodic "DNS server sync" task.

Fired every 60 seconds by Celery Beat. Gates on
``PlatformSettings.dns_pull_from_server_enabled`` (historical column name;
the feature is now two-way) + its interval, so the beat schedule stays
static while the UI can change cadence live.

Each run iterates every ``DNSZone`` whose primary server's driver supports
``pull_zone_records`` (today: ``windows_dns`` — BIND9 would need the same
driver method to participate and is left as a follow-up). For each such
zone we run the full bi-directional sync via
``sync_zone_with_server``:

  1. AXFR the server and additively import records missing from the DB.
  2. For every DB row not already on the wire, push it back via the
     driver's ``apply_record_change`` (RFC 2136 update).

Never deletes on either side. Idempotent: re-running is a no-op whenever
the two sides already agree.

A zone still waiting to be created at its hosted server is left out (#7266):
one of that name there is somebody's live zone until an operator takes it over.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.db import task_connect_args
from app.drivers.dns import get_driver
from app.models.audit import AuditLog
from app.models.dns import DNSServer, DNSZone
from app.models.settings import PlatformSettings
from app.services.feature_modules import is_module_enabled
from app.tasks._interval_gate import interval_skip
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)

_SINGLETON_ID = 1


# Audit-row bound on the refused-record detail (#5011): a server refusing a
# whole zone must not bloat the row; the rest is counted, not listed.
_AUDIT_DETAIL_CAP = 20
_AUDIT_DETAIL_LEN = 300


class _WaitsForCreate(Exception):
    """The zone is still to be created at its hosted primary (#7266)."""


def _primary_signature(primary: DNSServer) -> tuple[Any, ...]:
    """What a transfer from ``primary`` depends on; a change while the transfer
    ran voids its result. ``zone_resync_seq`` changes with a restore (#7319), and
    what was read before one must not be imported after it."""
    return (
        primary.id,
        primary.driver,
        primary.host,
        primary.port,
        primary.group_id,
        primary.zone_resync_seq,
    )


async def _sync_one_zone(
    session_factory: Any, zone_id: Any, *, deps: Any
) -> tuple[Any, DNSServer | None] | None:
    """Pull one zone with no session open, then apply it in a fresh one (#4808).

    The pull (AXFR, WinRM, the Technitium / cloud API) used to run on the
    sweep's one shared session, whose selects had opened a transaction before
    every wire call: a server that answered slowly held a pooled connection
    ``idle in transaction``. Now a read-only session resolves the primary and
    key and commits, the transfer runs with none open, and a fresh session
    re-reads the zone and primary and applies the result, dropping it when
    either was deleted, disabled or re-pointed meanwhile. The push phase
    commits what the pull wrote (and the serial) just before its provider
    call, so that call holds no transaction either.

    Returns ``(SyncResult, primary)``, or ``None`` when the zone is skipped.
    """
    from app.services.dns.agentless_held import waits_for_create  # noqa: PLC0415

    sync_zone_with_server, prepare_wire_read, fetch_wire, resolve_primary_server = deps
    async with session_factory() as db:
        zone = await db.get(DNSZone, zone_id)
        if zone is None:
            return None
        target = await resolve_primary_server(db, zone)
        if target is not None and await waits_for_create(db, zone, target):
            raise _WaitsForCreate
        wire = await prepare_wire_read(db, zone)
        signature = _primary_signature(wire.primary)
        zone_group = zone.group_id
        await db.commit()  # end the read transaction before the transfer

    await fetch_wire(wire)

    async with session_factory() as db:
        zone = await db.get(DNSZone, zone_id)
        if zone is None or zone.group_id != zone_group:
            return None
        primary = await resolve_primary_server(db, zone)
        if primary is None or not primary.is_enabled or _primary_signature(primary) != signature:
            return None
        wire.primary = primary  # bound to this session for the apply
        result = await sync_zone_with_server(db, zone, apply=True, wire=wire, before_send=db.commit)
        await db.commit()
        return result, primary


async def _run_sync() -> dict[str, Any]:
    # Deferred imports — keep celery-worker startup light and avoid pulling
    # in the FastAPI router graph.
    from app.services.dns.pull_from_server import (  # noqa: PLC0415
        fetch_wire,
        non_authoritative_reason,
        prepare_wire_read,
        sync_zone_with_server,
    )
    from app.services.dns.record_ops import resolve_primary_server  # noqa: PLC0415

    deps = (sync_zone_with_server, prepare_wire_read, fetch_wire, resolve_primary_server)

    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    try:
        # Plan under one short session: gate, interval, and which zones have a
        # primary whose driver can be pulled from. Nothing here touches the wire.
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dns"):
                return {"status": "disabled"}
            ps = await db.get(PlatformSettings, _SINGLETON_ID)
            if ps is None or not ps.dns_pull_from_server_enabled:
                return {"status": "disabled"}

            now = datetime.now(UTC)
            interval = timedelta(minutes=max(1, ps.dns_pull_from_server_interval_minutes))
            skip = interval_skip(now, ps.dns_pull_from_server_last_run_at, interval)
            if skip is not None:
                return skip

            zones = list((await db.execute(select(DNSZone))).scalars().all())

            planned: list[tuple[Any, str, DNSServer]] = []
            for zone in zones:
                # #3758 — forward / stub zones aren't held authoritatively.
                if non_authoritative_reason(zone) is not None:
                    continue
                # Resolve primary for this zone's group and check driver
                # supports the sync path. Skip silently otherwise —
                # agent-based drivers just aren't in scope for this
                # scheduler today.
                primary_res = await db.execute(
                    select(DNSServer)
                    .where(
                        DNSServer.group_id == zone.group_id,
                        DNSServer.is_primary.is_(True),
                    )
                    # A group holding two primaries (#2276's heal racing a
                    # promotion) must mis-pick, not raise MultipleResultsFound
                    # out of the whole sweep. Same cap every other lookup uses.
                    .order_by(DNSServer.created_at, DNSServer.id)
                    .limit(1)
                )
                primary = primary_res.scalar_one_or_none()
                if primary is None:
                    continue
                # User flipped the server off in the UI — don't sync it.
                if not primary.is_enabled:
                    continue
                driver = get_driver(primary.driver)
                if not hasattr(driver, "pull_zone_records"):
                    continue
                planned.append((zone.id, zone.name, primary))
            await db.commit()

        zones_scanned = 0
        zones_touched = 0
        zones_waiting = 0
        total_imported = 0
        total_pushed = 0
        total_push_errors = 0
        total_server_records = 0
        errors: list[str] = []
        push_error_details: list[str] = []
        push_error_detail_count = 0

        for zone_id, zone_name, planned_primary in planned:
            zones_scanned += 1
            try:
                outcome = await _sync_one_zone(session_factory, zone_id, deps=deps)
            except _WaitsForCreate:
                zones_waiting += 1
                continue
            except Exception as exc:  # noqa: BLE001 — don't let one zone poison the run
                errors.append(f"{zone_name}: {exc}")
                logger.warning(
                    "dns_sync_zone_failed",
                    zone=zone_name,
                    server=str(planned_primary.id),
                    driver=planned_primary.driver,
                    error=str(exc),
                )
                continue
            if outcome is None:
                continue  # deleted, disabled or re-pointed while it was read
            result, _primary = outcome

            total_server_records += result.pull.server_records
            total_imported += result.pull.imported
            total_pushed += result.push.pushed
            total_push_errors += len(result.push.push_errors)
            # #5011 — name what the server refused, not just how many.
            for err in result.push.push_errors:
                push_error_detail_count += 1
                if len(push_error_details) < _AUDIT_DETAIL_CAP:
                    push_error_details.append(
                        f"{zone_name} @ {planned_primary.name}: {err}"[:_AUDIT_DETAIL_LEN]
                    )
            if result.pull.imported or result.push.pushed:
                zones_touched += 1

        async with session_factory() as db:
            ps = await db.get(PlatformSettings, _SINGLETON_ID)
            if ps is not None:
                ps.dns_pull_from_server_last_run_at = now

            if total_imported or total_pushed or total_push_errors or errors:
                db.add(
                    AuditLog(
                        user_display_name="<system>",
                        auth_source="system",
                        action="dns-server-sync",
                        resource_type="platform",
                        resource_id=str(_SINGLETON_ID),
                        resource_display="auto-sync",
                        result=("error" if (errors or total_push_errors) else "success"),
                        new_value={
                            "imported": total_imported,
                            "pushed": total_pushed,
                            "push_errors": total_push_errors,
                            "zones_touched": zones_touched,
                            "zones_scanned": zones_scanned,
                            "zones_waiting_for_create": zones_waiting,
                            "server_records": total_server_records,
                            "errors": errors[:20],
                            # Zone, server, record, type and the server's own
                            # error, capped; the remainder is counted.
                            "push_error_details": push_error_details,
                            "push_error_details_more": (
                                push_error_detail_count - len(push_error_details)
                            ),
                        },
                    )
                )
            await db.commit()

        logger.info(
            "dns_server_sync_completed",
            imported=total_imported,
            pushed=total_pushed,
            push_errors=total_push_errors,
            zones_touched=zones_touched,
            zones_scanned=zones_scanned,
            zones_waiting_for_create=zones_waiting,
            server_records=total_server_records,
            error_count=len(errors),
        )
        return {
            "status": "ran",
            "imported": total_imported,
            "pushed": total_pushed,
            "push_errors": total_push_errors,
            "zones_touched": zones_touched,
            "zones_scanned": zones_scanned,
            "zones_waiting_for_create": zones_waiting,
            "server_records": total_server_records,
            "errors": len(errors),
        }
    finally:
        await engine.dispose()


# Celery task name kept stable for backward-compatibility with any deployed
# beat schedule / in-flight messages from the pull-only era.
@celery_app.task(name="app.tasks.dns_pull.auto_pull_dns_from_servers", bind=True)
@module_gated("core.dns")
def auto_pull_dns_from_servers(self: object) -> dict[str, Any]:  # type: ignore[type-arg]
    """Celery beat entrypoint — fires every 60 s; the task itself checks
    the platform-settings gate and the per-run interval. Runs the full
    bi-directional sync (pull + push) per zone."""
    try:
        return asyncio.run(_run_sync())
    except Exception as exc:  # noqa: BLE001
        logger.exception("dns_server_sync_failed", error=str(exc))
        raise
