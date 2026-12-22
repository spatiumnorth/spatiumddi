"""IP discovery Celery tasks (issue #23).

Three tasks:

* ``run_subnet_discovery`` — single-subnet pass: sweeps the subnet
  (ping + ARP), folds live hosts into IPAM via
  ``services.ipam.discovery.reconcile_subnet``, stamps
  ``Subnet.last_discovery_at``, and writes an audit row with the
  per-bucket counters.
* ``dispatch_due_subnets`` — beat-fired every 60 s. Queues a
  ``run_subnet_discovery`` per subnet whose ``discovery_enabled`` is
  set and whose ``last_discovery_at`` is older than its per-subnet
  ``discovery_interval_minutes`` (gating in the task, not in beat, so
  interval changes in the UI take effect without restarting beat —
  same pattern as the SNMP poller and the IPAM↔DNS auto-sync).
* No janitor here — discovered rows are reclaimed by the stale-IP
  sweep (#45) / the existing trash + lease-cleanup paths.

Idempotent + safe to retry: a re-run over the same wire data only
refreshes ``last_seen_at``.
"""

from __future__ import annotations

import asyncio
import math
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.core.task_lock import single_flight
from app.db import task_connect_args
from app.models.audit import AuditLog
from app.models.ipam import Subnet
from app.services.ipam.discovery import pack_ranges, reconcile_subnet, sweep_subnet
from app.services.ipam.probe_policy import resolve_probe_policy
from app.services.ipam.sweep_budget import SweepBusy

logger = structlog.get_logger(__name__)

# Namespace for the per-subnet discovery advisory lock (#515). The second key
# is hashtext(subnet_id); this int just separates the keyspace from any other
# two-int advisory lock in the app.
_DISCOVERY_LOCK_NS = 0x1DA_D15C  # "IPAM DISC"


# Longest a sweep holds its worker slot waiting for other sweeps before its first
# ping; past that it is queued again instead (#6123).
_MAX_START_WAIT_S = 15.0
_MAX_BUSY_DEFERS = 1000


async def _run_subnet_discovery_async(
    subnet_id_str: str, dispatched_at: str | None = None
) -> dict[str, Any]:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        subnet_id = uuid.UUID(subnet_id_str)
    except (ValueError, TypeError):
        return {"status": "skipped", "reason": "bad_subnet_id"}
    try:
        async with factory() as db:
            # Per-subnet session advisory lock: the dispatcher gates on
            # last_discovery_at, which is only stamped at completion, so a sweep
            # slower than the 60s beat tick gets re-dispatched while still
            # running — two runs then race to insert the same discovered IP and
            # collide on uq_ip_address_subnet_address, aborting one whole commit.
            # try-lock and bow out if another run holds it (#515). Released when
            # engine.dispose() closes the connection in the finally below.
            locked = await db.scalar(
                text("SELECT pg_try_advisory_lock(:ns, hashtext(:sid))"),
                {"ns": _DISCOVERY_LOCK_NS, "sid": subnet_id_str},
            )
            if not locked:
                logger.info("ipam.discovery.already_running", subnet_id=subnet_id_str)
                return {"status": "skipped", "reason": "already_running"}
            # Subnet.id is UUID(as_uuid=True) — pass a real UUID, not the
            # raw string, so the bind is unambiguous on asyncpg/psycopg
            # (matches the convention in the other Celery tasks).
            subnet = await db.get(Subnet, subnet_id)
            if subnet is None or subnet.deleted_at is not None:
                return {"status": "skipped", "reason": "subnet_missing"}

            # Duplicate queued by the dispatcher while an earlier sweep ran
            # (#4432). ``single_flight`` defers such a copy until the lock
            # frees, then it would run a full repeat sweep — one per 60 s tick
            # the first sweep took. The dispatcher stamps ``dispatched_at``; a
            # sweep that finished after that moment already did this copy's
            # work. On-demand runs pass no stamp and always sweep.
            if dispatched_at is not None and subnet.last_discovery_at is not None:
                try:
                    queued_at = datetime.fromisoformat(dispatched_at)
                except ValueError:
                    queued_at = None
                if queued_at is not None and subnet.last_discovery_at >= queued_at:
                    logger.info("ipam.discovery.no_longer_due", subnet_id=subnet_id_str)
                    return {"status": "skipped", "reason": "no_longer_due"}

            # Fragile-device suppression (#722). Checked here rather than
            # only in the dispatcher because on-demand runs and re-tried
            # tasks reach this function directly — the sweep must not be
            # reachable by any path that skipped the gate. Stamp
            # last_discovery_at so a flagged-but-still-enabled subnet
            # doesn't get re-queued every 60 s tick, and record the
            # reason on the audit row so the operator can see the sweep
            # is being deliberately withheld rather than silently failing.
            probe = await resolve_probe_policy(db, subnet)
            if probe.blocked:
                subnet.last_discovery_at = datetime.now(UTC)
                db.add(
                    AuditLog(
                        user_id=None,
                        user_display_name="system",
                        auth_source="system",
                        action="discover",
                        resource_type="subnet",
                        resource_id=str(subnet.id),
                        resource_display=str(subnet.network),
                        result="skipped",
                        new_value={"skipped": "do_not_probe", **probe.as_dict()},
                    )
                )
                await db.commit()
                logger.info(
                    "ipam.discovery.skipped_do_not_probe",
                    subnet_id=subnet_id_str,
                    network=str(subnet.network),
                    source=probe.source,
                )
                # ``reason`` stays the machine-readable skip code, as on
                # every other skip path here; the verdict rides in its own
                # key so its free-text ``reason`` cannot shadow it.
                return {
                    "status": "skipped",
                    "reason": "do_not_probe",
                    "do_not_probe": probe.as_dict(),
                }

            try:
                sweep = await sweep_subnet(str(subnet.network), max_start_wait=_MAX_START_WAIT_S)
            except SweepBusy as busy:
                logger.info(
                    "ipam.discovery.deferred", subnet_id=subnet_id_str, wait_s=round(busy.wait)
                )
                return {"status": "deferred", "reason": "sweeps_busy", "wait": busy.wait}
            if sweep is None:
                # IPv6 or larger than MAX_SWEEP_HOSTS — stamp the run so
                # the dispatcher doesn't re-pick it every tick, but do no
                # writes.
                subnet.last_discovery_at = datetime.now(UTC)
                await db.commit()
                logger.info(
                    "ipam.discovery.skipped_unsweepable",
                    subnet_id=subnet_id_str,
                    network=str(subnet.network),
                )
                return {"status": "skipped", "reason": "unsweepable"}

            counts = await reconcile_subnet(db, subnet, sweep)
            subnet.last_discovery_at = datetime.now(UTC)
            db.add(
                AuditLog(
                    user_id=None,
                    user_display_name="system",
                    auth_source="system",
                    action="discover",
                    resource_type="subnet",
                    resource_id=str(subnet.id),
                    resource_display=str(subnet.network),
                    result="success",
                    new_value={
                        "alive": len(sweep.alive),
                        "method": "icmp" if sweep.icmp_used else "tcp",
                        # The reconciliation report reads these back (#6038).
                        **(
                            {"not_probed": pack_ranges(sweep.not_probed)}
                            if sweep.not_probed
                            else {}
                        ),
                        **counts,
                    },
                )
            )
            await db.commit()
            logger.info(
                "ipam.discovery.subnet_done",
                subnet_id=subnet_id_str,
                network=str(subnet.network),
                alive=len(sweep.alive),
                not_probed=len(sweep.not_probed),
                **counts,
            )
            return {"status": "ok", "alive": len(sweep.alive), **counts}
    finally:
        await engine.dispose()


@celery_app.task(
    name="app.tasks.ipam_discovery.run_subnet_discovery",
    bind=True,
    autoretry_for=(ConnectionError, OSError),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
@single_flight(lambda subnet_id_str, dispatched_at=None: subnet_id_str)
def run_subnet_discovery(
    self: Any, subnet_id_str: str, dispatched_at: str | None = None
) -> dict[str, Any]:
    """Sweep one subnet + reconcile. Invoked on-demand and by the beat
    dispatcher (which passes ``dispatched_at``, an ISO timestamp, so a copy
    queued behind a running sweep skips once that sweep has stamped the
    subnet — #4432)."""
    outcome = asyncio.run(_run_subnet_discovery_async(subnet_id_str, dispatched_at))
    if outcome.get("status") == "deferred":
        raise self.retry(countdown=math.ceil(outcome["wait"]), max_retries=_MAX_BUSY_DEFERS)
    return outcome


async def _dispatch_due_async() -> int:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    queued = 0
    skipped_do_not_probe = 0
    try:
        async with factory() as db:
            now = datetime.now(UTC)
            rows = list(
                (
                    await db.execute(
                        select(Subnet).where(
                            Subnet.discovery_enabled.is_(True),
                            Subnet.deleted_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for s in rows:
                interval = max(5, s.discovery_interval_minutes)
                due = s.last_discovery_at is None or s.last_discovery_at <= now - timedelta(
                    minutes=interval
                )
                if not due:
                    continue
                # Don't even queue a suppressed subnet (#722). The task
                # re-checks and would bail anyway; skipping here keeps a
                # flagged estate from generating a worker task per subnet
                # per interval forever, and leaves last_discovery_at
                # untouched so nothing looks like it ran.
                if (await resolve_probe_policy(db, s)).blocked:
                    skipped_do_not_probe += 1
                    continue
                try:
                    run_subnet_discovery.delay(str(s.id), now.isoformat())
                    queued += 1
                except Exception as exc:  # noqa: BLE001 — broker down? give up quietly
                    logger.warning("ipam.discovery.dispatch_enqueue_failed", error=str(exc))
                    break
        if skipped_do_not_probe:
            logger.info(
                "ipam.discovery.dispatch_skipped_do_not_probe",
                skipped=skipped_do_not_probe,
            )
        return queued
    finally:
        await engine.dispose()


@celery_app.task(name="app.tasks.ipam_discovery.dispatch_due_subnets", bind=True)
def dispatch_due_subnets(self: Any) -> int:  # noqa: ARG001
    """Beat-fired sweep — queues ``run_subnet_discovery`` per due subnet."""
    return asyncio.run(_dispatch_due_async())


__all__ = ["run_subnet_discovery", "dispatch_due_subnets"]
