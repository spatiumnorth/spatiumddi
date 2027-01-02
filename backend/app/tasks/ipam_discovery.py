"""IP discovery Celery tasks (issue #23).

Three tasks:

* ``run_subnet_discovery`` — single-subnet pass: sweeps the subnet
  (ping + ARP), folds live hosts into IPAM via
  ``services.ipam.discovery.reconcile_subnet``, stamps
  ``Subnet.last_discovery_at``, and writes an audit row with the
  per-bucket counters.
* ``dispatch_due_subnets`` — beat-fired every 60 s, and again when a
  scheduled sweep ends. Queues ``run_subnet_discovery`` for subnets whose
  ``discovery_enabled`` is set and whose ``last_discovery_at`` is older than
  its per-subnet ``discovery_interval_minutes`` (gating in the task, not in
  beat, so interval changes in the UI take effect without restarting beat —
  same pattern as the SNMP poller and the IPAM↔DNS auto-sync), oldest first
  and only a few at a time (``sweep_queue``, #6123), fewer on a small worker
  (#6268).
* No janitor here — discovered rows are reclaimed by the stale-IP
  sweep (#45) / the existing trash + lease-cleanup paths.

Idempotent + safe to retry: a re-run over the same wire data only
refreshes ``last_seen_at``.
"""

from __future__ import annotations

import asyncio
import math
import uuid
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.core.task_lock import single_flight
from app.db import task_connect_args
from app.models.audit import AuditLog
from app.models.ipam import Subnet
from app.services.ipam.discovery import (
    DISCOVERY_LOCK_NS,
    SweepAborted,
    enumerate_hosts,
    pack_ranges,
    reconcile_subnet,
    sweep_subnet,
)
from app.services.ipam.probe_policy import ProbeVerdict, resolve_probe_policy
from app.services.ipam.sweep_budget import SweepBusy
from app.services.ipam.sweep_queue import SweepQueue

logger = structlog.get_logger(__name__)


# Longest an operator-asked sweep holds its worker slot waiting for other sweeps
# before its first ping; past that it is queued again instead (#6123). Scheduled
# sweeps wait where they are: only a few are ever out at once.
_MAX_START_WAIT_S = 15.0
_MAX_BUSY_DEFERS = 1000
# Skips after which the next due subnet can be queued at once: this one will
# not be picked straight up again.
_SETTLED_SKIPS = frozenset({"do_not_probe", "unsweepable"})


async def _mark_unfinished(db: AsyncSession, subnet_id: uuid.UUID, reason: str) -> None:
    """Record on the subnet that its latest sweep has not finished (#6268).

    A statement of its own rather than the loaded row: the subnet may have been
    deleted, and this is not an edit of it. Does not commit."""
    await db.execute(
        update(Subnet)
        .where(Subnet.id == subnet_id)
        .values(
            discovery_unfinished_at=datetime.now(UTC),
            discovery_unfinished_reason=reason,
            modified_at=Subnet.modified_at,
        )
        .execution_options(synchronize_session=False, include_deleted=True)
    )


def _unsweepable_reason(network: str) -> str:
    return "ipv6" if ":" in network else "too_large"


async def _skip_do_not_probe(
    db: AsyncSession, subnet: Subnet, probe: ProbeVerdict
) -> dict[str, Any]:
    """Record a sweep withheld by the flag (#722). ``last_discovery_at``
    stays: nothing was swept (#6268)."""
    await _mark_unfinished(db, subnet.id, "do_not_probe")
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
        subnet_id=str(subnet.id),
        network=str(subnet.network),
        source=probe.source,
    )
    # ``reason`` stays the machine-readable skip code, as on every other skip
    # path here; the verdict rides in its own key so its free-text ``reason``
    # cannot shadow it.
    return {"status": "skipped", "reason": "do_not_probe", "do_not_probe": probe.as_dict()}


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
    # The lock has a connection to itself, outside any transaction, so that the
    # session can commit before a sweep that may run for minutes (#6123).
    try:
        async with engine.connect() as lock_conn, factory() as db:
            await lock_conn.execution_options(isolation_level="AUTOCOMMIT")
            # Per-subnet session advisory lock: the dispatcher gates on
            # last_discovery_at, which is only stamped at completion, so a sweep
            # slower than the 60s beat tick gets re-dispatched while still
            # running — two runs then race to insert the same discovered IP and
            # collide on uq_ip_address_subnet_address, aborting one whole commit.
            # try-lock and bow out if another run holds it (#515). Released when
            # engine.dispose() closes the connection in the finally below.
            locked = await lock_conn.scalar(
                text("SELECT pg_try_advisory_lock(:ns, hashtext(:sid))"),
                {"ns": DISCOVERY_LOCK_NS, "sid": subnet_id_str},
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
            # reachable by any path that skipped the gate. The reason goes
            # on the subnet and an audit row, so the operator can see the
            # sweep is being deliberately withheld rather than silently
            # failing. The dispatcher does not queue a flagged subnet.
            probe = await resolve_probe_policy(db, subnet)
            if probe.blocked:
                return await _skip_do_not_probe(db, subnet, probe)

            scheduled = dispatched_at is not None
            stop: list[str | ProbeVerdict] = []
            was_enabled = subnet.discovery_enabled
            network = str(subnet.network)
            marked = False

            async def still_wanted() -> bool:
                # A session of its own: this one would hand back the rows it
                # already holds.
                nonlocal marked
                async with factory() as check:
                    row = await check.get(Subnet, subnet_id)
                    if row is None or row.deleted_at is not None:
                        stop.append("subnet_missing")
                    elif str(row.network) != network:
                        # Resized: these addresses are no longer the subnet's.
                        stop.append("subnet_resized")
                    elif scheduled and was_enabled and not row.discovery_enabled:
                        stop.append("discovery_disabled")
                    else:
                        verdict = await resolve_probe_policy(check, row)
                        if verdict.blocked:
                            stop.append(verdict)
                    # Asked before the first ping: from here a sweep that does
                    # not reach its end has to show, a killed worker's too.
                    if not stop and not marked:
                        await _mark_unfinished(check, subnet_id, "running")
                        await check.commit()
                        marked = True
                return not stop

            # Nothing is held open in the database while the sweep runs.
            await db.commit()
            try:
                sweep = await sweep_subnet(
                    network,
                    max_start_wait=None if scheduled else _MAX_START_WAIT_S,
                    first_in_line=not scheduled,
                    still_wanted=still_wanted,
                )
                if sweep is not None:
                    await still_wanted()  # deleted or resized since the last step?
                    if stop and stop[0] in ("subnet_missing", "subnet_resized"):
                        raise SweepAborted
            except SweepBusy as busy:
                logger.info(
                    "ipam.discovery.deferred", subnet_id=subnet_id_str, wait_s=round(busy.wait)
                )
                return {"status": "deferred", "reason": "sweeps_busy", "wait": busy.wait}
            except SweepAborted:
                why = stop[0]
                if isinstance(why, ProbeVerdict):
                    await db.refresh(subnet)
                    return await _skip_do_not_probe(db, subnet, why)
                await _mark_unfinished(db, subnet_id, why)
                await db.commit()
                logger.info("ipam.discovery.stopped", subnet_id=subnet_id_str, reason=why)
                return {"status": "skipped", "reason": why}
            await db.refresh(subnet)
            if sweep is None:
                # IPv6 or larger than MAX_SWEEP_HOSTS. Nothing was swept, so
                # there is no sweep time to show (earlier releases stamped one);
                # the reason is what keeps the dispatcher off the subnet.
                reason = _unsweepable_reason(str(subnet.network))
                subnet.last_discovery_at = None
                await _mark_unfinished(db, subnet_id, reason)
                await db.commit()
                logger.info(
                    "ipam.discovery.skipped_unsweepable",
                    subnet_id=subnet_id_str,
                    network=str(subnet.network),
                )
                return {"status": "skipped", "reason": "unsweepable"}

            counts = await reconcile_subnet(db, subnet, sweep)
            subnet.last_discovery_at = datetime.now(UTC)
            # The session's copy predates the mark, which another one wrote.
            await db.execute(
                update(Subnet)
                .where(Subnet.id == subnet_id)
                .values(discovery_unfinished_at=None, discovery_unfinished_reason=None)
                .execution_options(synchronize_session=False)
            )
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
    scheduled = dispatched_at is not None
    queue = SweepQueue()
    if scheduled and not queue.start(subnet_id_str):
        # More were queued than there are places: the dispatcher will ask again.
        queue.close()
        logger.info("ipam.discovery.no_place", subnet_id=subnet_id_str)
        return {"status": "skipped", "reason": "no_place"}
    try:
        with queue.renewing(subnet_id_str) if scheduled else nullcontext():
            outcome = asyncio.run(_run_subnet_discovery_async(subnet_id_str, dispatched_at))
    except Exception:
        if scheduled:
            queue.release(subnet_id_str, failed=True)
            queue.close()
        raise
    if outcome.get("status") == "deferred":
        raise self.retry(countdown=math.ceil(outcome["wait"]), max_retries=_MAX_BUSY_DEFERS)
    if scheduled:
        queue.release(subnet_id_str)
        queue.close()
        # The next due one can go now rather than at the next beat tick.
        if outcome.get("status") == "ok" or outcome.get("reason") in _SETTLED_SKIPS:
            try:
                dispatch_due_subnets.delay()
            except Exception as exc:  # noqa: BLE001 — the beat tick covers it
                logger.warning("ipam.discovery.dispatch_enqueue_failed", error=str(exc))
    return outcome


async def _dispatch_due_async() -> int:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    queued = 0
    skipped_do_not_probe = 0
    queue = SweepQueue()
    try:
        room = queue.room()
        if room == 0:
            return 0
        async with factory() as db:
            now = datetime.now(UTC)
            rows = list(
                (
                    await db.execute(
                        select(Subnet)
                        .where(
                            Subnet.discovery_enabled.is_(True),
                            Subnet.deleted_at.is_(None),
                        )
                        .order_by(Subnet.last_discovery_at.asc().nulls_first())
                    )
                )
                .scalars()
                .all()
            )
            for s in rows:
                if queued >= room:
                    break
                interval = max(5, s.discovery_interval_minutes)
                due = s.last_discovery_at is None or s.last_discovery_at <= now - timedelta(
                    minutes=interval
                )
                if not due or queue.waiting(str(s.id)):
                    continue
                # Marked as never sweepable, and still so (#6384): a resize to
                # a sweepable size brings it back.
                if s.discovery_unfinished_reason in ("ipv6", "too_large") and (
                    enumerate_hosts(str(s.network)) is None
                ):
                    continue
                # Don't even queue a suppressed subnet (#722). The task
                # re-checks and would bail anyway; skipping here keeps a
                # flagged estate from generating a worker task per subnet
                # per interval forever, and leaves last_discovery_at
                # untouched so nothing looks like it ran.
                if (await resolve_probe_policy(db, s)).blocked:
                    skipped_do_not_probe += 1
                    continue
                if not queue.take(str(s.id)):
                    continue  # another dispatcher got there first
                try:
                    run_subnet_discovery.delay(str(s.id), now.isoformat())
                    queued += 1
                except Exception as exc:  # noqa: BLE001 — broker down? give up quietly
                    queue.release(str(s.id))
                    logger.warning("ipam.discovery.dispatch_enqueue_failed", error=str(exc))
                    break
        if skipped_do_not_probe:
            logger.info(
                "ipam.discovery.dispatch_skipped_do_not_probe",
                skipped=skipped_do_not_probe,
            )
        return queued
    finally:
        queue.close()
        await engine.dispose()


@celery_app.task(name="app.tasks.ipam_discovery.dispatch_due_subnets", bind=True)
def dispatch_due_subnets(self: Any) -> int:  # noqa: ARG001
    """Beat-fired sweep — queues ``run_subnet_discovery`` for due subnets."""
    return asyncio.run(_dispatch_due_async())


__all__ = ["run_subnet_discovery", "dispatch_due_subnets"]
