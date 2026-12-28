"""Sweep expired DHCP leases and their mirrored IPAM rows.

Also the backstop the other way round (#2580): an ``available`` IPAM row whose
address a live lease holds becomes that lease's mirror
(``_remirror_live_leases``).

Lease events from the agent already mirror active leases into IPAM (status='dhcp',
auto_from_lease=True) and remove them on explicit expired/released events. But
agents can miss events (container restart, lease_cmds hook drop), so we also
run a periodic sweep: any lease whose ``expires_at < now - grace`` gets marked
expired and its IPAM row (if auto_from_lease) removed. Leases known only from a
server waiting for approval are left alone (``lease_held_back``). A backlog (the
DHCP server was off for longer than its leases last) goes a batch at a time, so
the agents' lease reports go on beside it (#6447).
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
import uuid
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.celery_app import celery_app
from app.core.db_transient import is_transient_db_error
from app.db import task_session, task_sessionmaker
from app.models.audit import AuditLog
from app.models.dhcp import DHCPLease
from app.services.dhcp.lease_cleanup import (
    _load_subnet_cache,
    _resolve_lease_subnet_id,
    address_still_held,
    lease_held_back,
    tear_down_scope_leases,
    trashed_scopes_with_leases,
)
from app.services.dhcp.lease_history import RecordedLeaseEnds
from app.services.dhcp.normalize import norm_ip
from app.services.dns.record_ops import purge_trashed_address_records

# The subnet resolvers now live in services/dhcp/lease_cleanup.py (so a service no
# longer imports *up* from a task — servers.py:delete_lease used to); the sweep
# imports them back here.
from app.services.e911.address_bindings import keep_row_if_registered
from app.services.feature_modules import is_module_enabled
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import (
    lock_mirror_rows,
    lock_zones_for_addresses,
)
from app.tasks._system_audit import add_system_audit
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)

# How long past expires_at before we clean up. Covers small clock skew and
# the agent's lease-event batch interval.
EXPIRY_GRACE = timedelta(minutes=5)

# How long a lease may sit in ``expired`` before the row itself is hard-deleted.
# Agent-based (Kea) drivers have no absence-delete reconciler — pull_leases only
# runs for agentless drivers, and the agent's ended-lease branch drops just
# the IPAM mirror — so ended lease rows (``expired``, and ``released`` /
# ``declined``, #6051) would otherwise linger in the DHCP view forever (#478).
# Counted from the lease's expiry, and kept generous so a recent end stays
# visible for a day. The end is in lease history (kept for
# ``dhcp_lease_history_retention_days``) before the live row goes: whoever saw
# it end wrote it, and the sweep writes it for a row nobody did. A renewal just
# creates a fresh active row.
EXPIRED_DELETE_GRACE = timedelta(hours=24)

# The ended states the second pass deletes.
_ENDED_STATES = ("expired", "released", "declined")

# Leases the expiry pass takes per transaction (#6447). A lease report locks
# its leases first, so it waits while a batch holds one of them: about 100 ms a
# lease with DDNS on, as for ``SCOPE_DELETE_BATCH``. In one transaction, a
# backlog of 4,800 leases was held for 164 s, and the API answered 503 to the
# reports of that DHCP server, which it gives 30 s.
EXPIRY_BATCH = 25

# How long the pass then holds nothing. A report that waited for a batch locks
# the rest of its leases once that batch commits; without a pause the next
# batch can take one of them first, and the report waits again. On a busy
# machine that still happened with 20 ms, and no longer with 50 ms.
EXPIRY_BATCH_PAUSE_S = 0.05

# How long one run goes on taking batches; the rest goes on the next run. The
# timer starts a run every 300 s, and two more passes follow this one, the last
# with 60 s of its own (``SWEEP_TRASHED_SCOPE_BUDGET_S``): a run still working
# when the next one starts would only have the two wait for each other's rows.
EXPIRY_BUDGET_S = 180.0

# Leases one run looks at, whatever its speed: their ids are read up front.
EXPIRY_MAX_PER_RUN = 100_000

# How many failures one run logs (#6737), each with its leases. A fault in the
# code can hit every lease there is.
EXPIRY_FAILURES_LOGGED = 50


def _write_order(subnet_id: Any, address: Any) -> tuple[str, int, int, str]:
    """(subnet id string, address version, int address): lease-events' order (#3601)."""
    key = str(subnet_id) if subnet_id is not None else ""
    ip = norm_ip(str(address))
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return (key, 0, 0, ip)
    return (key, addr.version, int(addr), ip)


# Bind parameters per statement in the mirror lookups below: asyncpg refuses a
# statement with more than 32,767.
_MIRROR_LOOKUP_CHUNK = 1000


@dataclass
class _ExpiryRun:
    """What one run of the expiry pass has committed so far."""

    cleaned: int = 0  # mirrored IPAM rows removed
    deleted: int = 0  # ended lease rows hard-deleted
    freed_addresses: list[str] = field(default_factory=list)
    left: int = 0  # leases that ran out and stay: not looked at, or failed
    failed: int = 0  # those of them that failed
    error: Exception | None = None  # the first failure, while a lease of it may stay


def _ran_out(cutoff: datetime, delete_cutoff: datetime) -> ColumnElement[bool]:
    """The leases the expiry pass takes: marked active past their expiry and
    its grace, or ended and past the longer grace."""
    return and_(
        DHCPLease.expires_at.is_not(None),
        # A server waiting for approval (or just approved) cannot say
        # what became of its leases: leave them and their mirrors.
        ~lease_held_back(),
        or_(
            # A declined lease holds its mirror until Kea's probation
            # is over (#6096), which is its expiry.
            and_(
                DHCPLease.state.in_(("active", "declined")),
                DHCPLease.expires_at < cutoff,
            ),
            and_(
                DHCPLease.state.in_(_ENDED_STATES),
                DHCPLease.expires_at < delete_cutoff,
            ),
        ),
    )


async def _expire_leases(run: _ExpiryRun) -> None:
    """Expire the leases that ran out, a batch per transaction (#6447).

    What a batch did is added to ``run`` once it is committed, so ``run`` is
    right however the pass ends: done, at its time budget, or in an error
    (``_sweep`` audits it either way).

    Which leases ran out is read once, without a lock. A batch looks at its own
    again under their locks, so one that was renewed meanwhile is left alone,
    and one that ran out meanwhile goes on the next run. The oldest go first: a
    run that is cut short leaves the newest, not the same ones every time.

    A lease that fails must not stop the others (#6737): every run would come
    to it first again. The leases of a batch that failed are taken once more,
    one at a time, so that only the one at fault stays. They wait until every
    batch has had its turn, so however many leases fail, they use up what is
    left of the run's time and not the time of the others. ``run.error`` keeps
    the first failure for the caller to raise. When the database is gone, the
    run ends there.
    """
    now = datetime.now(UTC)
    delete_cutoff = now - EXPIRED_DELETE_GRACE
    ran_out = _ran_out(now - EXPIRY_GRACE, delete_cutoff)
    deadline = time.monotonic() + EXPIRY_BUDGET_S
    async with task_sessionmaker() as new_session:
        async with new_session() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dhcp"):
                return
            found = (
                await db.execute(
                    select(DHCPLease.id, DHCPLease.ip_address, func.count().over())
                    .where(ran_out)
                    .order_by(DHCPLease.expires_at, DHCPLease.id)
                    .limit(EXPIRY_MAX_PER_RUN)
                )
            ).all()
            if not found:
                return
            # Load the subnet list once for the longest-prefix fallback in
            # _resolve_lease_subnet_id instead of re-querying per stale lease.
            subnet_cache = await _load_subnet_cache(db)
        run.left = found[0][2]
        leases = [(lease_id, str(address)) for lease_id, address, _total in found]
        batches = deque(
            leases[start : start + EXPIRY_BATCH] for start in range(0, len(leases), EXPIRY_BATCH)
        )
        started, failures = False, 0
        while batches:
            if started:
                if time.monotonic() >= deadline:
                    return
                await asyncio.sleep(EXPIRY_BATCH_PAUSE_S)
            started = True
            batch = batches.popleft()
            try:
                cleaned, deleted, freed = await _expire_batch(
                    new_session,
                    [lease_id for lease_id, _address in batch],
                    ran_out,
                    delete_cutoff,
                    subnet_cache,
                )
            except Exception as exc:
                if is_transient_db_error(exc):
                    raise
                failures += 1
                if failures <= EXPIRY_FAILURES_LOGGED:
                    logger.warning(
                        "dhcp_lease_sweep_batch_failed",
                        lease_ids=[str(lease_id) for lease_id, _address in batch],
                        addresses=[address for _lease_id, address in batch],
                        error=str(exc),
                    )
                run.error = run.error or exc
                if len(batch) > 1:
                    batches.extend([lease] for lease in batch)
                else:
                    run.failed += 1
                continue
            run.cleaned += cleaned
            run.deleted += deleted
            run.freed_addresses += freed
            run.left -= len(batch)
        if not run.failed:
            run.error = None  # each lease of the batch that failed went by itself


async def _expire_batch(
    new_session: async_sessionmaker[AsyncSession],
    lease_ids: Sequence[uuid.UUID],
    ran_out: ColumnElement[bool],
    delete_cutoff: datetime,
    subnet_cache: list[tuple[uuid.UUID, ipaddress.IPv4Network | ipaddress.IPv6Network]],
) -> tuple[int, int, list[str]]:
    """Expire those of ``lease_ids`` that have still run out, in a transaction
    of its own. Returns (mirrors removed, leases deleted, addresses freed).

    In a session of its own too, so that nothing an earlier batch read is used
    again: a zone row left from one has the serial it had then, and the next
    revoke would count on from there, below what a report has given it since.
    """
    async with new_session() as db:
        # Find any active-marked lease whose actual expiry passed the grace.
        # #3605: row-locked, in id order, before anything else is written. A
        # lease-events batch updates its lease rows first (one flush, which
        # writes them in primary-key order) and only then locks mirror rows and
        # zones, so taking the lease rows in that same order up front means a
        # batch and the sweep never hold one lease row each that the other
        # wants. The sweep used to update them one by one, in no fixed order,
        # interleaved with its mirror deletes. The lock also closes a lost
        # update: a batch that renews a lease while the sweep waits on it
        # commits first, the row no longer matches ``expires_at < cutoff`` when
        # the lock is granted, and the sweep leaves it alone instead of
        # stamping the renewed lease ``expired``.
        #
        # #3624 — the second pass's rows (ended, past the longer grace)
        # are locked in the same statement, not when their DELETE flushes. That
        # flush came after the DDNS revokes below, which hold zone rows: a
        # lease-events batch renewing one of those leases holds its row, then
        # wants the zone to publish the renewal, while the sweep held the zone
        # and wanted the row — 40P01. One statement keeps every lease lock
        # ahead of the mirror and zone locks, and in one id order.
        res = await db.execute(
            select(DHCPLease)
            .where(DHCPLease.id.in_(lease_ids), ran_out)
            .order_by(DHCPLease.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        locked = list(res.scalars().all())
        if not locked:
            return 0, 0, []
        # #6051: the ends already in history (the agent reports them, and its
        # replays can put a swept lease back), read once for the batch and
        # only now: whoever writes an end holds the lease's lock.
        recorded_ends = await RecordedLeaseEnds.load(
            db,
            server_ids=[lease.server_id for lease in locked],
            leases=[(lease.ip_address, lease.starts_at) for lease in locked],
        )
        cleaned = 0
        freed_addresses: list[str] = []
        touched_subnets: set[Any] = set()  # recounted once below (#3345)
        # Lazy-import the DDNS revoke to keep this task light when
        # DDNS is off. The helper itself no-ops when the subnet is not
        # ddns_enabled, so calling it unconditionally is cheap.
        from app.services.dns.ddns import revoke_ddns_for_lease  # noqa: PLC0415

        now_ts = datetime.now(UTC)

        # #3605: one total order, shared with the lease-events handler (#3601):
        # lease rows by id (above); the mirror rows they delete locked FOR
        # UPDATE by id BEFORE any DDNS work; then DDNS + deletes in
        # (subnet, version, address) order. Unordered, the sweep interleaved a
        # lease's DDNS revoke (which bumps a zone's serial row and holds it to
        # commit) with that lease's mirror delete, while a lease-events batch
        # held the mirror rows and then wanted the zone rows: a lock cycle,
        # 40P01, one side answered 500.
        resolved: list[tuple[DHCPLease, Any]] = []
        for lease in locked:
            if lease.state not in ("active", "declined"):
                continue  # already ended: only the second pass wants it
            resolved.append((lease, await _resolve_lease_subnet_id(db, lease, subnet_cache)))
        resolved.sort(key=lambda pair: _write_order(pair[1], pair[0].ip_address))

        # The leases behind each mirror to tear down, keyed by (subnet, address).
        candidates: dict[tuple[Any, str], list[DHCPLease]] = {}
        for lease, subnet_id in resolved:
            # Stamp lease history before flipping state. ``expired`` is
            # the time-based sweep label (vs ``removed`` from the
            # pull-leases absence-delete branch) so consumers can tell
            # the two apart.
            recorded_ends.record(
                db,
                lease,
                lease_state="declined" if lease.state == "declined" else "expired",
                expired_at=now_ts,
            )
            lease.state = "expired"
            # Remove the mirrored IPAM row if auto_from_lease — but only
            # within this lease's owning subnet. An address-only lookup
            # would delete same-address mirrors in other subnets too.
            if subnet_id is None:
                continue
            candidates.setdefault((subnet_id, norm_ip(str(lease.ip_address))), []).append(lease)

        rows = await lock_mirror_rows(db, set(candidates), chunk=_MIRROR_LOOKUP_CHUNK)
        # #3617: then every zone their revokes may write, in id order: each
        # revoke locks its own zones in order, but one address's after
        # another's are not.
        await lock_zones_for_addresses(db, retracting=rows)
        rows.sort(key=lambda r: _write_order(r.subnet_id, r.address))
        for row in rows:
            # #1110 — a failover / HA partner still holding an active,
            # unexpired lease on the address owns the shared mirror and DDNS
            # now; this server's copy aging out does not free the address.
            # The partner that renewed it has the newer expiry, and this
            # row is the stale one — typically because this server has
            # stopped being polled.
            #
            # #1318 — nor does another client's lease on this same server:
            # a row left ``active`` past its expiry for an address that has
            # since gone to a new client (Kea reused it without a release
            # line for the old one) must not take the new client's mirror.
            #
            # #3605 — asked only now, with the mirror row locked. The lock may
            # have waited on a lease-events batch that renewed the address on
            # a partner; asked before the wait, the answer was "free", and
            # the sweep deleted the mirror that batch had just refreshed.
            # A batch still to come must take this row's lock before it can
            # commit, so it finds the row gone and inserts a fresh mirror for
            # its renewal, as for any new lease.
            held_at = datetime.now(UTC)
            still_held = False
            for lease in candidates[(row.subnet_id, norm_ip(str(row.address)))]:
                if await address_still_held(db, lease, now=held_at):
                    still_held = True
                    break
            if still_held:
                continue
            subnet = row.subnet
            if subnet is not None:
                try:
                    await revoke_ddns_for_lease(db, subnet=subnet, ipam_row=row)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "dhcp_lease_cleanup_ddns_revoke_failed",
                        ip=str(row.address),
                        error=str(exc),
                    )
            await purge_trashed_address_records(db, [row.id])  # #3186
            # An address a binding or a device names stays (#3899, #6952), free.
            if not await keep_row_if_registered(db, row):
                await db.delete(row)
            touched_subnets.add(row.subnet_id)
            freed_addresses.append(str(row.address))
            cleaned += 1

        # Second pass — hard-delete leases that ended and are past the longer
        # grace, so they stop lingering in the DHCP view (#478). The mirror was
        # dropped above / by the agent, so this only removes the dead row.
        # History normally holds the end already; a row ended before the agent's
        # report wrote one (#6051) is recorded now, its last chance.
        # Taken from the rows locked above (#3624): every one has ended
        # by now, including a lease the first pass has just expired, as before.
        deleted = 0
        for lease in locked:
            if lease.expires_at is not None and lease.expires_at < delete_cutoff:
                recorded_ends.record(
                    db,
                    lease,
                    lease_state=lease.state,
                    expired_at=min(lease.ends_at or lease.expires_at, now_ts),
                )
                await db.delete(lease)
                deleted += 1

        # This transaction writes no audit row, so it never waits for the
        # audit-chain lock and need not take it before the row locks (#3345).
        # The audit row for what it did (#1257) goes in its own transaction
        # after this commit (``_audit_sweep``), for the same reason.
        await recount_subnets_and_blocks(db, touched_subnets, audit_lock=False)
        await db.commit()
        return cleaned, deleted, freed_addresses


async def _sweep() -> tuple[int, int]:
    """The expiry pass, then its audit row (#1257). Returns (mirrors, leases),
    or raises what the first lease that failed did (#6737)."""
    run = _ExpiryRun()
    try:
        await _expire_leases(run)
    finally:
        # Also when the pass ended in an error (#6447): the batches before it
        # are committed, and no later run can account for them.
        if run.left:
            logger.warning(
                "dhcp_lease_sweep_cut_short",
                ipam_rows_removed=run.cleaned,
                expired_leases_deleted=run.deleted,
                leases_left=run.left,
                leases_failed=run.failed,
            )
        await _audit_sweep(run)
    if run.error is not None:
        raise run.error
    return run.cleaned, run.deleted


async def _audit_sweep(run: _ExpiryRun) -> None:
    """One summary audit row for an expiry sweep that changed something (#1257).

    Removing mirrored IPAM rows and revoking their DDNS records is a mutation
    (non-negotiable #4). Written after the pass's own commits, in a separate
    transaction, so the audit-chain lock is never taken while the sweep holds
    lease, mirror and zone row locks.
    """
    if not (run.cleaned or run.deleted):
        return
    async with task_session() as db:
        add_system_audit(
            db,
            action="dhcp-lease-expiry-sweep",
            resource_type="platform",
            resource_id="dhcp-lease-expiry-sweep",
            resource_display="expired DHCP leases",
            new_value={
                "ipam_rows_removed": run.cleaned,
                "expired_leases_deleted": run.deleted,
                "addresses": run.freed_addresses[:50],
                "capped": len(run.freed_addresses) > 50,
                # Above 0: the run was cut short, or these many of them failed.
                # The next run takes them up again.
                "leases_left": run.left,
                "leases_failed": run.failed,
            },
        )
        await db.commit()


# Cap on rows the re-mirror pass hands over per run, so a backlog (a long run
# of dropped lease batches) cannot become one long transaction holding row
# locks on ``ip_address``. The rest go on the next tick; the pass is idempotent.
REMIRROR_MAX_PER_RUN = 500


async def _remirror_live_leases() -> int:
    """Hand ``available`` rows that a live lease holds to that lease (#2580).

    The backstop for an address left ``available`` beside its live lease: a
    reservation DELETE that raced the lease report (closed at the source by
    row locks, but this costs nothing to keep) or a lease batch the agent
    dropped after a refused POST. Its own transaction, after the expiry pass,
    so a lease that pass just expired claims nothing here. A healthy install
    finds nothing and writes nothing, not even an audit row.
    """
    from app.services.dhcp.static_ipam import (  # noqa: PLC0415
        publish_handover_ddns,
        remirror_available_rows_with_live_leases,
    )

    async with task_session() as db:
        if not await is_module_enabled(db, "core.dhcp"):
            return 0
        handovers = await remirror_available_rows_with_live_leases(db, limit=REMIRROR_MAX_PER_RUN)
        if not handovers:
            await db.rollback()
            return 0
        await db.flush()
        await recount_subnets_and_blocks(db, {h.row.subnet_id for h in handovers})  # #3345
        await publish_handover_ddns(db, handovers)
        # A status change on an address is a mutation, and mutations are
        # audited (non-negotiable #4). One row per run, naming the addresses.
        db.add(
            AuditLog(
                user_display_name="<system>",
                auth_source="system",
                action="dhcp-lease-remirror",
                resource_type="platform",
                resource_id="dhcp-lease-remirror",
                resource_display="available addresses held by a live lease",
                result="success",
                new_value={
                    "rows_remirrored": len(handovers),
                    "capped": len(handovers) >= REMIRROR_MAX_PER_RUN,
                    "addresses": [str(h.row.address) for h in handovers[:50]],
                },
            )
        )
        await db.commit()
        return len(handovers)


# How long one run tears down the leases of scopes in the Trash (#3733): the
# task a scope delete enqueues when its request stopped at its deadline, and
# the sweep's own pass, which finds what that teardown left behind. What is
# left goes on the next run; the teardown is idempotent.
TRASHED_SCOPE_TEARDOWN_BUDGET_S = 240.0
SWEEP_TRASHED_SCOPE_BUDGET_S = 60.0

# The sweep leaves a scope in the Trash alone this long after its delete: past
# the delete's inline 10 s (``SCOPE_DELETE_INLINE_DEADLINE_S``) and its task's
# 240 s, so the sweep never contends batch for batch with that teardown and
# finds only what it left behind (the task's enqueue lost, or a scope larger
# than one task run).
SWEEP_TRASHED_SCOPE_GRACE = timedelta(minutes=10)


async def _tear_down_trashed_scopes(
    scope_id: str | None = None,
    *,
    budget_s: float = TRASHED_SCOPE_TEARDOWN_BUDGET_S,
    trashed_before: datetime | None = None,
) -> tuple[int, int, bool]:
    """Tear down the leases still held by scopes in the Trash (#3733): the one
    named, or every one that has any (trashed before ``trashed_before``, when
    given). Each batch commits on its own (``tear_down_scope_leases``).
    Returns ``(leases_removed, mirrors_removed, done)``; ``done`` is False when
    the budget ran out first."""
    async with task_session() as db:
        if not await is_module_enabled(db, "core.dhcp"):
            return 0, 0, True
        if scope_id is not None:
            scope_ids = [uuid.UUID(str(scope_id))]
        else:
            scope_ids = await trashed_scopes_with_leases(db, trashed_before=trashed_before)
        await db.rollback()
        deadline = time.monotonic() + budget_s
        removed = mirrors = 0
        done = True
        for sid in scope_ids:
            left = deadline - time.monotonic()
            if left <= 0:
                done = False
                break
            r, m, finished = await tear_down_scope_leases(db, sid, deadline_s=left)
            removed += r
            mirrors += m
            if not finished:
                done = False
                break
        if removed:
            # Removing leases and freeing their addresses is a mutation, and
            # mutations are audited (non-negotiable #4): one row per run.
            db.add(
                AuditLog(
                    user_display_name="<system>",
                    auth_source="system",
                    action="dhcp-scope-lease-teardown",
                    resource_type="platform",
                    resource_id="dhcp-scope-lease-teardown",
                    resource_display="leases of DHCP scopes in the Trash",
                    result="success",
                    new_value={
                        "leases_removed": removed,
                        "lease_mirrors_removed": mirrors,
                        "scopes": [str(sid) for sid in scope_ids[:50]],
                        "capped": not done,
                    },
                )
            )
            await db.commit()
        return removed, mirrors, done


@celery_app.task(name="app.tasks.dhcp_lease_cleanup.tear_down_trashed_scope_leases")
@module_gated("core.dhcp")
def tear_down_trashed_scope_leases(scope_id: str | None = None) -> dict[str, int]:
    """The rest of a scope delete's lease teardown, past its request's deadline
    (#3733)."""
    removed, mirrors, done = asyncio.run(_tear_down_trashed_scopes(scope_id))
    logger.info(
        "dhcp_trashed_scope_lease_teardown",
        scope=scope_id,
        leases_removed=removed,
        lease_mirrors_removed=mirrors,
        done=done,
    )
    return {"leases_removed": removed, "lease_mirrors_removed": mirrors, "done": int(done)}


async def _run_both() -> tuple[tuple[int, int], int, int, Exception | None]:
    """The three passes. A lease the first one failed on keeps neither of the
    others from running (#6737): its error comes back last, for the task to
    raise. With the database gone they could do nothing either."""
    expiry = (0, 0)
    error: Exception | None = None
    try:
        expiry = await _sweep()
    except Exception as exc:
        if is_transient_db_error(exc):
            raise
        error = exc
    remirrored = await _remirror_live_leases()
    # #3733 — and the leases a scope delete's own teardown left behind, once
    # it has had its time.
    left_behind, _mirrors, _done = await _tear_down_trashed_scopes(
        budget_s=SWEEP_TRASHED_SCOPE_BUDGET_S,
        trashed_before=datetime.now(UTC) - SWEEP_TRASHED_SCOPE_GRACE,
    )
    return expiry, remirrored, left_behind, error


@celery_app.task(name="app.tasks.dhcp_lease_cleanup.sweep_expired_leases")
@module_gated("core.dhcp")
def sweep_expired_leases() -> dict[str, int]:
    (cleaned, deleted), remirrored, left_behind, error = asyncio.run(_run_both())
    if remirrored:
        # Warning, not info: since the row locks of #2580 only a lease batch
        # the agent dropped should leave an address here, which wants finding.
        logger.warning("dhcp_lease_sweep_remirrored_available_rows", rows=remirrored)
    if left_behind:
        # Warning: past its grace a scope in the Trash should have no leases
        # left, since its delete hands the rest to its own task. Two things
        # leave some (#3733): that task's enqueue was lost, or the scope is
        # larger than one task run tears down.
        logger.warning("dhcp_lease_sweep_tore_down_trashed_scope_leases", leases=left_behind)
    if error is not None:
        raise error
    logger.info(
        "dhcp_lease_sweep_complete",
        ipam_rows_removed=cleaned,
        expired_leases_deleted=deleted,
        ipam_rows_remirrored=remirrored,
        trashed_scope_leases_removed=left_behind,
    )
    return {
        "ipam_rows_removed": cleaned,
        "expired_leases_deleted": deleted,
        "ipam_rows_remirrored": remirrored,
        "trashed_scope_leases_removed": left_behind,
    }
