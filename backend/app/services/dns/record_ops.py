"""Enqueue and resolve RecordOps for DNS agents.

Per docs/deployment/DNS_AGENT.md §5: when a record is mutated, compute the
delta and write RecordOp rows targeting the primary server for that zone.
Secondaries pick up the changes via native AXFR/IXFR from the primary.

Agentless drivers (Windows DNS, cloud providers, technitium_api) don't follow
this queue — the control plane applies the change itself, but only AFTER the
request's transaction commits (#1539): the op row is written ``pending``
inside the transaction and dispatched from an after-commit hook, which marks
it ``applied`` or reschedules it so operators still see a per-op audit trail.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import (
    Select,
    Text,
    and_,
    any_,
    cast,
    event,
    func,
    inspect,
    literal,
    literal_column,
    not_,
    null,
    or_,
    select,
    tuple_,
    union_all,
    update,
)
from sqlalchemy import delete as sa_delete
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, aliased, object_session, selectinload
from sqlalchemy.orm.attributes import set_committed_value
from sqlalchemy.util import await_only

from app.core.agent_wake import collect_wake, dns_group_channel
from app.core.dns_names import canonical_record_fields
from app.core.permissions import user_has_permission
from app.db import exists_including_deleted
from app.drivers._winrm import ps_error_text
from app.drivers.dns import AGENTLESS_DRIVERS, get_driver, is_agentless
from app.drivers.dns._cloud_base import CloudDNSTTLNotSetError
from app.drivers.dns.base import (
    RecordChange,
    RecordChangeRefused,
    RecordData,
    RRsetData,
    RRsetMember,
)
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSKey, DNSRecord, DNSRecordOp, DNSServer, DNSZone, servable_ttl
from app.models.ipam import IPAddress, Subnet
from app.services.dns import agentless_held, technitium_api_apex
from app.services.dns.bundle_dirty import mark_bundles_dirty
from app.services.dns.row_locks import ids_in, lock_op_ids, lock_ops
from app.services.dns.rrset import rrset_key as record_rrset_key
from app.services.dns.rrset import stamp_rrsets_for_ops
from app.services.dns.serial import bump_zone_serial
from app.services.lock_order import lock_zone_rows

logger = structlog.get_logger(__name__)


# Queued-op states. ``in_flight`` is queued work too: an op already shipped is
# not finished with — ``ack_op`` returns a NACKed one to ``pending`` — so any
# sweep of a zone's queue must cover both (the #934 review finding). The
# terminal states are ``applied``, ``failed`` and ``superseded`` (#1232).
#: #7660 — carried by a split-horizon bundle the agent has not said it runs:
#: queued, but never shipped as an op (``services/dns/config_confirm.py``).
RENDERED_OP_STATE = "rendered"

#: Queued, and in no config yet.
UNRENDERED_OP_STATES: tuple[str, ...] = ("pending", "in_flight")
QUEUED_OP_STATES: tuple[str, ...] = (*UNRENDERED_OP_STATES, RENDERED_OP_STATE)


# #1232 — retry policy for an op the agent failed to apply. Exponential,
# 30 s doubling to a 15 min cap: 30 s, 1 m, 2 m, 4 m, 8 m, 15 m, 15 m, i.e.
# about 45 minutes before the op is given up on. Retries used to go out on
# every heartbeat, so five attempts were spent inside a ~2.5 minute daemon
# restart or upgrade — exactly the outage a retry exists to ride out.
MAX_OP_ATTEMPTS = 8
OP_RETRY_BASE_SECONDS = 30
OP_RETRY_MAX_SECONDS = 15 * 60
# An op shipped and never acknowledged — the agent restarted before its next
# heartbeat (it keeps its acks in memory), or the long-poll response was lost
# after its commit — used to stay ``in_flight`` forever. The agent acks on its
# next heartbeat (~30 s) and keeps an unsent ack across failed heartbeats, so
# five minutes is several missed heartbeats, not a slow one.
IN_FLIGHT_ACK_TIMEOUT = timedelta(minutes=5)
# #5367 — the most stale ``in_flight`` ops one heartbeat locks and resets.
# Unbounded, a backlog of tens of thousands made the heartbeat's one
# transaction run past the agent's HTTP timeout; the agent then sent the same
# acks again while the server committed the first send anyway. The rest are
# reset by the following heartbeats.
RESET_BATCH = 2000
# Keys per statement when matching RRsets in SQL (``candidates_with_keys``). The
# keys ride as three array parameters (#2289), so this no longer bounds a
# bind-parameter count; it only bounds what one statement carries.
RRSET_KEY_CHUNK = 3000


#: ``Session.info`` key: what this transaction's record edits replaced, per
#: ``(zone id, name, type)``. An agentless op carries it (``replaces``), so a
#: change that has to wait still says which value it was to take away (#7083).
_REPLACED_KEY = "spatium_replaced_values"
_RR_FIELDS = ("value", "priority", "weight", "port")


@event.listens_for(DNSRecord, "before_update")
def _remember_replaced_value(_mapper: Any, _connection: Any, record: DNSRecord) -> None:
    session = object_session(record)
    if session is None:
        return
    attrs = inspect(record).attrs
    before: dict[str, Any] = {}
    changed = False
    for name in ("name", "record_type", *_RR_FIELDS):
        history = attrs[name].history
        before[name] = history.deleted[0] if history.deleted else getattr(record, name)
        changed = changed or bool(history.deleted)
    if not changed:
        return
    key = (record.zone_id, (before["name"] or "@").lower(), str(before["record_type"]).upper())
    session.info.setdefault(_REPLACED_KEY, {}).setdefault(key, []).append(
        {f: before[f] for f in _RR_FIELDS}
    )


@event.listens_for(Session, "after_transaction_end")
def _forget_replaced_values(session: Any, transaction: Any) -> None:
    if transaction.parent is None:
        session.info.pop(_REPLACED_KEY, None)


def _with_replaced(db: AsyncSession, zone: DNSZone, record: dict[str, Any]) -> dict[str, Any]:
    """``record`` plus the values this transaction replaced at its name."""
    key = record_rrset_key(record)
    old = db.sync_session.info.get(_REPLACED_KEY, {}).get((zone.id, *key)) if key else None
    return {**record, "replaces": list(old)} if old else record


def retry_delay(attempts: int) -> timedelta:
    """Backoff after the ``attempts``-th failed attempt (1-based)."""
    exp = max(0, attempts - 1)
    return timedelta(seconds=min(OP_RETRY_BASE_SECONDS * (2 ** min(exp, 16)), OP_RETRY_MAX_SECONDS))


def op_rrset_key(op: DNSRecordOp) -> tuple[str, str, str] | None:
    """``(zone, name, type)`` of the RRset an op rewrites, or None when the op
    carries no whole-RRset state.

    Only an op with an ``rrset`` (#773) is a complete statement of what the
    RRset should be; one that opted out via ``rrset_action`` (DNS pools) or
    carries none (the DNSSEC signal op) says nothing about a sibling op, so it
    neither supersedes nor is superseded. Name and type are normalised by the
    same ``rrset.rrset_key`` the RRset stamping uses (an empty name is ``@``).
    """
    record = op.record or {}
    if "rrset" not in record:
        return None
    key = record_rrset_key(record)
    return None if key is None else (op.zone_name, key[0], key[1])


def _op_name_sql() -> Any:
    """``op_rrset_key``'s name, in SQL."""
    return func.lower(func.coalesce(func.nullif(DNSRecordOp.record["name"].astext, ""), "@"))


def _op_type_sql() -> Any:
    return func.upper(DNSRecordOp.record["type"].astext)


def _keys_in(cols: tuple[Any, Any, Any], keys: Collection[tuple[str, str, str]]) -> Any:
    """``cols`` is one of ``keys``, with the keys as three array parameters.

    Never a row ``IN`` list (#2289): Postgres cannot turn ``(a, b, c) IN
    ((..), ..)`` into an array comparison, so a 3,000-key list was a
    9,000-comparison OR-of-ANDs, costed over ``jit_above_cost`` and
    JIT-compiled in the backend and every parallel worker — 1.3-1.5 GB and
    seconds to minutes per process, which OOM-killed the primary under seven
    polling agents. Unnested, the statement is the same size whatever the key
    count and the planner joins against the keys. Same rows: no key component
    is ever NULL (``op_rrset_key``)."""
    keys = list(keys)
    wanted = (
        func.unnest(
            literal([k[0] for k in keys], ARRAY(Text)),
            literal([k[1] for k in keys], ARRAY(Text)),
            literal([k[2] for k in keys], ARRAY(Text)),
        )
        .table_valued("zone_name", "name", "type")
        .render_derived()
    )
    return tuple_(*cols).in_(select(wanted.c.zone_name, wanted.c.name, wanted.c.type))


def rrset_match_where(keys: Collection[tuple[str, str, str]]) -> Any:
    """WHERE clause matching ops whose RRset is one of ``keys``."""
    return and_(
        DNSRecordOp.record.has_key("rrset"),
        _keys_in((DNSRecordOp.zone_name, _op_name_sql(), _op_type_sql()), keys),
    )


def _rrset_candidates(*where: Any) -> Select[Any]:
    """The ops matching ``where`` as ``(id, zone_name, name, type)`` rows, for
    ``candidates_with_keys``. Only ops that carry an RRset have a key."""
    return select(
        DNSRecordOp.id.label("id"),
        DNSRecordOp.zone_name.label("zone_name"),
        _op_name_sql().label("name"),
        _op_type_sql().label("type"),
    ).where(*where, DNSRecordOp.record.has_key("rrset"))


def candidates_with_keys(candidates: Select[Any], keys: Collection[tuple[str, str, str]]) -> Any:
    """WHERE clause matching the ops among ``candidates`` (``_rrset_candidates``)
    whose RRset key is one of ``keys`` — by grouping, never by a join.

    The candidates and the keys go into one ``UNION ALL`` (a key as a row
    with a NULL ``id``), grouped by RRset key; a group keeps its ids only
    when a key row is in it. A ``GROUP BY`` is a hash or a sort, linear in
    the rows either way, so no plan can compare every candidate with every
    key (#2289). A join could, and did: with statistics taken while the
    queue was idle, the GENERIC plan a prepared statement switches to after
    five executions (asyncpg prepares every statement) estimated one
    candidate and the unnested keys at 10 rows, and ran a nested-loop semi
    join that rescanned the keys once per candidate — 7.5-10.9 s for 5,000
    waiting ops and 3,000 keys, against 35 ms for the custom plan.

    The ids come back as ONE array, matched with ``= ANY(..)``: computed
    once (an InitPlan) and probed through the primary key whatever the
    estimates, where a semi join on a high estimate could hash the matches
    and read the whole table to probe them. ``coalesce`` keeps it an array
    value (bare, ``ANY (SELECT ..)`` is the row-by-row subquery form) and
    gives an empty array when nothing matches. The keys ride as three array
    parameters, so the statement is the same size for any key count; no key
    component is ever NULL (``op_rrset_key``), so the NULL ``id`` cannot be
    confused with a candidate.
    """
    keys = list(keys)
    wanted = (
        func.unnest(
            literal([k[0] for k in keys], ARRAY(Text)),
            literal([k[1] for k in keys], ARRAY(Text)),
            literal([k[2] for k in keys], ARRAY(Text)),
        )
        .table_valued("zone_name", "name", "type")
        .render_derived()
    )
    c = candidates.subquery("candidates")
    rows = union_all(
        select(c.c.id, cast(c.c.zone_name, Text).label("zone_name"), c.c.name, c.c.type),
        select(
            cast(null(), PG_UUID(as_uuid=True)).label("id"),
            wanted.c.zone_name,
            wanted.c.name,
            wanted.c.type,
        ),
    ).subquery("rrset_rows")
    matched = (
        select(func.unnest(func.array_agg(rows.c.id).filter(rows.c.id.is_not(None))).label("id"))
        .group_by(rows.c.zone_name, rows.c.name, rows.c.type)
        .having(func.bool_or(rows.c.id.is_(None)))
        .subquery("matched")
    )
    return DNSRecordOp.id == any_(
        func.coalesce(
            select(func.array_agg(matched.c.id)).scalar_subquery(),
            literal_column("'{}'::uuid[]"),
        )
    )


def backed_off_match_where(
    server_id: uuid.UUID, now: datetime, keys: Collection[tuple[str, str, str]]
) -> Any:
    """WHERE clause matching ``server_id``'s ops still backing off at ``now``
    (``pending``, ``next_attempt_at`` later) whose RRset is one of ``keys``.

    The candidates are only the ops actually waiting — none, usually — read
    through the partial ``ix_dns_record_op_server_backoff``, and the keys are
    matched against that set (``candidates_with_keys``), so the cost follows
    the page and those ops, never the server's whole backlog or the size of
    a zone (#2289).
    """
    return candidates_with_keys(
        _rrset_candidates(
            DNSRecordOp.server_id == server_id,
            # A literal, not a bind parameter: the partial index's predicate
            # is ``state = 'pending'``, and a generic plan cannot prove that
            # from ``state = $1``, so it would read every op of the server.
            DNSRecordOp.state == literal_column("'pending'"),
            DNSRecordOp.next_attempt_at > now,
        ),
        keys,
    )


def queued_after(
    created: datetime, seq: int | None, other_created: datetime, other_seq: int | None
) -> bool:
    """Whether an op queued at ``(created, seq)`` came after one queued at
    ``(other_created, other_seq)`` (#1489).

    ``created_at`` is the transaction START, so ops of different transactions
    compare by it as before. Ops one transaction queued tie on it and are
    ordered by ``seq``, the order they were queued in. A row queued before
    ``seq`` existed (NULL) says nothing about order within its transaction.
    """
    if created != other_created:
        return created > other_created
    return seq is not None and other_seq is not None and seq > other_seq


async def _successors(db: AsyncSession, ops: Collection[DNSRecordOp]) -> dict[uuid.UUID, uuid.UUID]:
    """For each op, the newest op queued STRICTLY after it for the same server
    and RRset, if any (#1232). One query per server per key chunk.

    That newer op carries the whole desired RRset as of a later moment, so it
    already delivers the older op's change; retrying the older one after it
    would put the old state back. Strictly after, by ``queued_after``: within
    one transaction that is the queue order (#1489), so a failed delete is
    superseded by the create queued after it instead of retrying and removing
    the record again. A ``failed`` or ``superseded`` op is not a successor.
    """
    out: dict[uuid.UUID, uuid.UUID] = {}
    by_server: dict[uuid.UUID, list[tuple[DNSRecordOp, tuple[str, str, str]]]] = {}
    for op in ops:
        key = op_rrset_key(op)
        if key is not None:
            by_server.setdefault(op.server_id, []).append((op, key))
    for server_id, keyed in by_server.items():
        earliest = min(op.created_at for op, _ in keyed)
        keys = sorted({k for _, k in keyed})
        newest: dict[tuple[str, str, str], list[tuple[datetime, int | None, uuid.UUID]]] = {}
        for i in range(0, len(keys), RRSET_KEY_CHUNK):
            rows = (
                await db.execute(
                    select(
                        DNSRecordOp.id,
                        DNSRecordOp.zone_name,
                        _op_name_sql(),
                        _op_type_sql(),
                        DNSRecordOp.created_at,
                        DNSRecordOp.seq,
                    ).where(
                        candidates_with_keys(
                            _rrset_candidates(
                                DNSRecordOp.server_id == server_id,
                                # ``>=``: an op of the earliest op's own
                                # transaction can follow it (#1489).
                                DNSRecordOp.created_at >= earliest,
                                DNSRecordOp.state.in_((*QUEUED_OP_STATES, "applied")),
                            ),
                            keys[i : i + RRSET_KEY_CHUNK],
                        )
                    )
                )
            ).all()
            for row_id, zone, name, rtype, created, seq in rows:
                newest.setdefault((zone, name, rtype), []).append((created, seq, row_id))
        for op, key in keyed:
            later = [
                (c, s, i)
                for c, s, i in newest.get(key, ())
                if queued_after(c, s, op.created_at, op.seq)
            ]
            if later:
                # Newest by queue order; ``seq`` is NULL only on rows from
                # before the column, which cannot share a transaction with
                # one that has it.
                out[op.id] = max(later, key=lambda t: (t[0], t[1] or 0))[2]
    return out


def supersede(op: DNSRecordOp, successor_id: uuid.UUID, now: datetime) -> None:
    op.state = "superseded"
    op.superseded_by = successor_id
    op.next_attempt_at = None
    op.updated_at = now


async def fail_attempts(
    db: AsyncSession, failures: Collection[tuple[DNSRecordOp, str]], *, now: datetime
) -> None:
    """Account for one failed or unacknowledged attempt at each op (#1232).

    Superseded when a newer op for its RRset exists; otherwise back to
    ``pending`` with a backoff, or ``failed`` once the budget is spent.
    """
    successors = await _successors(db, [op for op, _ in failures])
    for op, message in failures:
        op.attempts += 1
        op.last_error = message
        op.updated_at = now
        successor = successors.get(op.id)
        if successor is not None:
            supersede(op, successor, now)
        elif op.attempts >= MAX_OP_ATTEMPTS:
            op.state = "failed"
            op.next_attempt_at = None
            logger.warning(
                "dns_record_op_failed",
                op_id=str(op.id),
                server_id=str(op.server_id),
                zone=op.zone_name,
                name=(op.record or {}).get("name"),
                type=(op.record or {}).get("type"),
                attempts=op.attempts,
                error=message,
            )
        else:
            op.state = "pending"
            op.next_attempt_at = now + retry_delay(op.attempts)


async def stale_in_flight_ids(
    db: AsyncSession,
    server_id: uuid.UUID,
    *,
    now: datetime | None = None,
    limit: int | None = None,
) -> list[uuid.UUID]:
    """Ids of the oldest ``in_flight`` ops of ``server_id`` past
    ``IN_FLIGHT_ACK_TIMEOUT``, at most ``limit`` (default ``RESET_BATCH``, #5367). The heartbeat takes
    them once, locks them, and hands the same list to
    :func:`reset_unacknowledged_ops`."""
    now = now or datetime.now(UTC)
    rows = await db.execute(
        select(DNSRecordOp.id)
        .where(
            DNSRecordOp.server_id == server_id,
            DNSRecordOp.state == "in_flight",
            DNSRecordOp.updated_at < now - IN_FLIGHT_ACK_TIMEOUT,
        )
        .order_by(DNSRecordOp.updated_at, DNSRecordOp.id)
        .limit(limit or RESET_BATCH)
    )
    return list(rows.scalars().all())


async def reset_unacknowledged_ops(
    db: AsyncSession,
    server_id: uuid.UUID,
    *,
    now: datetime | None = None,
    only_ids: Collection[uuid.UUID] | None = None,
) -> int:
    """Return ops shipped and never acknowledged to the retry path (#1232).

    The agent keeps its acks in memory until a heartbeat succeeds, so a
    restart in between, or a long-poll response lost after its commit, left
    the op ``in_flight`` forever: never re-shipped, never failed, and anything
    waiting for ``applied`` (the ACME DNS-01 wait) timed out. Counted as a
    failed attempt, so an op that crashes the agent cannot loop forever.

    Called from the heartbeat, after that heartbeat's own acks: a live agent
    is exactly when re-shipping can help, and the heartbeat always commits.
    (The long-poll does not — a 304 rolls its transaction back — which is why
    this is not done there.)

    At most ``RESET_BATCH`` ops per call (#5367). ``only_ids`` is the list the
    heartbeat locked up front (``stale_in_flight_ids`` +
    ``lock_heartbeat_ops``), so the rows written are exactly the rows locked;
    without it the oldest ``RESET_BATCH`` are selected here. ``now`` is the
    heartbeat's own.
    """
    now = now or datetime.now(UTC)
    if only_ids is None:
        only_ids = await stale_in_flight_ids(db, server_id, now=now)
    if not only_ids:
        return 0
    stale = (
        (
            await db.execute(
                select(DNSRecordOp).where(
                    DNSRecordOp.id.in_(list(only_ids)),
                    DNSRecordOp.server_id == server_id,
                    DNSRecordOp.state == "in_flight",
                    DNSRecordOp.updated_at < now - IN_FLIGHT_ACK_TIMEOUT,
                )
            )
        )
        .scalars()
        .all()
    )
    if not stale:
        return 0
    minutes = int(IN_FLIGHT_ACK_TIMEOUT.total_seconds() // 60)
    message = (
        f"no acknowledgement from the agent within {minutes} minutes "
        "(it restarted, or the response was lost); retrying"
    )
    await fail_attempts(db, [(op, message) for op in stale], now=now)
    logger.warning(
        "dns_record_ops_unacknowledged_reset", server_id=str(server_id), count=len(stale)
    )
    await db.flush()
    return len(stale)


async def return_ops_dispatched_elsewhere(
    db: AsyncSession,
    server_id: uuid.UUID,
    instance: str,
    *,
    poll_started_at: datetime,
    now: datetime | None = None,
) -> int:
    """Return this server's ops shipped to another agent process to ``pending``
    (#2042). Returns the count; flushes, the caller commits.

    When an agent is replaced (a pod roll, a container restart), the API can
    still be holding a long-poll for the agent that went away. A record change
    committed in the next few seconds is paged into that poll, marked
    ``in_flight`` and written to a connection nobody reads, and the
    replacement never receives it. Each op records the instance it was shipped
    to (``dispatched_to``); a poll from instance ``instance`` therefore knows
    any op still ``in_flight`` to a DIFFERENT instance cannot be one it holds,
    and sends it back to be shipped on this poll. ``reset_unacknowledged_ops``
    did the same, but only after five minutes.

    Counted as an attempt, like the 5-minute reset: the departed agent may have
    applied the op and died before acking it, and an op that crashes the agent
    on every start must still exhaust its retries. But no backoff: nothing
    failed here, the op was delivered to the wrong place. Record ops are
    whole-RRset replaces (#773), so re-applying one the old agent did apply is
    a no-op, and its late ``ok`` ack still marks the op applied.

    Only an op shipped by a poll that STARTED BEFORE this one
    (``dispatched_poll_at < poll_started_at``). The departed agent's leftover
    poll runs at the same time as its replacement's and also passes through
    here; without the ranking it would take back ops the replacement has
    received and not yet acked (acks ride the ~30 s heartbeat), re-send them to
    nobody, and the replacement would get them a second time — one more
    attempt each, and a second ``rndc dnssec -rollover`` for a rollover op. The
    leftover poll always started first, so it never qualifies; the
    replacement's polls always started after it, so they always do.

    An op with no ``dispatched_to`` (shipped by an older control plane, or to
    an agent too old to send an instance id) is left to the 5-minute reset.
    """
    now = now or datetime.now(UTC)
    stale = await lock_ops(
        db,
        DNSRecordOp.server_id == server_id,
        DNSRecordOp.state == "in_flight",
        DNSRecordOp.dispatched_to.is_not(None),
        DNSRecordOp.dispatched_to != instance,
        DNSRecordOp.dispatched_poll_at < poll_started_at,
    )
    if not stale:
        return 0
    message = "shipped to an agent instance that has since been replaced; re-sending"
    await fail_attempts(db, [(op, message) for op in stale], now=now)
    for op in stale:
        if op.state == "pending":
            op.next_attempt_at = None
    logger.info(
        "dns_record_ops_returned_from_replaced_agent",
        server_id=str(server_id),
        count=len(stale),
    )
    await db.flush()
    return len(stale)


def zone_create_owed_where(server_id: uuid.UUID, zone_name: str) -> list[Any]:
    """WHERE clauses selecting the unsettled ``zone_create`` op of one server
    for a zone name (#7084)."""
    return [
        DNSRecordOp.op == agentless_held.ZONE_CREATE,
        DNSRecordOp.server_id == server_id,
        DNSRecordOp.zone_name == zone_name,
        DNSRecordOp.state.in_((*QUEUED_OP_STATES, "failed")),
    ]


def zone_create_in_trash_where() -> Any:
    """Selects the ``zone_create`` ops of zones that are in the Trash (#7178).

    Nothing sends one until its zone is restored, so it counts as waiting
    nowhere. The op stays, because the restore needs it."""
    return and_(
        DNSRecordOp.op == agentless_held.ZONE_CREATE,
        DNSRecordOp.state.in_(QUEUED_OP_STATES),
        exists_including_deleted(
            DNSZone.id == DNSRecordOp.zone_id, DNSZone.deleted_at.is_not(None)
        ),
    )


def queued_zone_ops_where(zone: DNSZone, group_id: uuid.UUID) -> list[Any]:
    """WHERE clauses selecting the live (queued) ops for ``zone`` on the servers
    of ``group_id`` — every server, as a correlated subquery, so no caller has
    to prefetch an id list (and none can pass a partial one: a sweep that
    reaches only the primary leaves secondaries' queues behind, the fan-out
    bug #934 fixed).

    **It takes this zone's own ops, not every op of its name (#7274).** A
    zone can be made again while the old row is in the Trash, and two views
    hold the same name. Purging or deleting one of them must not drop what
    waits for the other: record changes of a live zone, or a DNSSEC rollover,
    which a group with views sends by itself (#1946). So the match is on
    ``zone_id``. The name alone decides only for rows that have none: queued
    before the column existed, or for a zone not yet flushed (#964).

    Every zone-scoped sweep and count goes through here so the decision lives
    in one place; ``tests/test_dns_record_ops_sweep.py`` pins both the
    behaviour and that no other module carries its own copy.
    """
    return [
        DNSRecordOp.server_id.in_(select(DNSServer.id).where(DNSServer.group_id == group_id)),
        DNSRecordOp.zone_name == zone.name,
        or_(DNSRecordOp.zone_id == zone.id, DNSRecordOp.zone_id.is_(None)),
        DNSRecordOp.state.in_(QUEUED_OP_STATES),
        # A zone create / delete still owed to a turned-off server is about the
        # zone itself, not a record change waiting in it (#7084).
        DNSRecordOp.op.not_in(agentless_held.ZONE_OPS),
    ]


async def queued_op_counts(
    db: AsyncSession,
    *,
    server_ids: Collection[uuid.UUID],
    zone_names: Collection[str] | None = None,
) -> dict[tuple[uuid.UUID, str], int]:
    """How many ops each ``(server, zone name)`` pair still has unacknowledged
    — ``QUEUED_OP_STATES`` (#2042). Pairs with none are absent.
    ``zone_names`` None counts every zone the servers have ops for.

    A zone's server-state compares the serial a server reported with the
    zone's target serial, and a serial is not proof a record arrived: an agent
    that starts from its cached bundle reports what it serves, which can match
    or pass the target while a record op is still undelivered. Until the op is
    acknowledged the server is not in sync for that zone, whatever its serial
    says. Counted by name: the rows carry no view, and a server-state is per
    name.
    The create of a zone in the Trash is left out (#7178): a live zone of the
    same name is not waiting for it.
    """
    if not server_ids or (zone_names is not None and not zone_names):
        return {}
    conds: list[Any] = [
        DNSRecordOp.server_id.in_(list(server_ids)),
        DNSRecordOp.state.in_(QUEUED_OP_STATES),
        not_(zone_create_in_trash_where()),
    ]
    if zone_names is not None:
        conds.append(DNSRecordOp.zone_name.in_(list(zone_names)))
    rows = await db.execute(
        select(DNSRecordOp.server_id, DNSRecordOp.zone_name, func.count())
        .where(*conds)
        .group_by(DNSRecordOp.server_id, DNSRecordOp.zone_name)
    )
    return {(sid, name): int(n) for sid, name, n in rows.all()}


async def count_queued_zone_ops(db: AsyncSession, zone: DNSZone, group_id: uuid.UUID) -> int:
    """How many queued ops :func:`sweep_zone_ops` would discard. See its caveat."""
    return int(
        (
            await db.execute(
                select(func.count())
                .select_from(DNSRecordOp)
                .where(*queued_zone_ops_where(zone, group_id))
            )
        ).scalar_one()
    )


async def sweep_zone_ops(db: AsyncSession, zone: DNSZone, group_id: uuid.UUID) -> int:
    """Discard the queued ops for ``zone`` on ``group_id``'s servers; returns the count.

    Used when the ops can no longer apply: the zone is being permanently
    deleted, or moved out of the group whose servers they target (pass the
    OLD group). Applied / failed rows are history, not queued work, and are
    kept. Another zone of the same name keeps its own — see
    :func:`queued_zone_ops_where` (#7274).
    """
    # Locked ascending first (``row_locks``): a DELETE alone takes its rows in
    # scan order, which can cross a server move or a poll locking the same
    # server's ops in id order.
    await lock_op_ids(db, *queued_zone_ops_where(zone, group_id))
    res = await db.execute(sa_delete(DNSRecordOp).where(*queued_zone_ops_where(zone, group_id)))
    return int(res.rowcount or 0)


async def primary_candidate(
    db: AsyncSession, group_id: uuid.UUID, *, exclude_ids: Collection[uuid.UUID] = ()
) -> DNSServer | None:
    """The server a group that has no primary should treat as one (#2276).

    Read-only: picks, never writes. The one ordering every election uses —
    :func:`app.services.dns.server_move.elect_primary` (a move taking the
    primary out), :func:`app.services.dns.server_removal.mark_removing` (a
    delete doing so), the beat self-heal, and the write path below when a group
    has no primary at all — so all of them name the same server.

    Prefers a server that can actually accept writes: enabled, not paused,
    oldest first so the choice is deterministic. Falls back to any member when
    every one is disabled or paused, because a paused primary still beats none:
    a disabled one is visible in the UI, a missing one is not.
    ``exclude_ids`` names servers still in the group in this session that are
    on their way out (see ``elect_primary``).
    """
    # A server being deleted (#4173) is never the stand-in or the new primary.
    conditions = [DNSServer.group_id == group_id, DNSServer.removing_at.is_(None)]
    if exclude_ids:
        conditions.append(DNSServer.id.not_in(list(exclude_ids)))
    base = select(DNSServer).where(*conditions).order_by(DNSServer.created_at, DNSServer.id)
    candidate = (
        await db.execute(
            base.where(
                DNSServer.is_enabled.is_(True),
                DNSServer.maintenance_mode.is_(False),
            ).limit(1)
        )
    ).scalar_one_or_none()
    if candidate is None:
        candidate = (await db.execute(base.limit(1))).scalar_one_or_none()
    return candidate


async def resolve_primary_server(db: AsyncSession, zone: DNSZone) -> DNSServer | None:
    """The server that stands for the zone's group on the write path.

    The ``is_primary=True`` server when the group has one. When it has none —
    the group's primary was deleted on a build that did not re-elect, or the
    flag was cleared some other way — the server the election would pick
    (:func:`primary_candidate`) rather than ``None`` (#2276). ``None`` used to
    make every record write to the group's zones a logged no-op behind a 200,
    and it did so BEFORE the agent fan-out, so the surviving agents got
    nothing either. The beat self-heal stamps the flag on that same server
    within a minute; until then this keeps writes flowing to it.

    ``None`` now means the group has no servers at all, where nothing is lost:
    a server added later receives the zone's records in its config bundle.
    """
    res = await db.execute(
        select(DNSServer)
        .where(DNSServer.group_id == zone.group_id, DNSServer.is_primary.is_(True))
        .limit(1)
    )
    primary = res.scalar_one_or_none()
    if primary is not None:
        return primary
    candidate = await primary_candidate(db, zone.group_id)
    if candidate is not None:
        logger.warning(
            "dns_group_has_no_primary",
            zone=zone.name,
            group_id=str(zone.group_id),
            standing_in=str(candidate.id),
            driver=candidate.driver,
            hint="Writing through the server the election picks; the beat self-heal marks it.",
        )
    return candidate


async def heal_primaryless_groups(
    db: AsyncSession, healed_groups: list[uuid.UUID] | None = None
) -> int:
    """Mark a primary in every group that has servers and no primary (#2276).

    Self-heal for installs left without one — by deleting the primary on a
    build that did not re-elect. Run from the 60 s agent stale sweep.
    Idempotent: a group that has a primary is untouched. The UPDATE re-checks
    "no primary in this group" in the same statement, which closes the gap
    between the scan and the write and makes two concurrent sweeps converge
    on one server (the pick is deterministic). It does NOT serialise against
    an operator promotion that is still uncommitted — READ COMMITTED cannot
    see it, and the promotion takes no group lock — so that narrow window can
    still leave two primaries, exactly as two concurrent promotions or a
    promotion racing create-time auto-election always could. Every primary
    lookup caps at one row, so that state mis-picks rather than 500s (#934),
    and only a group already without a primary is ever touched, which after
    this fix means one left over from an older build. Returns the number of
    groups healed; when ``healed_groups`` is given, their ids are appended so
    the caller can wake the group channels after its commit.

    ``is_primary`` is a bundle input and the UPDATE is Core, which the
    bundle-dirty listener never sees, so each healed group is marked dirty
    here (#2655) — otherwise the stored bundle stays "current" and, e.g., a
    catalog-zone group keeps serving a bundle with no producer.
    """
    primaried = select(DNSServer.group_id).where(DNSServer.is_primary.is_(True))
    group_ids = (
        (
            await db.execute(
                select(DNSServer.group_id).where(DNSServer.group_id.not_in(primaried)).distinct()
            )
        )
        .scalars()
        .all()
    )
    healed = 0
    for group_id in group_ids:
        candidate = await primary_candidate(db, group_id)
        if candidate is None:
            continue
        other = aliased(DNSServer)
        res = await db.execute(
            update(DNSServer)
            .where(
                DNSServer.id == candidate.id,
                ~select(other.id)
                .where(other.group_id == group_id, other.is_primary.is_(True))
                .exists(),
            )
            .values(is_primary=True)
            .execution_options(synchronize_session=False)
        )
        if res.rowcount:
            healed += 1
            if healed_groups is not None:
                healed_groups.append(group_id)
            await mark_bundles_dirty(db, group_ids=[group_id])
            collect_wake(dns_group_channel(group_id))
            logger.warning(
                "dns_group_primary_healed",
                group_id=str(group_id),
                server_id=str(candidate.id),
                server=candidate.name,
            )
    # The marks above shift the stored bundle; the 12 s tick alone would NOT
    # pick the flag up (it only re-checks ``is_current``). Record writes reach
    # the stand-in through ``resolve_primary_server`` in the meantime.
    return healed


def rrset_from_payload(record: dict[str, Any]) -> RRsetData | None:
    """Lift the stamped ``record["rrset"]`` payload into the neutral type.

    #783 — the agentless drivers consume dataclasses, not the wire dict the
    agent bundle ships, so the two representations meet here. Returns
    ``None`` when the op carries no set (an ``rrset_action`` caller opted
    out), which every driver reads as "keep your previous per-value
    behaviour".
    """
    raw = record.get("rrset")
    if not isinstance(raw, dict):
        return None
    members = raw.get("members")
    if not isinstance(members, list):
        return None
    return RRsetData(
        ttl=raw.get("ttl"),
        members=tuple(
            RRsetMember(
                value=m.get("value", ""),
                priority=m.get("priority"),
                weight=m.get("weight"),
                port=m.get("port"),
            )
            for m in members
            if isinstance(m, dict)
        ),
    )


# ── After-commit dispatch for agentless ops (#1539) ─────────────────────────
#
# An agentless op used to reach the provider in the middle of the request's
# transaction. If the commit then failed (audit insert error, deadlock, a
# dropped connection) the DNSRecord change AND its op row rolled back while
# the provider kept the write — a change nothing in the database recorded.
#
# Now the op row is written ``pending`` inside the transaction (the outbox)
# and the driver is called only once that transaction has committed, from an
# ``after_transaction_end`` listener on the session. Three properties carry
# the design:
#
# * **The outer commit, not a savepoint.** ``after_commit`` also fires when a
#   SAVEPOINT is released (``begin_nested``), so it only marks the state
#   committed when no nested transaction is open; dispatch waits for the end
#   of the ROOT transaction.
# * **No connection held across a provider call.** ``after_commit`` fires
#   while the committing session still holds its connection; a Celery task
#   engine is ``pool_size=1, max_overflow=0`` (``task_sessionmaker``), so a
#   second session opened there would wait for a connection that is only
#   released after the hook returns. ``after_transaction_end`` fires after
#   the root transaction has returned its connection to the pool. The
#   dispatch itself claims the rows and commits in one short session, calls
#   the driver holding no connection at all, then records the outcome in a
#   second short session.
# * **Claimed, not timed.** A row is moved ``pending`` → ``in_flight`` by a
#   conditional UPDATE before any driver call, and the retry sweep claims the
#   same way under ``FOR UPDATE SKIP LOCKED``; whichever claims first sends
#   it, the other finds nothing. ``next_attempt_at`` on an ``in_flight``
#   agentless row is its lease: past it, the sweep assumes the dispatcher
#   died and returns the row to the retry path. The outcome is written only
#   if the row still carries this dispatch's claim (``updated_at``), so a
#   dispatch that outlived its lease cannot overwrite a newer one.
#
# A rolled-back transaction leaves no row and nothing to dispatch; a process
# that dies after the commit leaves a committed ``pending`` row, which
# :func:`apply_pending_agentless_ops` replays once its grace window passes.

#: How long a freshly queued agentless op is left to the committing process
#: before the retry sweep may claim it instead.
AGENTLESS_DISPATCH_GRACE = timedelta(seconds=120)
#: Lease on a claimed (``in_flight``) agentless op: past it the sweep treats
#: the dispatch as lost. Generous on purpose — only a crashed or hung
#: dispatcher reaches it — and grown per op, since a Windows batch is one
#: PowerShell round trip per few records.
AGENTLESS_DISPATCH_LEASE = timedelta(minutes=10)
AGENTLESS_DISPATCH_LEASE_PER_OP = timedelta(seconds=1)
#: ``last_error`` of an op sent again because SpatiumDDI changed meanwhile.
REQUEUED_CHANGED_MEANWHILE = (
    "The name changed in SpatiumDDI while this was being sent; sending what it holds now."
)
# Ids per ``IN`` list when claiming: one bind parameter each, well under
# asyncpg's 32767.
_CLAIM_CHUNK = 5000

_DISPATCH_KEY = "spatium_agentless_dispatch"
_LISTENING_KEY = "spatium_agentless_dispatch_listening"


def agentless_dispatch_lease(count: int) -> timedelta:
    return AGENTLESS_DISPATCH_LEASE + AGENTLESS_DISPATCH_LEASE_PER_OP * count


@dataclass
class _AgentlessUnit:
    #: None on a zone-provision unit, which covers every agentless server
    #: of the zone's group.
    server_id: uuid.UUID | None
    op_rows: list[DNSRecordOp]
    batched: bool
    #: Set on a zone-provision unit (#1932): create this zone at the
    #: provider before the record ops queued after it; ``op_rows`` is empty.
    zone_id: uuid.UUID | None = None


@dataclass
class _DispatchState:
    bind: Any
    units: list[_AgentlessUnit] = field(default_factory=list)
    committed: bool = False
    #: DNS groups to wake once the root transaction commits (#3200): the
    #: ``collect_wake`` collector exists only inside a request, and the
    #: integration reconcilers that retract records run in Celery.
    wake_groups: set[uuid.UUID] = field(default_factory=set)


def _applied_values(now: datetime) -> dict[str, Any]:
    """The columns an applied op carries, besides one more attempt (#2108):
    ``_mark_applied`` sets them on a loaded row and ``mark_ops_applied`` in
    one UPDATE, so the two cannot stamp an applied op differently."""
    return {
        "state": "applied",
        "applied_at": now,
        "last_error": None,
        "next_attempt_at": None,
        "updated_at": now,
    }


def _mark_applied(row: DNSRecordOp, now: datetime) -> None:
    row.attempts = (row.attempts or 0) + 1
    for name, value in _applied_values(now).items():
        setattr(row, name, value)


async def mark_ops_applied(
    db: AsyncSession,
    ids: Sequence[uuid.UUID],
    now: datetime,
    loaded: dict[uuid.UUID, DNSRecordOp] | None = None,
) -> None:
    """``_mark_applied`` for ``ids`` as one UPDATE, without loading the rows
    (#2227: a split-horizon render retiring 800k queued ops as ORM objects
    held about 4 kB each, 3.7 GB, in the worker). The caller has locked the
    rows. ``loaded`` are rows of these ids already in the session: they get
    the same values as committed state, so a later read of one in this
    session sees the op applied and a flush does not write it again."""
    if not ids:
        return
    values = _applied_values(now)
    await db.execute(
        update(DNSRecordOp)
        .where(DNSRecordOp.id.in_(ids))
        .values(attempts=func.coalesce(DNSRecordOp.attempts, 0) + 1, **values)
        .execution_options(synchronize_session=False)
    )
    for op_id in ids:
        row = (loaded or {}).get(op_id)
        if row is None:
            continue
        if "attempts" in row.__dict__:
            set_committed_value(row, "attempts", (row.attempts or 0) + 1)
        for name, value in values.items():
            set_committed_value(row, name, value)


async def mark_ops_rendered(
    db: AsyncSession,
    ids: Sequence[uuid.UUID],
    now: datetime,
    loaded: dict[uuid.UUID, DNSRecordOp] | None = None,
) -> None:
    """``mark_ops_applied`` for ops a bundle carries that the agent has not
    said it runs (#7660). No attempt is counted: nothing was tried yet."""
    if not ids:
        return
    values = {
        "state": RENDERED_OP_STATE,
        "last_error": None,
        "next_attempt_at": None,
        "updated_at": now,
    }
    await db.execute(
        update(DNSRecordOp)
        .where(DNSRecordOp.id.in_(ids))
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    for op_id in ids:
        row = (loaded or {}).get(op_id)
        if row is None:
            continue
        for name, value in values.items():
            set_committed_value(row, name, value)


_MIRRORED_OP_FIELDS = (
    "state",
    "attempts",
    "applied_at",
    "last_error",
    "next_attempt_at",
    "updated_at",
    "superseded_by",
)


def _mirror_outcomes(
    targets: dict[uuid.UUID, DNSRecordOp], outcomes: dict[uuid.UUID, DNSRecordOp]
) -> None:
    """Copy a dispatch's recorded outcome onto the caller's in-memory rows,
    as committed state, so a handler reading ``op.state`` after its commit
    sees what happened without another round trip."""
    for oid, row in outcomes.items():
        orig = targets.get(oid)
        if orig is None or orig is row:
            continue
        for name in _MIRRORED_OP_FIELDS:
            set_committed_value(orig, name, getattr(row, name))


async def _claim(s: AsyncSession, ids: list[uuid.UUID], *, now: datetime) -> list[DNSRecordOp]:
    """Move the ``pending`` rows among ``ids`` to ``in_flight`` and return
    them in queue order. The caller commits.

    The conditional UPDATE is the claim: when the inline dispatch and the
    retry sweep race for a row, Postgres re-checks ``state = 'pending'``
    after the lock wait, so exactly one of them gets it.
    """
    claimed: list[uuid.UUID] = []
    lease_until = now + agentless_dispatch_lease(len(ids))
    for i in range(0, len(ids), _CLAIM_CHUNK):
        claimed.extend(
            (
                await s.execute(
                    update(DNSRecordOp)
                    .where(
                        DNSRecordOp.id.in_(ids[i : i + _CLAIM_CHUNK]),
                        DNSRecordOp.state == "pending",
                    )
                    .values(state="in_flight", updated_at=now, next_attempt_at=lease_until)
                    .returning(DNSRecordOp.id)
                    .execution_options(synchronize_session=False)
                )
            )
            .scalars()
            .all()
        )
    rows: list[DNSRecordOp] = []
    for i in range(0, len(claimed), _CLAIM_CHUNK):
        rows.extend(
            (
                await s.execute(
                    select(DNSRecordOp)
                    .where(DNSRecordOp.id.in_(claimed[i : i + _CLAIM_CHUNK]))
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
    rows.sort(key=lambda r: (r.created_at, r.seq or 0))
    return rows


async def _dispatch_claimed(
    bind: Any,
    server: DNSServer,
    rows: list[DNSRecordOp],
    *,
    batched: bool,
    claimed_at: datetime,
) -> dict[uuid.UUID, DNSRecordOp]:
    """Send claimed rows to ``server``'s driver, then record the outcome.

    The driver is called holding no database connection; the outcome is
    written in a fresh short session and only onto rows that still carry
    this dispatch's claim. Returns the updated rows by id.
    """
    from app.services.dns import agentless_reconcile  # noqa: PLC0415 — it imports us

    unreplayable = {r.id for r in rows if _change_from_op_row(r) is None}
    # #7083 — what goes to the provider is decided now, from what SpatiumDDI
    # holds now, not replayed from the queued rows.
    plan = await agentless_reconcile.plan_dispatch(bind, server, rows)
    jobs = plan.jobs

    errors: dict[uuid.UUID, str | None] = {}
    refused: set[uuid.UUID] = set()

    def _record(job: agentless_reconcile.Job, error: str | None) -> None:
        for oid in job.op_ids:
            errors[oid] = error

    if jobs:
        # #1932 — a zone SpatiumDDI auto-created and has not yet confirmed at
        # the provider is created before its ops are sent, by whichever path
        # sends them first. Ops whose zone still could not be created are held
        # back with that error instead of failing "no such zone".
        blocked = await _ensure_pending_zones_for_ops(bind, server, {j.zone_name for j in jobs})
        for job in jobs:
            if zone_error := blocked.get(job.zone_name):
                _record(
                    job,
                    ps_error_text(
                        f"zone {job.zone_name} could not be created at the provider: {zone_error}",
                        500,
                    ),
                )
        jobs = [j for j in jobs if j.zone_name not in blocked]
    left: set[uuid.UUID] = set()
    sent: set[uuid.UUID] = set()
    if jobs:
        # Read last, right before the send: a claimed change can wait behind
        # other servers' for a while, and its zone can be deleted or moved then.
        zones = await _zones_of_ops(bind, server, rows)
        zone_of = {r.id: r.zone_id for r in rows}
        sendable: list[agentless_reconcile.Job] = []
        for job in jobs:
            found = [zones[z] for oid in job.op_ids if (z := zone_of.get(oid)) is not None]
            if any(z.left for z in found):
                left.update(job.op_ids)
            elif any(z.refused for z in found):
                _record(
                    job,
                    f"zone {job.zone_name} could not be created at the provider: "
                    "it is in the Trash",
                )
            else:
                sendable.append(job)
                if not any(z.found_there for z in found):
                    sent.update(job.op_ids)
        jobs = sendable
    if jobs:
        try:
            driver = get_driver(server.driver)
            if batched:
                flat = [(job, c) for job in jobs for c in job.changes]
                results = (
                    await driver.apply_record_changes(server, [c for _j, c in flat]) if flat else []
                )
                failed: dict[int, str] = {}
                for (job, _c), res in zip(flat, results, strict=True):
                    if res.refused:
                        refused.update(job.op_ids)
                    if not res.ok:
                        failed.setdefault(id(job), ps_error_text(res.error or "unknown", 500))
                for job in jobs:
                    _record(job, failed.get(id(job)))
            else:
                for job in jobs:
                    op_name = None
                    try:
                        ttl_refused: CloudDNSTTLNotSetError | None = None
                        for change in job.changes:
                            op_name = change.op
                            try:
                                await driver.apply_record_change(server, change)
                            except CloudDNSTTLNotSetError as exc:
                                # The value was written: the rest of the job
                                # still goes, so the error stays true (#7300).
                                ttl_refused = exc
                        if ttl_refused is not None:
                            raise ttl_refused
                        _record(job, None)
                    except Exception as exc:  # noqa: BLE001 — per-op wire error
                        logger.warning(
                            "record_op_failed_agentless",
                            server=str(server.id),
                            driver=server.driver,
                            zone=job.zone_name,
                            op=op_name,
                            error=str(exc),
                        )
                        # A timeout has no text, and no text reads as no
                        # error (#7179).
                        _record(job, ps_error_text(str(exc), 500) or exc.__class__.__name__)
                        if isinstance(exc, RecordChangeRefused):
                            refused.update(job.op_ids)
        except Exception as exc:  # noqa: BLE001 — whole-batch wire / auth failure
            logger.warning(
                "record_op_batch_failed",
                server=str(server.id),
                driver=server.driver,
                count=len(jobs),
                error=str(exc),
            )
            for job in jobs:
                for oid in job.op_ids:
                    errors.setdefault(oid, ps_error_text(str(exc), 500) or exc.__class__.__name__)

    now = datetime.now(UTC)
    ids = [r.id for r in rows]
    covered_ids = {oid for k in plan.keys for oid in k.covered}
    async with AsyncSession(bind, expire_on_commit=False) as s:
        # One ascending pass over the rows written here: the ones claimed, and
        # the older ones this send covers.
        lock_ids = sorted({*ids, *covered_ids})
        locked: list[DNSRecordOp] = []
        for i in range(0, len(lock_ids), _CLAIM_CHUNK):
            locked.extend(
                (
                    await s.execute(
                        select(DNSRecordOp)
                        .where(DNSRecordOp.id.in_(lock_ids[i : i + _CLAIM_CHUNK]))
                        .order_by(DNSRecordOp.id)
                        .with_for_update()
                    )
                )
                .scalars()
                .all()
            )
        claimed_ids = set(ids)
        current = sorted(
            (
                r
                for r in locked
                if r.id in claimed_ids and r.state == "in_flight" and r.updated_at == claimed_at
            ),
            key=lambda r: (r.created_at, r.seq or 0),
        )
        again = await agentless_reconcile.changed_since(s, plan.keys)
        if len(current) < len(ids):
            # The lease ran out and the sweep took the row back (or it was
            # purged with its zone): its outcome is no longer ours to write.
            # A replay of the same RRset is idempotent.
            logger.warning(
                "agentless_dispatch_outcome_dropped",
                server=str(server.id),
                dropped=len(ids) - len(current),
            )
        failures: list[tuple[DNSRecordOp, str]] = []
        applied = 0
        for row in current:
            if row.id in unreplayable:
                # No record payload to send (a DNSSEC signal op reaching an
                # agentless primary): it can never apply, so say so once.
                row.state = "failed"
                row.last_error = "op carries no replayable record payload for an agentless driver"
                row.next_attempt_at = None
                row.updated_at = now
                continue
            if row.id in left:
                row.state = "superseded"
                row.last_error = "Not sent: the zone was deleted, or moved to another group."
                row.next_attempt_at = None
                row.updated_at = now
                continue
            error = errors.get(row.id, "dispatch produced no result")
            if error is not None:
                failures.append((row, error))
            elif row.id in again:
                # Changed while it was being sent (#7083): not done yet.
                row.state = "pending"
                row.last_error = REQUEUED_CHANGED_MEANWHILE
                row.next_attempt_at = now
                row.updated_at = now
            else:
                _mark_applied(row, now)
                applied += 1
        # One send per name covered every older change of it, so none of them is
        # sent after it (#7083).
        by_id = {r.id: r for r in locked}
        for key in plan.keys:
            newest = by_id.get(key.claimed[-1])
            if not key.merged or newest is None or newest.state != "applied":
                continue
            for oid in key.claimed[:-1]:
                older = by_id.get(oid)
                if older is not None and older.state == "applied":
                    applied -= 1
                    supersede(older, newest.id, now)
            for oid in key.covered:
                older = by_id.get(oid)
                if older is not None and older.state == "pending":
                    supersede(older, newest.id, now)
        if failures:
            # A refusal is final: retried once the server's copy had changed,
            # the same change could be allowed and put the old value there.
            for row, message in failures:
                if row.id in refused:
                    row.attempts += 1
                    row.state = "failed"
                    row.last_error = message
                    row.next_attempt_at = None
                    row.updated_at = now
            await fail_attempts(s, [f for f in failures if f[0].id not in refused], now=now)
            # The request's own audit row was committed before the provider
            # was called, so a provider refusal gets its own (#1539) — the
            # failure is never visible only in a log line.
            for row, message in failures:
                rec = row.record or {}
                s.add(
                    AuditLog(
                        user_display_name="<system>",
                        auth_source="system",
                        action="agentless_push_failed",
                        resource_type="dns_record_op",
                        resource_id=str(row.id),
                        resource_display=(
                            f"{row.op} {rec.get('type')} {rec.get('name')}.{row.zone_name}"
                        )[:500],
                        result="error",
                        error_detail=message,
                        new_value={"state": row.state, "attempts": row.attempts},
                    )
                )
        await s.commit()
    if len(current) < len(ids):
        kept_ids = {r.id for r in current}
        await _retract_zone_removed_mid_dispatch(
            bind, server, [r for r in rows if r.id in sent and r.id not in kept_ids]
        )
    if applied or failures:
        logger.info(
            "record_op_applied_agentless",
            server=str(server.id),
            driver=server.driver,
            applied=applied,
            failed=len(failures),
        )
    # Queue order, so the last applied op of a zone carries its latest serial.
    applied_zones = {
        row.zone_id: (row.zone_name, row.target_serial)
        for row in current
        if row.state == "applied" and row.zone_id is not None
    }
    await _report_served_serials(bind, server, applied_zones)
    return {r.id: r for r in current}


@dataclass(frozen=True)
class _OpZone:
    """The zone of a claimed op as it is now, seen from the op's server."""

    #: Deleted for good, or no longer in the server's group.
    left: bool = False
    #: In the Trash, and never created there.
    refused: bool = False
    #: Auto-created by SpatiumDDI, but the server had one of that name already.
    found_there: bool = False


async def _zones_of_ops(
    bind: Any, server: DNSServer, rows: Collection[DNSRecordOp]
) -> dict[uuid.UUID, _OpZone]:
    ids = {r.zone_id for r in rows if r.zone_id is not None}
    out = {zone_id: _OpZone(left=True) for zone_id in ids}
    if not ids:
        return out
    async with AsyncSession(bind) as s:
        zones = await s.scalars(
            select(DNSZone)
            .where(DNSZone.id.in_(ids), DNSZone.group_id == server.group_id)
            .execution_options(include_deleted=True)
        )
        for zone in zones.all():
            created = str(server.id) in (zone.agentless_created_server_ids or [])
            refused = False
            if (
                zone.deleted_at is not None
                and zone.agentless_create_due_at is not None
                and not created
            ):
                _moved, in_place = await agentless_held.known_copies(s, zone.id)
                refused = server.id not in in_place
            out[zone.id] = _OpZone(
                refused=refused, found_there=zone.is_auto_generated and not created
            )
    return out


async def _report_served_serials(
    bind: Any, server: DNSServer, zones: dict[uuid.UUID, tuple[str, int | None]]
) -> None:
    """Store the serial ``server`` serves for each zone a dispatch wrote to (#1779).

    Only for a driver whose server numbers the zone itself and can be asked
    what it serves (``reconcile_zone_serial``: ``technitium_api``). Every
    record write there moves the server's own serial, so the one read when
    the zone was created goes stale on the first write and the sync status
    would compare it with ours; a server behind ours (our serial moved to a
    new day's ``YYYYMMDD00``) is raised to it first. What is stored is what
    the server answered, never ours. Best effort, after the outcome commit: a
    failure leaves the previous state, and never the op's outcome, changed.
    """
    if not zones:
        return
    try:
        hook = getattr(get_driver(server.driver), "reconcile_zone_serial", None)
    except Exception:  # noqa: BLE001 — an unknown driver has nothing to report
        return
    if not callable(hook):
        return
    served: dict[uuid.UUID, int] = {}
    for zone_id, (zone_name, target) in zones.items():
        try:
            serial = await hook(server, zone_name, target)
        except Exception as exc:  # noqa: BLE001 — reporting is best effort
            logger.warning(
                "dns.zone.served_serial_unread",
                server=str(server.id),
                zone=zone_name,
                error=str(exc)[:500],
            )
            continue
        if serial is not None:
            served[zone_id] = serial
    if not served:
        return
    try:
        async with AsyncSession(bind, expire_on_commit=False) as s:
            for zone_id, serial in served.items():
                if await s.get(DNSZone, zone_id) is None:
                    continue  # deleted while the dispatch ran
                await technitium_api_apex.record_served_serial(s, server.id, zone_id, serial)
            await s.commit()
    except Exception as exc:  # noqa: BLE001 — reporting is best effort
        logger.warning(
            "dns.zone.served_serial_store_failed", server=str(server.id), error=str(exc)[:500]
        )


async def _retract_zone_removed_mid_dispatch(
    bind: Any, server: DNSServer, dropped: list[DNSRecordOp]
) -> None:
    """Re-send a permanent zone delete's removal to ``server`` when a dispatch
    that was already in flight outlived it (#3688).

    A record write claims its op row, then calls the provider with no lock. A
    permanent zone delete that commits in between sweeps the claimed row and
    pushes the zone's removal; the in-flight call can then reach the provider
    AFTER it, and its outcome is dropped with the row. So the removal is sent
    again — but this is a zone DELETE at a customer's provider, and a dropped
    outcome has several other causes (the retry sweep reclaiming an expired
    lease, a zone move, a server move, a soft delete), so it fires only when
    every one of these holds:

    - the change was sent, which it is not while the zone's create is refused:
      a zone of that name there is not SpatiumDDI's (nor is one that an
      auto-created zone only found there);
    - the op carries the id of the zone it was queued for, and that zone row
      is gone (a permanent delete; a soft-deleted or moved zone still has its
      row, and an op queued before ``zone_id`` existed is left alone);
    - the server is still in the group it was in when the op was claimed, and
      still enabled with credentials — the permanent delete pushed only to that
      group's enabled servers, and a server moved away (#934) may serve a live
      zone of the same name in its new group;
    - no zone of that name exists in that group now, live or in the Trash (a
      zone re-created since, or a sibling view's same-named zone, is what the
      provider's zone of that name is for);
    - no other group's zone of that name may share the server's provider copy,
      which the delete kept for that reason (#3812).

    The zone delete is idempotent at the provider (an absent zone reports
    unchanged), and no database session is open across the calls. Best
    effort: a failure is logged, never raised.
    """
    by_zone: dict[uuid.UUID, list[DNSRecordOp]] = {}
    for r in dropped:
        if r.zone_id is not None:
            by_zone.setdefault(r.zone_id, []).append(r)
    if not by_zone:
        return
    try:
        claimed_group_id = server.group_id
        async with AsyncSession(bind) as s:
            now_server = (
                await s.execute(
                    select(
                        DNSServer.group_id,
                        DNSServer.is_enabled,
                        DNSServer.credentials_encrypted.isnot(None),
                    ).where(DNSServer.id == server.id)
                )
            ).one_or_none()
            if (
                now_server is None
                or now_server[0] != claimed_group_id
                or not now_server[1]
                or not now_server[2]
            ):
                return
            surviving = set(
                (
                    await s.execute(
                        select(DNSZone.id)
                        .where(DNSZone.id.in_(list(by_zone)))
                        .execution_options(include_deleted=True)
                    )
                )
                .scalars()
                .all()
            )
            gone = {zid: rows for zid, rows in by_zone.items() if zid not in surviving}
            if not gone:
                return
            names = sorted({rows[0].zone_name for rows in gone.values()})
            present = set(
                (
                    await s.execute(
                        select(DNSZone.name)
                        .where(DNSZone.group_id == claimed_group_id, DNSZone.name.in_(names))
                        .execution_options(include_deleted=True)
                    )
                )
                .scalars()
                .all()
            )
            # #3812: a provider copy another group's zone of that name may use
            # was kept by the delete; re-sending the removal would take it.
            from app.services.dns.zone_move import shared_zone_copy_servers  # noqa: PLC0415

            for name in names:
                if name in present:
                    continue
                probe = DNSZone(id=uuid.uuid4(), group_id=claimed_group_id, name=name)
                if server.id in (await shared_zone_copy_servers(s, probe)).keep_ids:
                    present.add(name)
        from app.drivers.dns._cloud_base import CloudDNSDriverBase  # noqa: PLC0415

        driver = get_driver(server.driver)
        for name in names:
            if name in present:
                continue
            # The leaked records, for a cloud provider that must empty a zone
            # before deleting it; it removes only these, never anything else.
            managed = [
                c.record
                for rows in gone.values()
                for r in rows
                if r.zone_name == name and (c := _change_from_op_row(r)) is not None
            ]
            zone = DNSZone(id=uuid.uuid4(), group_id=claimed_group_id, name=name)
            if server.driver == "windows_dns":
                # #7388 — the deleted row's kind is not known here, and a late
                # record write cannot make a zone on Windows: only an empty
                # one may still go.
                zone.zone_type = "forward"
            if isinstance(driver, CloudDNSDriverBase):
                changed = await driver.apply_zone_change(
                    server, zone, "delete", managed_records=managed
                )
            else:
                changed = await driver.apply_zone_change(server, zone, "delete")
            logger.warning(
                "agentless_dispatch_after_zone_delete_retracted",
                server=str(server.id),
                driver=server.driver,
                zone=name,
                # Text means that the zone was left there (``ZoneLeft``).
                changed=changed is not False and not isinstance(changed, str),
            )
    except Exception as exc:  # noqa: BLE001 — the dispatch itself already finished
        logger.warning(
            "agentless_dispatch_after_zone_delete_retract_failed",
            server=str(server.id),
            driver=server.driver,
            error=str(exc),
        )


# #1932 — a zone SpatiumDDI auto-creates (a subnet's reverse zone, from IPAM
# create / auto-sync / DDNS) has to reach an agentless group's provider before
# any record op for it can. ``DNSZone.agentless_create_due_at`` records that the
# create is outstanding: set in the creating transaction, cleared once every
# agentless server of the group holds the zone. It is the ONLY thing that makes
# SpatiumDDI create a zone outside a zone endpoint, so a zone that reached the
# provider once is never re-created behind the operator's back — deleting it
# there is a deliberate act, which Sync with Servers and the drift report also
# leave alone.
#: Retry interval for an outstanding provider create, on the sweep path.
AGENTLESS_ZONE_CREATE_RETRY = timedelta(minutes=5)
#: Zone creates run inline from one commit; the rest are the sweep's. A
#: /17 subnet auto-creates 128 reverse zones (#1840), and the request that
#: created them waits on its own after-commit dispatch.
AGENTLESS_INLINE_ZONE_CREATES = 16
#: Zone creates per retry-sweep tick (one provider call per zone and server;
#: Route 53 throttles its API at a few requests per second per account).
AGENTLESS_SWEEP_ZONE_CREATES = 32


async def _create_zone_at_provider(
    server: DNSServer, zone: DNSZone, *, only_ours: bool = False, take_live: bool = False
) -> tuple[str | None, bool]:
    """Create ``zone`` on one agentless server. Returns ``(error, created)``:
    ``error`` is None when the zone is there afterwards; ``created`` is True
    only when this call made it (the driver reported a change), so it is the
    "SpatiumDDI created it here" fact (#1771) that a later retire needs.
    Never raises: callers are past a commit.

    A zone of this name that the driver takes (an empty one, a Route 53 zone
    from this row's own earlier attempt) counts as present. One it refuses to
    adopt (``CloudDNSConflictError``) is a live zone nobody was asked about, so
    that is an error and nothing is written into it (#7266). ``take_live``
    takes it all the same, for a zone that was read from it (see
    :func:`_zones_to_take_live`).

    ``only_ours`` (a zone an operator made while the server was off, #7084):
    a refusal to adopt stays an error, as it is on the create request of a
    server that is on, so nothing is written into the zone already there. So
    does "it was there already" from a driver that cannot tell whose it is."""
    from app.drivers.dns._cloud_base import CloudDNSConflictError  # noqa: PLC0415

    try:
        driver = get_driver(server.driver)
        if not hasattr(driver, "apply_zone_change"):
            return None, False
        changed = await driver.apply_zone_change(server, zone, "create")
        if only_ours and changed is False and not driver.zone_create_tells_ours:
            # Also after a create of ours whose answer was lost: from here the
            # two look the same, and a zone taken over by mistake is lost data.
            raise CloudDNSConflictError(
                f"a zone named {zone.name.rstrip('.')} already exists there, and SpatiumDDI "
                "did not create it. Remove it there, or run Sync with Servers to take it over."
            )
    except CloudDNSConflictError as exc:
        if only_ours or not take_live:
            logger.warning(
                "dns.zone.provision_agentless_live",
                server=str(server.id),
                zone=zone.name,
                detail=ps_error_text(str(exc), 500),
            )
            # First what to do: the answer is cut to a length.
            return (
                ps_error_text(
                    "nothing was written to it; Sync with Servers takes the zone over. " f"{exc}",
                    500,
                ),
                False,
            )
        logger.info(
            "dns.zone.provision_agentless_exists",
            server=str(server.id),
            zone=zone.name,
            detail=ps_error_text(str(exc), 500),
        )
        return None, False
    except Exception as exc:  # noqa: BLE001 — post-commit; retried
        logger.warning(
            "dns.zone.provision_agentless_failed",
            server=str(server.id),
            zone=zone.name,
            error=ps_error_text(str(exc), 500),
        )
        return ps_error_text(str(exc), 500) or exc.__class__.__name__, False
    # A driver that reports nothing (None) counts as having changed the
    # provider, as ``_push_zone_to_agentless_servers`` reads it (#1537).
    return None, changed is not False


async def _agentless_zone_targets(s: AsyncSession, group_id: uuid.UUID) -> list[DNSServer]:
    """The group's agentless servers with credentials, enabled or not."""
    servers = (
        (
            await s.execute(
                select(DNSServer).where(
                    DNSServer.group_id == group_id,
                    DNSServer.credentials_encrypted.isnot(None),
                )
            )
        )
        .scalars()
        .all()
    )
    return [srv for srv in servers if is_agentless(srv.driver)]


async def _servers_sharing_our_copy(
    s: AsyncSession, zone: DNSZone, servers: Sequence[DNSServer], in_place: set[uuid.UUID]
) -> set[uuid.UUID]:
    """Those of ``servers`` that reach a provider copy of ``zone`` SpatiumDDI is
    known to use already: two servers can share one account, and the copy the
    second finds there is ours (#7084). ``in_place`` are the servers that have
    this zone already.

    Only what is known counts. A zone row of this name that is itself still
    waiting for its create, or was refused, says nothing about the copy, and nor
    does a server whose account cannot be read."""
    using = set(in_place)
    others = await s.execute(
        select(DNSZone)
        .where(
            func.lower(func.rtrim(DNSZone.name, ".")) == zone.name.rstrip(".").lower(),
            DNSZone.id != zone.id,
        )
        .execution_options(include_deleted=True)
    )
    for other in others.scalars():
        using |= {uuid.UUID(x) for x in (other.agentless_created_server_ids or [])}
        if other.agentless_create_due_at is None:
            using |= {srv.id for srv in await _agentless_zone_targets(s, other.group_id)}
    known = {
        (srv.driver, get_driver(srv.driver).provider_identity(srv))
        for srv in (await s.execute(select(DNSServer).where(DNSServer.id.in_(using)))).scalars()
        if is_agentless(srv.driver)
    }
    return {
        srv.id
        for srv in servers
        if (ident := get_driver(srv.driver).provider_identity(srv)) is not None
        and (srv.driver, ident) in known
    }


async def _zones_to_take_live(
    s: AsyncSession, zone: DNSZone, servers: Sequence[DNSServer], in_place: set[uuid.UUID]
) -> set[uuid.UUID]:
    """Those of ``servers`` where a zone found holding records is SpatiumDDI's
    to write into (#7266):

    * ``zone`` was imported from a provider of that kind and no server has it
      yet. An import from before #7114 waits for exactly that; a later one is
      checked before it is committed, and marks the server it was read from.
    * an earlier zone of this name, now in the Trash, was created there by
      SpatiumDDI."""
    rows = await s.scalars(
        select(DNSZone)
        .where(
            DNSZone.group_id == zone.group_id,
            DNSZone.name == zone.name,
            DNSZone.id != zone.id,
            DNSZone.deleted_at.is_not(None),
        )
        .execution_options(include_deleted=True)
    )
    made = {uuid.UUID(x) for z in rows for x in (z.agentless_created_server_ids or [])}
    return {
        srv.id
        for srv in servers
        if srv.id in made or (not in_place and zone.import_source == srv.driver)
    }


async def _ensure_zone_at_provider(bind: Any, zone_id: uuid.UUID) -> dict[uuid.UUID, str | None]:
    """Create an outstanding zone on its group's enabled agentless servers.

    Does nothing unless ``agentless_create_due_at`` is set. Clears it when
    every agentless server holds the zone; otherwise pushes it back by
    :data:`AGENTLESS_ZONE_CREATE_RETRY` (a paused server counts as not yet
    holding it, so the zone follows it once it is resumed). Returns the
    per-server outcome (None = present). No connection is held across a
    provider call."""
    async with AsyncSession(bind, expire_on_commit=False) as s:
        zone = await s.get(DNSZone, zone_id)
        if zone is None or zone.deleted_at is not None or zone.agentless_create_due_at is None:
            return {}
        group_id = zone.group_id
        servers = await _agentless_zone_targets(s, group_id)
        held_back = await agentless_held.creates_owed(s, zone_id)
        moved, noted = await agentless_held.known_copies(s, zone_id)
        created_on = {uuid.UUID(x) for x in (zone.agentless_created_server_ids or [])}
        in_place = (created_on | noted) - held_back
        if held_back:
            # Not asked to create it: a provider that has the zone may refuse.
            in_place |= held_back & (
                moved | await _servers_sharing_our_copy(s, zone, servers, in_place)
            )
        take_live = await _zones_to_take_live(s, zone, servers, in_place)
        apex: dict[str, Any] | None = None
        if any(srv.driver == technitium_api_apex.DRIVER for srv in servers):
            apex = await technitium_api_apex.zone_apex_for(s, zone)
    await agentless_held.note_copy_ids(bind, zone, [srv for srv in servers if srv.id in in_place])
    async with AsyncSession(bind) as s:
        remembered = await agentless_held.remembered_copies(s, zone)
    outcomes: dict[uuid.UUID, str | None] = {}
    created: list[str] = []
    for server in servers:
        if agentless_held.held_reason(server) is None:
            if server.id in in_place:
                outcomes[server.id] = None
            else:
                have_it = [
                    o
                    for o in servers
                    if o.id != server.id
                    and o.driver == server.driver
                    and (o.id in in_place or outcomes.get(o.id, "not there") is None)
                ]
                try:
                    same_copy = await agentless_held.reaches_the_copy_of(
                        server, have_it, zone.name, remembered.get(server.id, {})
                    )
                except Exception as exc:  # noqa: BLE001 — post-commit; retried
                    outcomes[server.id] = ps_error_text(str(exc), 500) or exc.__class__.__name__
                    continue
                blocked = await agentless_held.delete_old_zone_first(
                    bind, server.id, zone.id, zone.name, new_zone_near=same_copy is not False
                )
                if blocked is not None:
                    outcomes[server.id] = blocked
                    continue
                if same_copy:
                    outcomes[server.id] = None
                else:
                    outcomes[server.id], made = await _create_zone_at_provider(
                        server,
                        zone,
                        only_ours=server.id in held_back,
                        take_live=server.id in take_live,
                    )
                    if made:
                        created.append(str(server.id))
            write_apex = (
                getattr(get_driver(server.driver), "apply_zone_apex", None)
                if server.driver == technitium_api_apex.DRIVER
                else None
            )
            if outcomes[server.id] is None and callable(write_apex):
                # #1774: the create gave the zone Technitium's own SOA and NS,
                # as on the zone-create route. A failure leaves the create due,
                # so the next sweep writes the apex again.
                try:
                    await write_apex(
                        server, zone.name, apex, serial=int(zone.last_serial or 0) or None
                    )
                except Exception as exc:  # noqa: BLE001 — post-commit; retried
                    logger.warning(
                        "dns.zone.provision_agentless_apex_failed",
                        server=str(server.id),
                        zone=zone.name,
                        error=ps_error_text(str(exc), 500),
                    )
                    outcomes[server.id] = ps_error_text(str(exc), 500) or exc.__class__.__name__
    done = len(outcomes) == len(servers) and all(e is None for e in outcomes.values())
    names = {srv.id: srv.name for srv in servers}
    failures = "; ".join(
        f"{names[sid]}: {ps_error_text(' '.join(e.split()), 300)}"
        for sid, e in outcomes.items()
        if e is not None
    )
    # #6157 — NULL: not created yet. "": every enabled server holds the zone and
    # only a paused one is still owed it, so there is nothing to report. With
    # every server paused nothing was tried, so what is stored stays.
    reported: dict[str, Any] = {}
    if outcomes or done:
        reported["agentless_create_error"] = failures or (None if done or not outcomes else "")
    async with AsyncSession(bind) as s:
        await s.execute(
            update(DNSZone)
            .where(
                DNSZone.id == zone_id,
                DNSZone.group_id == group_id,
                DNSZone.agentless_create_due_at.is_not(None),
            )
            .values(
                agentless_create_due_at=(
                    None if done else datetime.now(UTC) + AGENTLESS_ZONE_CREATE_RETRY
                ),
                **reported,
            )
            .execution_options(synchronize_session=False)
        )
        deleted_meanwhile = False
        if created:
            # Durable "SpatiumDDI created it here" (#1771); a retry after a
            # partial failure keeps what an earlier attempt recorded.
            row = (
                await s.execute(
                    select(DNSZone)
                    .where(DNSZone.id == zone_id)
                    .with_for_update()
                    .execution_options(populate_existing=True, include_deleted=True)
                )
            ).scalar_one_or_none()
            deleted_meanwhile = row is None
            if row is not None:
                row.agentless_created_server_ids = sorted(
                    set(row.agentless_created_server_ids or []) | set(created)
                )
        # After the zone row: a zone delete locks that before the zone's ops.
        await agentless_held.settle_zone_creates(s, zone_id, outcomes)
        if not done and await s.scalar(select(DNSZone.id).where(DNSZone.id == zone_id)):
            await agentless_held.note_in_place(
                s, zone, [sid for sid, error in outcomes.items() if error is None]
            )
        await s.commit()
    if deleted_meanwhile:
        # Deleted for good while the create was on its way: the delete read it
        # as never made there, so what was just made is taken away here.
        made_op = DNSRecordOp(zone_id=zone_id, zone_name=zone.name, op="create", record={})
        for server in servers:
            if str(server.id) in created:
                await _retract_zone_removed_mid_dispatch(bind, server, [made_op])
    if not done:
        await agentless_held.note_copy_ids(
            bind, zone, [srv for srv in servers if outcomes.get(srv.id, "not there") is None]
        )
    return outcomes


async def note_zones_seen_at_provider(
    db: AsyncSession,
    server: DNSServer,
    seen: Sequence[tuple[DNSZone, str | None, bool]],
) -> None:
    """Carry what Sync with Servers found on ``server`` onto the zones still
    waiting for their provider create (#6157). Each entry is ``(zone, error,
    created)``: the server's refusal, or None when it holds the zone now, and
    ``created`` when the sync's own push made it (#1771).

    Call it after the last provider call: it queries, and that flushes the
    caller's pending audit rows, which takes the audit-chain lock.

    The marker is cleared only when this server is the group's one agentless
    server. With a second one, or on ``technitium_api`` (whose zone apex is
    written after the create, #1774), the zone is left to the retry sweep,
    made due now."""
    pending = [entry for entry in seen if entry[0].agentless_create_due_at is not None]
    if not pending:
        return
    targets = {s.id for s in await _agentless_zone_targets(db, server.group_id)}
    clears = targets == {server.id} and server.driver != technitium_api_apex.DRIVER
    for zone, error, created in pending:
        if error is not None:
            zone.agentless_create_error = (
                f"{server.name}: {ps_error_text(' '.join(error.split()), 300)}"
            )
            continue
        if created:
            zone.agentless_created_server_ids = sorted(
                set(zone.agentless_created_server_ids or []) | {str(server.id)}
            )
        # The zone is taken as there: nothing is owed to this server, and a
        # later delete must not read the create as never done.
        await agentless_held.settle_zone_creates(db, zone.id, {server.id: None})
        if clears:
            zone.agentless_create_due_at = None
            zone.agentless_create_error = None
        else:
            zone.agentless_create_due_at = datetime.now(UTC)
            await agentless_held.note_in_place(db, zone, [server.id])


async def servers_not_created_by_us(db: AsyncSession, zone: DNSZone) -> set[uuid.UUID]:
    """The group's agentless servers a retire must NOT send ``delete`` to
    (#1771): every one where SpatiumDDI did not create ``zone``.

    ``agentless_created_server_ids`` is written only when the provider create
    reported a change, so a same-named zone the operator already had there
    (adopted, or refused as foreign) is left alone, and so is every zone that
    pre-dates the column (NULL reads as "not ours"). A delete the operator asks
    for explicitly does not use this."""
    ours = {uuid.UUID(x) for x in (zone.agentless_created_server_ids or [])}
    return {s.id for s in await _agentless_zone_targets(db, zone.group_id)} - ours


async def provision_zone_at_agentless_servers(
    db: AsyncSession,
    zone: DNSZone,
    *,
    read_from: uuid.UUID | None = None,
    imported: bool = False,
) -> bool:
    """Have a zone this transaction auto-created reach its group's agentless
    servers (#1932). Returns whether a provider create was queued.

    The zone endpoints push synchronously (the router's
    ``_push_zone_to_agentless_servers``) and fail the request on a provider
    error. An auto-created reverse zone is a side effect of a larger
    transaction that must not fail over a provider, so the zone is marked
    (``agentless_create_due_at``) and the create runs after the commit, ahead
    of the record ops the caller enqueues next. Whatever sends one of those
    ops — the inline dispatch or the retry sweep, in either order — creates a
    still-marked zone first, and a create that fails holds its ops back with
    that error rather than letting them fail "no such zone". Agent-managed
    groups are untouched: the bundle carries their zones.

    ``read_from`` (an import): the server the zone was just read from. It has
    the zone, so nothing is created there (#7114).

    ``imported``: a hosted server that is off or paused is owed the create, as
    after Add Zone, so a live zone it turns out to hold is refused (#7266).
    """
    from app.drivers.dns._cloud_base import CloudDNSDriverBase  # noqa: PLC0415

    targets = await _agentless_zone_targets(db, zone.group_id)
    if not targets:
        return False
    # #6159 — an import can bring a forward / stub / secondary zone. Windows is
    # given primary zones only (the zone create refuses the rest), so nothing
    # is owed to it: a marker would be retried, and reported, for good.
    if zone.zone_type != "primary" and all(t.driver == "windows_dns" for t in targets):
        return False
    # Technitium is left to the create: the zone's apex is written after it.
    have_it = [
        t.id for t in targets if t.id == read_from and t.driver != technitium_api_apex.DRIVER
    ]
    if len(have_it) == len(targets):
        return False
    # The grace leaves the first attempt to the committing process, as for
    # its record ops; the sweep picks the zone up if that process dies.
    zone.agentless_create_due_at = datetime.now(UTC) + AGENTLESS_DISPATCH_GRACE
    await db.flush()
    held = [
        t
        for t in targets
        if imported
        and t.id not in have_it
        and agentless_held.held_reason(t) is not None
        and isinstance(get_driver(t.driver), CloudDNSDriverBase)
    ]
    if held:
        await agentless_held.queue_zone_create(db, zone, held, in_place_on=have_it)
    else:
        await agentless_held.note_in_place(db, zone, have_it)
    note_zone_provision(db, zone.id)
    _defer_unit(db, _AgentlessUnit(server_id=None, op_rows=[], batched=False, zone_id=zone.id))
    return True


# #6157 — the zones a request queued for, or found still waiting on, a
# provider create. Read back after its commit so the answer can say which of
# them are not on the server.
_ZONE_PROVISIONS_KEY = "spatium_zone_provisions"
_ZONE_WARNING_LIMIT = 5


def note_zone_provision(db: AsyncSession, zone_id: uuid.UUID) -> None:
    db.sync_session.info.setdefault(_ZONE_PROVISIONS_KEY, set()).add(zone_id)


# A tenant user's write that left a subnet without a reverse zone for part of
# its range: it creates none (``ensure_reverse_zones_for_subnet``).
_REVERSE_ZONE_WITHHELD_KEY = "spatium_reverse_zone_withheld"
REVERSE_ZONE_WITHHELD_WARNING = (
    "Reverse DNS is not set up for all of this network, so some of its addresses "
    "get no PTR record. A tenant user's subnet does not create reverse zones; ask "
    "an administrator to set up reverse DNS for it."
)


def note_reverse_zone_withheld(db: AsyncSession) -> None:
    db.sync_session.info[_REVERSE_ZONE_WITHHELD_KEY] = True


def zone_not_on_server_message(zone: DNSZone, *, with_answer: bool) -> str | None:
    """One sentence for a zone that is waiting for its provider create, or None
    when there is nothing to say.

    ``with_answer`` adds what the server answered. It names the server, its
    host and whatever the provider put in it, so it is for a reader of the zone
    or its group only."""
    if zone.agentless_create_due_at is None or zone.agentless_create_error == "":
        return None
    label = "Reverse zone" if zone.kind == "reverse" else "Zone"
    if zone.agentless_create_error:
        detail = f" ({zone.agentless_create_error})" if with_answer else ""
        return (
            f"{label} {zone.name} could not be created on the DNS server{detail}. "
            "SpatiumDDI keeps the zone and retries every few minutes; its records are "
            "not published there until then."
        )
    return (
        f"{label} {zone.name} is not on the DNS server yet. SpatiumDDI creates it in the "
        "background; its records are not published there until then."
    )


def zone_not_on_server_messages(zones: Sequence[DNSZone], user: User | None) -> list[str]:
    """``zone_not_on_server_message`` for each pending zone, bounded: a /17
    waits on 128 of them. Failed ones first. The server's answer goes only to
    a ``user`` who can read the zone or its group, as the public-facing warning
    names only what the caller can read."""
    messages = [
        message
        for z in sorted(zones, key=lambda z: (not z.agentless_create_error, z.name))
        if (
            message := zone_not_on_server_message(
                z,
                with_answer=user is not None
                and (
                    user_has_permission(user, "read", "dns_group", str(z.group_id))
                    or user_has_permission(user, "read", "dns_zone", str(z.id))
                ),
            )
        )
        is not None
    ]
    out = messages[:_ZONE_WARNING_LIMIT]
    if len(messages) > _ZONE_WARNING_LIMIT:
        out.append(
            f"{len(messages) - _ZONE_WARNING_LIMIT} more zones are not on the DNS server yet."
        )
    return out


async def zone_provision_warnings(db: AsyncSession, user: User | None) -> list[str]:
    """What the caller of this request has to be told about the zones it
    needed: one it may not create, and those an agentless server does not have
    yet. Call AFTER the commit: the create runs from it."""
    withheld = db.sync_session.info.pop(_REVERSE_ZONE_WITHHELD_KEY, False)
    notes = [REVERSE_ZONE_WITHHELD_WARNING] if withheld else []
    ids = db.sync_session.info.get(_ZONE_PROVISIONS_KEY)
    if not ids:
        return notes
    zones = (
        (
            await db.execute(
                select(DNSZone)
                .where(DNSZone.id.in_(sorted(ids)), DNSZone.agentless_create_due_at.is_not(None))
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    return notes + zone_not_on_server_messages(zones, user)


async def _ensure_pending_zones_for_ops(
    bind: Any, server: DNSServer, zone_names: Collection[str]
) -> dict[str, str]:
    """Create any still-outstanding zone among ``zone_names`` before its ops
    are sent. Returns ``{zone_name: error}`` for zones ``server`` still lacks."""
    async with AsyncSession(bind) as s:
        pending = (
            await s.execute(
                select(DNSZone.id, DNSZone.name).where(
                    DNSZone.group_id == server.group_id,
                    DNSZone.name.in_(sorted(set(zone_names))),
                    DNSZone.agentless_create_due_at.is_not(None),
                )
            )
        ).all()
    blocked: dict[str, str] = {}
    for zone_id, name in pending:
        outcomes = await _ensure_zone_at_provider(bind, zone_id)
        error = outcomes.get(server.id)
        if error is not None:
            blocked[name] = error
    return blocked


async def provision_pending_agentless_zones(
    bind: Any, *, now: datetime | None = None, limit: int = AGENTLESS_SWEEP_ZONE_CREATES
) -> int:
    """Sweep half of #1932: create the outstanding zones whose retry is due
    (a failed create, more inline creates than one commit runs, or a process
    that died before its dispatch). Returns how many zones it tried."""
    now = now or datetime.now(UTC)
    async with AsyncSession(bind) as s:
        due = (
            (
                await s.execute(
                    select(DNSZone.id)
                    .where(
                        DNSZone.agentless_create_due_at.is_not(None),
                        DNSZone.agentless_create_due_at <= now,
                    )
                    .order_by(DNSZone.agentless_create_due_at)
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
    for zone_id in due:
        await _ensure_zone_at_provider(bind, zone_id)
    return len(due)


def _merge_units(units: list[_AgentlessUnit]) -> list[_AgentlessUnit]:
    """Fold adjacent single-op units for one server into one, keeping queue
    order — an IPAM sync of N addresses is N ``enqueue_record_op`` calls and
    must not cost 2N short sessions."""
    merged: list[_AgentlessUnit] = []
    for unit in units:
        last = merged[-1] if merged else None
        if (
            last is not None
            and unit.zone_id is None
            and last.zone_id is None
            and not unit.batched
            and not last.batched
            and last.server_id == unit.server_id
        ):
            last.op_rows.extend(unit.op_rows)
        else:
            merged.append(
                _AgentlessUnit(
                    server_id=unit.server_id,
                    op_rows=list(unit.op_rows),
                    batched=unit.batched,
                    zone_id=unit.zone_id,
                )
            )
    return merged


async def _dispatch_agentless_units(bind: Any, units: list[_AgentlessUnit]) -> None:
    """Claim and send the agentless op rows a committed transaction queued."""
    targets = {r.id: r for u in units for r in u.op_rows}
    zone_creates = 0
    for unit in _merge_units(units):
        if unit.zone_id is not None:
            # Past the cap, the zone stays marked: the dispatch of its own ops
            # (below, or the sweep's) or the sweep's zone pass creates it.
            if zone_creates < AGENTLESS_INLINE_ZONE_CREATES:
                zone_creates += 1
                await _ensure_zone_at_provider(bind, unit.zone_id)
            continue
        if unit.server_id is None:
            continue
        claimed_at = datetime.now(UTC)
        async with AsyncSession(bind, expire_on_commit=False) as s:
            server = await s.get(DNSServer, unit.server_id)
            if (
                server is None
                or agentless_held.held_reason(server) is not None
                or not is_agentless(server.driver)
            ):
                # Paused or gone meanwhile: the committed ``pending`` row is
                # the sweep's to replay (or not) once the server is back.
                continue
            rows = await _claim(s, [r.id for r in unit.op_rows], now=claimed_at)
            await s.commit()
        if not rows:
            continue  # rolled back with a savepoint, or the sweep has it
        outcomes = await _dispatch_claimed(
            bind, server, rows, batched=unit.batched, claimed_at=claimed_at
        )
        _mirror_outcomes(targets, outcomes)


def _on_after_commit(sync_session: Any) -> None:
    # Fires for a SAVEPOINT release too, while that nested transaction is
    # still the session's current one: only the outer commit counts.
    if sync_session.in_nested_transaction():
        return
    state: _DispatchState | None = sync_session.info.get(_DISPATCH_KEY)
    if state is not None:
        state.committed = True


def _on_after_transaction_end(sync_session: Any, transaction: Any) -> None:
    if transaction.parent is not None:
        return  # a savepoint or subtransaction; the root has not ended
    state: _DispatchState | None = sync_session.info.pop(_DISPATCH_KEY, None)
    if state is None or not state.committed:
        return  # nothing queued, or the root transaction rolled back
    if state.wake_groups:
        _publish_wake_after_commit(state.wake_groups)
    if not state.units:
        return
    try:
        # Runs inside the greenlet ``AsyncSession.commit()`` spawned, after
        # the root transaction returned its connection to the pool.
        await_only(_dispatch_agentless_units(state.bind, state.units))
    except Exception as exc:  # noqa: BLE001 — the DB commit already succeeded
        # Never fail the caller over it: the rows are committed ``pending``
        # (or ``in_flight`` under a lease) and the beat sweep replays them.
        logger.warning("agentless_dispatch_after_commit_failed", error=str(exc))


def _defer_agentless(
    db: AsyncSession,
    server: DNSServer,
    op_rows: list[DNSRecordOp],
    *,
    batched: bool,
) -> None:
    """Register ``op_rows`` for dispatch once ``db``'s transaction commits."""
    _defer_unit(db, _AgentlessUnit(server_id=server.id, op_rows=op_rows, batched=batched))


def _dispatch_state(db: AsyncSession) -> _DispatchState:
    """This transaction's after-commit state, registering the session's two
    listeners the first time (once per session, never once per call)."""
    sync = db.sync_session
    state: _DispatchState | None = sync.info.get(_DISPATCH_KEY)
    if state is None:
        state = _DispatchState(bind=db.bind)
        sync.info[_DISPATCH_KEY] = state
        if not sync.info.get(_LISTENING_KEY):
            sync.info[_LISTENING_KEY] = True
            event.listen(sync, "after_commit", _on_after_commit)
            event.listen(sync, "after_transaction_end", _on_after_transaction_end)
    return state


def _defer_unit(db: AsyncSession, unit: _AgentlessUnit) -> None:
    _dispatch_state(db).units.append(unit)


def defer_dns_group_wake(db: AsyncSession, group_ids: Collection[uuid.UUID]) -> None:
    """Wake these DNS groups' agents once ``db``'s ROOT transaction commits,
    from a request or a Celery task alike (#3200). Nothing is published for a
    rolled-back transaction or at a SAVEPOINT release. In a request the
    ``collect_wake`` collector may wake the same groups too; the wake is
    advisory and idempotent, so the second one only costs a re-check."""
    if group_ids:
        _dispatch_state(db).wake_groups.update(group_ids)


def _publish_wake_after_commit(group_ids: Collection[uuid.UUID]) -> None:
    from app.core.agent_wake import publish_wake  # noqa: PLC0415
    from app.services import after_commit_dispatch  # noqa: PLC0415

    channels = [dns_group_channel(g) for g in group_ids]
    # Through ``after_commit_dispatch`` so a Celery task's last commit, which
    # ends its ``asyncio.run``, cannot cancel the publish (#1168).
    after_commit_dispatch.dispatch(
        "dns_group_wake", lambda: publish_wake(*channels), count=len(channels)
    )


def _first_attempt(server: DNSServer) -> dict[str, Any]:
    """When a new agentless op is first due. A held one (#7084) has no time of
    its own: the sweep takes it once the server may be written to."""
    held = agentless_held.held_reason(server)
    if held is not None:
        return {"next_attempt_at": None, "last_error": held}
    return {"next_attempt_at": datetime.now(UTC) + AGENTLESS_DISPATCH_GRACE}


async def _apply_agentless(
    db: AsyncSession,
    server: DNSServer,
    zone: DNSZone,
    op: str,
    record: dict[str, Any],
    target_serial: int | None,
) -> DNSRecordOp:
    """Queue a record op for an agentless server's driver.

    Writes a ``pending`` DNSRecordOp row inside the caller's transaction and
    registers it for dispatch AFTER that transaction commits (#1539): a commit
    that fails leaves the provider untouched. The post-commit dispatch marks
    the row ``applied``, or reschedules it with backoff on a provider error
    (#1538) — visible in the record-ops dashboard and replayed by the beat
    sweep, never dropped.

    #783 — the op is stamped with its complete desired RRset first, the same
    way the agent path is (#773). This used to be deliberately skipped here,
    on the reasoning that an agentless op row must not claim an RRset write
    nobody performed; that reasoning was sound and the conclusion was the
    bug, because the agentless drivers were performing whole-RRset writes
    anyway — just with one value in them, which is what silently retired the
    siblings. Now they perform the write the row describes.
    """
    if "rrset" not in record:
        record = dict(record)
        await stamp_rrsets_for_ops(db, zone, [{"op": op, "record": record}], agentless=True)

    op_row = DNSRecordOp(
        server_id=server.id,
        zone_id=zone.id,
        zone_name=zone.name,
        op=op,
        record=_with_replaced(db, zone, record),
        target_serial=target_serial,
        state="pending",
        **_first_attempt(server),
    )
    db.add(op_row)
    await db.flush()
    # #1539 — the provider is called after the commit, never before it.
    if agentless_held.held_reason(server) is None:
        _defer_agentless(db, server, [op_row], batched=False)
    return op_row


# #1800 — drivers whose A/AAAA delete also deletes the matching PTR.
# Technitium's web API (``WebServiceZonesApi.DeleteRecord``, v15.4.0) looks up
# the reverse zone for the address on the same server and deletes the PTR whose
# target is the deleted record's owner; no parameter turns that off. (``add``
# with ``overwrite=true`` and ``update`` do NOT do it, so a value change that
# rides an ``update`` op is already safe.)
PTR_CLEANUP_DRIVERS: frozenset[str] = frozenset({"technitium", "technitium_api"})


def _is_address_delete(op: Any, record: Any) -> bool:
    return (
        op == "delete"
        and isinstance(record, dict)
        and (record.get("type") or "").upper() in ("A", "AAAA")
    )


def _qualified_owner(zone: DNSZone, name: str) -> str:
    zone_name = zone.name.rstrip(".").lower()
    name = (name or "@").rstrip(".").lower()
    return zone_name if name == "@" else f"{name}.{zone_name}"


async def _ptr_delete_queued_last(db: AsyncSession, zone_name: str, ptr_name: str) -> bool:
    """Whether the newest still-relevant op for a PTR RRset is a delete.

    "Still relevant" is queued (``QUEUED_OP_STATES``) or written by THIS
    transaction (an agentless op is already ``applied`` when we look). A caller
    that queued the PTR's delete before the A's has deliberately removed it; a
    re-assert queued after would bring it back."""
    key = (zone_name, ptr_name.lower() or "@", "PTR")
    rows = (
        await db.execute(
            select(DNSRecordOp.op, DNSRecordOp.created_at, DNSRecordOp.seq)
            .where(
                DNSRecordOp.state.in_((*QUEUED_OP_STATES, "applied")),
                or_(
                    DNSRecordOp.state != "applied",
                    DNSRecordOp.created_at == func.now(),
                ),
                rrset_match_where([key]),
            )
            .order_by(DNSRecordOp.created_at.desc(), DNSRecordOp.seq.desc())
            .limit(1)
        )
    ).all()
    return bool(rows) and rows[0][0] == "delete"


async def reassert_ptrs_after_a_deletes(
    db: AsyncSession,
    zone: DNSZone,
    primary: DNSServer,
    ops: Collection[dict[str, Any]],
    *,
    lock_zones: bool = False,
) -> int:
    """Queue a PTR ``create`` after every A/AAAA ``delete`` that took its PTR.

    Technitium removes the PTR with the A/AAAA (see ``PTR_CLEANUP_DRIVERS``),
    so a record-op delete silently dropped a PTR SpatiumDDI still owns until
    the next structural pass (#1800). Re-asserting from the AGENT's cached
    bundle is unsafe — a PTR delete op that ran earlier, with a bundle not yet
    re-rendered, would be resurrected — so the decision is made here, against
    the database that is the source of truth: a PTR is re-asserted only while
    its row is live and no newer delete of it is queued. The ``create`` rows are
    inserted after the delete rows (``seq``), so every server applies them in
    that order.

    Returns the number of PTR creates queued. Does nothing for other drivers.
    """
    if primary.driver not in PTR_CLEANUP_DRIVERS:
        return 0
    owners: dict[str, str] = {}  # reverse pointer (lower, no dot) -> owner fqdn
    for o in ops:
        rec = o.get("record") or {}
        if not _is_address_delete(o.get("op"), rec):
            continue
        try:
            ip = ipaddress.ip_address(str(rec.get("value") or "").strip())
        except ValueError:
            continue
        owners[ip.reverse_pointer.lower()] = _qualified_owner(zone, rec.get("name") or "@")
    if not owners:
        return 0

    async def _ptr_rows(*, refresh: bool = False) -> list[Any]:
        stmt = (
            select(DNSRecord, DNSZone)
            .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
            .where(
                DNSZone.group_id == zone.group_id,
                DNSRecord.record_type == "PTR",
                DNSRecord.deleted_at.is_(None),
                func.lower(func.rtrim(DNSRecord.fqdn, ".")).in_(list(owners)),
            )
        )
        if refresh:
            stmt = stmt.execution_options(populate_existing=True)
        return list((await db.execute(stmt)).all())

    rows = await _ptr_rows()
    if lock_zones and rows:
        # #3688: a caller that holds no zone row yet (the agent's ack, after its
        # op rows are committed) takes the reverse zones, ascending, before it
        # bumps them, then reads again: a zone a delete removed meanwhile drops
        # out, the bump never meets a row that is gone, and it counts from the
        # serial the lock found (``populate_existing``), not one read earlier.
        await lock_zone_rows(db, {rev_zone.id for _, rev_zone in rows})
        rows = await _ptr_rows(refresh=True)
    by_zone: dict[uuid.UUID, tuple[DNSZone, list[dict[str, Any]]]] = {}
    for ptr, rev_zone in rows:
        owner = owners.get(ptr.fqdn.rstrip(".").lower())
        if owner is None or ptr.value.rstrip(".").lower() != owner:
            continue
        if await _ptr_delete_queued_last(db, rev_zone.name, ptr.name):
            continue
        entry = by_zone.setdefault(rev_zone.id, (rev_zone, []))
        entry[1].append(
            {
                "op": "create",
                "record": record_op_payload(ptr),
                "target_serial": bump_zone_serial(rev_zone),
            }
        )
    queued = 0
    for rev_zone, rev_ops in by_zone.values():
        await enqueue_record_ops_batch(db, rev_zone, rev_ops)
        queued += len(rev_ops)
    if queued:
        logger.info(
            "technitium_ptr_reasserted_after_delete",
            zone=zone.name,
            driver=primary.driver,
            ptrs=queued,
        )
    return queued


async def enqueue_dnssec_op(db: AsyncSession, zone: DNSZone, op: str) -> None:
    """Queue the driver-side half of a DNSSEC state change.

    ``op`` is ``dnssec_sign`` or ``dnssec_unsign``. The synthetic "record"
    is the DNSSEC_OP sentinel: BIND9 ignores it (it signs inline from the
    rendered config bundle); PowerDNS and Technitium consume it to drive
    their online sign/unsign. One chokepoint for every path that flips
    ``zone.dnssec_enabled`` — the sign/unsign endpoints (REST + Copilot),
    zone create (REST + Copilot) and the update-zone flag flip — so they
    cannot drift apart again (#811: create set the flag and never enqueued,
    leaving PowerDNS / Technitium zones flagged-but-unsigned until a manual
    Sign). Nothing here reads ``zone.id`` — ops key the zone by name — so a
    freshly-added, not-yet-flushed zone row is fine.
    """
    await enqueue_record_op(db, zone, op, {"name": "@", "type": "DNSSEC_OP"})


async def clear_dnssec_key_state(db: AsyncSession, zone: DNSZone) -> None:
    """Clear the cached DS records + per-key mirror rows for a zone.

    Companion to ``enqueue_dnssec_op("dnssec_unsign")`` — every flag-off
    path (the unsign endpoints, the update-zone flip) must do this, because
    the BIND9 agent only reports *signed* zones and will never send a
    ``keys=[]`` report to clear them.
    """
    zone.dnssec_ds_records = None
    await db.execute(sa_delete(DNSKey).where(DNSKey.zone_id == zone.id))


async def enqueue_record_op(
    db: AsyncSession,
    zone: DNSZone,
    op: str,
    record: dict[str, Any],
    target_serial: int | None = None,
) -> DNSRecordOp | None:
    """Queue a record operation against every applicable server in
    the zone's group.

    Driver semantics:

    * **Agentless** (Windows DNS): exactly one server in the group
      writes — the one marked ``is_primary=True``. Apply immediately
      via the driver from the control plane once the caller's
      transaction commits (#1539); the row lands ``pending`` and is then
      marked ``applied`` or rescheduled.
    * **Agent-based** (BIND9 / PowerDNS): every enabled, agent-based
      server in the group runs an independent authoritative copy of
      the zone (each renders ``type master`` in its named.conf). A
      record change therefore needs to land on *every* server, not
      just the one with ``is_primary=True``. Enqueue one
      ``pending`` op row per server; each agent picks up its own row
      on its next long-poll and applies via loopback nsupdate.
      Pre-#170 the queue only went to the primary, which silently
      broke any multi-server (or supervised-appliance) group — the
      secondaries' on-disk zone files stayed frozen at the bundle
      they received on initial register.

    Returns the op for the primary server (or ``None`` when nothing was
    queued: an empty group, or every eligible server disabled). A group with
    servers but no ``is_primary`` flag writes through the server the election
    would pick (#2276), never drops. Callers that need to ack
    every server's apply outcome should query ``DNSRecordOp`` directly
    by ``server_id``; the singular return preserves the prior
    contract for the typed-event audit path.
    """
    primary = await resolve_primary_server(db, zone)
    if primary is None:
        # The group has no servers at all (a group with servers but no
        # primary resolves to the election's stand-in, #2276). Nothing is
        # lost: a server added later gets the zone's records in its bundle.
        logger.info(
            "record_op_skipped_empty_group",
            zone=zone.name,
            group_id=str(zone.group_id),
            op=op,
            name=record.get("name"),
            type=record.get("type"),
        )
        return None

    if is_agentless(primary.driver):
        # A server that is turned off gets the op queued, not sent (#7084).
        row = await _apply_agentless(db, primary, zone, op, record, target_serial)
        await reassert_ptrs_after_a_deletes(db, zone, primary, [{"op": op, "record": record}])
        return row

    # Agent-based group: fan out to every ENABLED, agent-based server in the
    # group, independent of whether the designated primary is currently
    # disabled. Gating the whole group on the primary's is_enabled (as we used
    # to) dropped the op for healthy secondaries too — and because the agent's
    # structural_etag excludes records in a no-views group, re-enabling the
    # primary later does NOT flush the missed op, so the edit could strand on
    # every agent (#481). The query mirrors ``resolve_primary_server`` minus the
    # is_primary filter; agentless servers are excluded because their write path
    # is single-server immediate-apply.
    agent_rows = (
        (
            await db.execute(
                select(DNSServer)
                .where(
                    DNSServer.group_id == zone.group_id,
                    DNSServer.is_enabled.is_(True),
                    # A server being deleted (#4173) takes no new ops.
                    DNSServer.removing_at.is_(None),
                    # One waiting for approval is handed nothing; approving it
                    # re-renders it from the database instead.
                    DNSServer.pending_approval.is_(False),
                )
                .order_by(DNSServer.is_primary.desc(), DNSServer.created_at)
            )
        )
        .scalars()
        .all()
    )
    agent_servers = [s for s in agent_rows if not is_agentless(s.driver)]
    if not agent_servers:
        # Every agent-based server in the group is disabled (incl. the primary).
        # Nothing can converge right now; log it rather than drop silently.
        logger.warning(
            "record_op_dropped_no_enabled_agent",
            zone=zone.name,
            group_id=str(zone.group_id),
            op=op,
            name=record.get("name"),
            type=record.get("type"),
        )
        return None

    # #773 — ship the complete desired RRset alongside the op. Every agent
    # driver has to apply a record change as a whole-RRset write, so without
    # this a second value at an existing (name, type) silently retired the
    # first. Skipped when the payload already carries one, because the batch
    # path folds and stamps its whole list in a single query before delegating
    # here — restamping per op would undo the fold. (An op carrying an explicit
    # ``rrset_action`` opts out entirely; ``stamp_rrsets_for_ops`` handles it.)
    if "rrset" not in record:
        record = dict(record)
        await stamp_rrsets_for_ops(db, zone, [{"op": op, "record": record}])

    primary_op: DNSRecordOp | None = None
    first_op: DNSRecordOp | None = None
    for srv in agent_servers:
        row = DNSRecordOp(
            server_id=srv.id,
            zone_id=zone.id,
            zone_name=zone.name,
            op=op,
            record=record,
            target_serial=target_serial,
            state="pending",
        )
        db.add(row)
        if first_op is None:
            first_op = row
        if srv.id == primary.id:
            primary_op = row
    await db.flush()
    # #358 — wake every agent in this group so they re-poll + apply the
    # queued op immediately instead of waiting for the belt-and-braces
    # tick. Collected here (no commit yet); the request's
    # ``wake_publishing`` dependency flushes it after the outer commit.
    collect_wake(dns_group_channel(zone.group_id))
    await reassert_ptrs_after_a_deletes(db, zone, primary, [{"op": op, "record": record}])
    await _republish_refused_apex_ns(db, zone, [{"op": op, "record": record}])
    # Return the primary's op when the primary is among the enabled servers,
    # else the first enabled agent's op. The return must be truthy whenever we
    # actually enqueued something — a disabled primary + enabled secondary still
    # dispatches a wire op (#481) — so a caller that gates a DB delete on "was a
    # wire op dispatched?" (e.g. dns bulk-delete) doesn't keep a row whose
    # record was already removed on-wire.
    return primary_op or first_op


def record_op_payload(record: DNSRecord) -> dict[str, Any]:
    """The neutral RecordOp payload (``name``/``type``/``value``/``ttl``/
    ``priority``/``weight``/``port``) ``enqueue_record_op`` + the agentless
    drivers consume, built from a ``DNSRecord`` row. One place to add a field so
    a new one can't be silently dropped from a provider push (#632).

    ``record_id`` names the row, so a delete's RRset drops exactly that row
    and not an identical twin that stays live (#1230). Drivers ignore it."""
    # #6749 — what is served, also for a row stored before it was normalised.
    fields = canonical_record_fields(
        record.record_type, record.value, record.priority, record.weight, record.port
    )
    return {
        "record_id": str(record.id),
        "name": record.name,
        "type": record.record_type,
        "value": fields.value,
        # #2073 — a TTL stored negative before the API bounded it is sent as
        # null (inherit the zone's), never as a value no server accepts.
        "ttl": servable_ttl(record.ttl),
        "priority": fields.priority,
        "weight": fields.weight,
        "port": fields.port,
    }


async def push_record_restore(db: AsyncSession, record: DNSRecord) -> DNSRecordOp | None:
    """Re-assert a restored record at its provider by pushing ``create``.

    The inverse of the ``delete`` push ``delete_record`` fires on soft-delete
    (#632). Call **after** the row's ``deleted_at`` has been cleared — the
    record must be live for the zone lookup + field snapshot to be correct.
    ``enqueue_record_op`` re-creates it at agentless providers and enqueues an
    idempotent create for agent-based servers (the next bundle also covers it).
    Returns ``None`` when the zone can't be resolved (nothing to push).
    """
    zone = await db.get(DNSZone, record.zone_id)
    if zone is None:
        return None
    target_serial = bump_zone_serial(zone)
    return await enqueue_record_op(
        db, zone, "create", record_op_payload(record), target_serial=target_serial
    )


async def push_records_restore(
    db: AsyncSession, zone_id: uuid.UUID, records: list[DNSRecord]
) -> list[DNSRecordOp | None]:
    """Batch form of :func:`push_record_restore`: one serial bump and one
    :func:`enqueue_record_ops_batch` call for every restored record of a zone.
    Same ``[]`` outcome when the zone cannot be resolved."""
    if not records:
        return []
    zone = await db.get(DNSZone, zone_id)
    if zone is None:
        return []
    target_serial = bump_zone_serial(zone)
    ops = [
        {"op": "create", "record": record_op_payload(r), "target_serial": target_serial}
        for r in records
    ]
    return await enqueue_record_ops_batch(db, zone, ops)


def _absolute_owner(name: str, origin: str) -> str:
    """``name`` as a lowercase absolute name under ``origin``."""
    n = name.strip().lower()
    if n in ("", "@"):
        return origin
    return n if n.endswith(".") else f"{n}.{origin}"


def _bind9_queue_order(zone_name: str, ops: list[dict[str, Any]]) -> list[int]:
    """The order to queue one zone's ``ops`` in for a BIND9 agent (#6388), as
    indexes into ``ops``.

    named refuses an update that leaves an apex NS with no address in the zone,
    and the agent sends an apex NS in a message of its own. So an apex NS goes
    behind the addresses the same change adds, and ahead of the addresses it
    removes. A CNAME that takes a removed address's name stays behind that
    removal (named silently ignores a CNAME added beside an address). Every
    other op, and a change that touches no apex NS, keeps its place.

    Ops carry their final RRset by now (``stamp_rrsets_for_ops``), so an
    address removal is one that leaves no member.
    """
    origin = zone_name.lower().rstrip(".") + "."
    keys = [
        (
            str(o["record"].get("type") or "").upper(),
            _absolute_owner(str(o["record"].get("name") or "@"), origin),
        )
        for o in ops
    ]
    apex_ns = [i for i, key in enumerate(keys) if key == ("NS", origin)]
    if not apex_ns:
        return list(range(len(ops)))

    def _empties(o: dict[str, Any]) -> bool:
        members = (o["record"].get("rrset") or {}).get("members")
        return o["op"] == "delete" if members is None else not members

    removed = {
        owner for o, (rtype, owner) in zip(ops, keys) if rtype in ("A", "AAAA") and _empties(o)
    }
    after = [
        i
        for i, (o, (rtype, owner)) in enumerate(zip(ops, keys))
        if owner in removed
        and ((rtype in ("A", "AAAA") and _empties(o)) or (rtype == "CNAME" and o["op"] != "delete"))
    ]
    moved = {*apex_ns, *after}
    return [*(i for i in range(len(ops)) if i not in moved), *apex_ns, *after]


async def _fanout_agent_ops(
    db: AsyncSession,
    zone: DNSZone,
    primary: DNSServer,
    ops: list[dict[str, Any]],
    *,
    exclude_server_ids: Collection[uuid.UUID] = (),
    only_server_ids: Collection[uuid.UUID] | None = None,
) -> list[DNSRecordOp | None]:
    """Queue ``ops`` for every ENABLED agent-based server in the zone's group.

    ``exclude_server_ids`` / ``only_server_ids`` narrow that set for
    :func:`enqueue_agent_record_ops` (#2654); every other caller passes
    neither and gets the whole group.

    The one fan-out both batch entry points share. Resolves the server set
    ONCE, stamps the RRsets ONCE (#773), inserts every row in one ``add_all``
    + one flush, wakes the group once. Returns, per input op, the row created
    for ``primary`` when it is among the enabled servers, else the first
    enabled agent's row — the same truthy-when-dispatched contract as
    :func:`enqueue_record_op` (#481), which is what lets a caller gate a DB
    delete on "was a wire op dispatched?". ``[None] * len(ops)`` when every
    agent-based server is disabled.

    Before this helper ``enqueue_record_ops_batch`` looped the singular path
    per op: two identical server SELECTs and a flush for EVERY record, i.e.
    ~4,000 round trips for a 2,000-record bulk delete on a two-agent group,
    all inside one transaction holding the zone's serial-bump row lock.
    """
    if not ops:
        return []
    agent_rows = (
        (
            await db.execute(
                select(DNSServer)
                .where(
                    DNSServer.group_id == zone.group_id,
                    DNSServer.is_enabled.is_(True),
                    # A server being deleted (#4173) takes no new ops.
                    DNSServer.removing_at.is_(None),
                    # One waiting for approval is handed nothing; approving it
                    # re-renders it from the database instead.
                    DNSServer.pending_approval.is_(False),
                )
                .order_by(DNSServer.is_primary.desc(), DNSServer.created_at)
            )
        )
        .scalars()
        .all()
    )
    agent_servers = [
        s
        for s in agent_rows
        if not is_agentless(s.driver)
        and s.id not in exclude_server_ids
        and (only_server_ids is None or s.id in only_server_ids)
    ]
    if not agent_servers:
        if exclude_server_ids or only_server_ids is not None:
            # A narrowed fan-out with nobody left to send to is the normal
            # outcome for a one-server group, not a dropped write.
            return [None] * len(ops)
        logger.warning(
            "record_op_batch_dropped_no_enabled_agent",
            zone=zone.name,
            group_id=str(zone.group_id),
            count=len(ops),
        )
        return [None] * len(ops)
    ops = [{**o, "record": dict(o["record"])} for o in ops]
    await stamp_rrsets_for_ops(db, zone, ops)
    # The row we hand back per op: the primary's if enabled, else the first
    # enabled agent's (``agent_servers`` is ordered is_primary DESC).
    returned = next((s for s in agent_servers if s.id == primary.id), agent_servers[0])
    by_index: dict[int, DNSRecordOp] = {}
    rows: list[DNSRecordOp] = []
    # #6388 — the rows go in the order BIND takes them; ``result`` stays in
    # the caller's order.
    bind_order = _bind9_queue_order(zone.name, ops)
    for srv in agent_servers:
        for i in bind_order if srv.driver == "bind9" else range(len(ops)):
            o = ops[i]
            row = DNSRecordOp(
                server_id=srv.id,
                zone_id=zone.id,
                zone_name=zone.name,
                op=o["op"],
                record=o["record"],
                target_serial=o.get("target_serial"),
                state="pending",
            )
            rows.append(row)
            if srv.id == returned.id:
                by_index[i] = row
    result: list[DNSRecordOp | None] = [by_index[i] for i in range(len(ops))]
    db.add_all(rows)
    await db.flush()
    # #358 — wake every agent in the group so they drain the queued ops on the
    # next poll instead of the belt-and-braces tick. Flushed after the outer
    # commit by the request's ``wake_publishing`` dependency.
    collect_wake(dns_group_channel(zone.group_id))
    await _republish_refused_apex_ns(db, zone, ops)
    return result


async def refused_zone_changes(
    db: AsyncSession, server_ids: Collection[uuid.UUID], zone_name: str
) -> dict[uuid.UUID, list[DNSRecordOp]]:
    """Per server, the ops of ``zone_name`` it answered with an error and has
    not applied since (#6242): the ones still retried, and the latest apex NS
    op when it has failed for good (the record stays unpublished)."""
    if not server_ids:
        return {}
    where = (DNSRecordOp.server_id.in_(list(server_ids)), DNSRecordOp.zone_name == zone_name)
    retried = (
        await db.execute(
            select(DNSRecordOp)
            .where(
                *where,
                DNSRecordOp.state.in_(QUEUED_OP_STATES),
                DNSRecordOp.last_error.is_not(None),
                # Waiting for the server to be turned on or resumed: nothing
                # refused it.
                DNSRecordOp.last_error.not_in(agentless_held.HELD_MESSAGES),
                not_(zone_create_in_trash_where()),
            )
            .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
            .limit(20)
        )
    ).scalars()
    apex_ns = (
        await db.execute(
            select(DNSRecordOp)
            .where(*where, _op_type_sql() == "NS", _op_name_sql() == "@")
            .distinct(DNSRecordOp.server_id)
            .order_by(DNSRecordOp.server_id, DNSRecordOp.created_at.desc(), DNSRecordOp.seq.desc())
        )
    ).scalars()
    out: dict[uuid.UUID, list[DNSRecordOp]] = {}
    for op in [*retried, *(o for o in apex_ns if o.state == "failed" and o.last_error)]:
        out.setdefault(op.server_id, []).append(op)
    return out


async def _republish_refused_apex_ns(
    db: AsyncSession, zone: DNSZone, ops: list[dict[str, Any]]
) -> None:
    """Queue the apex NS again when ``ops`` add the address it was missing (#6242).

    named refuses an update that leaves an apex NS with no address in the zone,
    so the NS op failed; the address alone does not bring the record back until
    the next full render, and a ``failed`` op is never sent again. Queued after
    the address op, and only when the latest NS op of some server was answered
    with an error: one that is merely not acknowledged yet (the NS and its
    address saved together, say) is on its way already.
    """
    origin = zone.name.lower() if zone.name.endswith(".") else zone.name.lower() + "."

    added = {
        _absolute_owner(str(o["record"].get("name") or "@"), origin)
        for o in ops
        if o["op"] in ("create", "update")
        and str(o["record"].get("type") or "").upper() in ("A", "AAAA")
    }
    if not added or zone.zone_type != "primary":
        return
    apex_ns = (
        (
            await db.execute(
                select(DNSRecord)
                .where(
                    DNSRecord.zone_id == zone.id,
                    func.lower(DNSRecord.name).in_(("@", "", origin)),
                    func.upper(DNSRecord.record_type) == "NS",
                    DNSRecord.deleted_at.is_(None),
                )
                .order_by(DNSRecord.value)
            )
        )
        .scalars()
        .all()
    )
    targets = {_absolute_owner(r.value, origin) for r in apex_ns}
    if not any(
        t in added or any(a.startswith("*.") and t.endswith(a[1:]) for a in added) for t in targets
    ):
        return
    latest = await db.execute(
        select(DNSRecordOp.state, DNSRecordOp.last_error)
        .where(
            DNSRecordOp.server_id.in_(
                select(DNSServer.id).where(DNSServer.group_id == zone.group_id)
            ),
            DNSRecordOp.zone_name == zone.name,
            _op_type_sql() == "NS",
            _op_name_sql().in_(("@", origin)),
        )
        .distinct(DNSRecordOp.server_id)
        .order_by(DNSRecordOp.server_id, DNSRecordOp.created_at.desc(), DNSRecordOp.seq.desc())
    )
    if not any(
        error is not None and state in ("failed", *QUEUED_OP_STATES)
        for state, error in latest.all()
    ):
        return
    await enqueue_record_op(
        db, zone, "update", record_op_payload(apex_ns[0]), target_serial=bump_zone_serial(zone)
    )


async def enqueue_agent_record_ops(
    db: AsyncSession,
    zone: DNSZone,
    ops: list[dict[str, Any]],
    *,
    exclude_server_ids: Collection[uuid.UUID] = (),
    only_server_ids: Collection[uuid.UUID] | None = None,
) -> int:
    """Queue ``ops`` for a SUBSET of the group's enabled agent servers (#2654).

    For records the control plane LEARNED from one server rather than ones an
    operator wrote: the DDNS ingest-back mirror and Sync with Server(s)
    imports. The server the record came from already holds it, so it is
    excluded; the rest of the group gets it the only way an agent ever
    receives a record in a no-views group, as a record op. Same row shape,
    RRset stamping (#773), PTR re-assert and wake as
    :func:`enqueue_record_ops_batch`.

    Agent-based groups only. An agentless primary is the single writer for
    its group and the agents in such a (mixed) group are not fed by record
    ops at all, so nothing is queued there. Returns how many of ``ops`` were
    queued (each to every targeted server); 0 when no server was targeted.
    """
    if not ops:
        return 0
    primary = await resolve_primary_server(db, zone)
    if primary is None or is_agentless(primary.driver):
        return 0
    rows = await _fanout_agent_ops(
        db,
        zone,
        primary,
        ops,
        exclude_server_ids=exclude_server_ids,
        only_server_ids=only_server_ids,
    )
    queued = sum(1 for r in rows if r is not None)
    if queued:
        await reassert_ptrs_after_a_deletes(db, zone, primary, ops)
    return queued


async def enqueue_record_ops_batch(
    db: AsyncSession,
    zone: DNSZone,
    ops: list[dict[str, Any]],
) -> list[DNSRecordOp | None]:
    """Batch counterpart to :func:`enqueue_record_op`.

    Groups all ops for a single zone into one driver call when the zone's
    primary is agentless — cuts an N-record sync from N WinRM round trips
    to one. Agent-based groups fan out in one ``add_all`` + flush via
    :func:`_fanout_agent_ops`, and the agent batches at poll time.

    ``ops`` is a list of ``{op, record, target_serial?}`` dicts matching
    the singular ``enqueue_record_op`` arg shape.

    Returns one ``DNSRecordOp`` (or None on drop) per input op, in the
    same order as ``ops``. A BIND9 agent may be queued them in another order
    (``_bind9_queue_order``).
    """
    if not ops:
        return []

    primary = await resolve_primary_server(db, zone)
    if primary is None:
        # Empty group — see enqueue_record_op (#2276).
        logger.info(
            "record_op_batch_skipped_empty_group",
            zone=zone.name,
            group_id=str(zone.group_id),
            count=len(ops),
        )
        return [None] * len(ops)

    if is_agentless(primary.driver):
        batch_rows = await _apply_agentless_batch(db, primary, zone, ops)
        await reassert_ptrs_after_a_deletes(db, zone, primary, ops)
        return batch_rows

    # Agent-based: DB rows only; the agent batches at poll time. One fan-out
    # to every ENABLED agent-based server regardless of whether the designated
    # primary is disabled (#481), with the RRsets resolved for the whole batch
    # first (#773) so every op at a shared (name, type) carries the same
    # complete set whatever order the agent drains them in.
    fan_rows = await _fanout_agent_ops(db, zone, primary, ops)
    await reassert_ptrs_after_a_deletes(db, zone, primary, ops)
    return fan_rows


async def enqueue_record_ops_bulk(
    db: AsyncSession,
    zone: DNSZone,
    ops: list[dict[str, Any]],
) -> int:
    """Enqueue many ops for a SINGLE zone with one server-set resolution.

    The seeding / bulk-import fast-path: the same fan-out as
    :func:`enqueue_record_ops_batch` but returning a count rather than per-op
    rows, for callers that own idempotency and write one summary audit row.

    Returns the number of ops dispatched (0 if no enabled primary).
    """
    if not ops:
        return 0

    primary = await resolve_primary_server(db, zone)
    if primary is None:
        # Empty group — see enqueue_record_op (#2276).
        logger.info(
            "record_op_bulk_dropped",
            zone=zone.name,
            group_id=str(zone.group_id),
            count=len(ops),
            reason="the zone's group has no servers",
        )
        return 0

    if is_agentless(primary.driver):
        rows = await _apply_agentless_batch(db, primary, zone, ops)
        await reassert_ptrs_after_a_deletes(db, zone, primary, ops)
        return sum(1 for r in rows if r is not None)
    # Agent-based: same fan-out as the batch path — every enabled agent-based
    # server, resolved once, one add_all + flush (#481 semantics included).
    rows = await _fanout_agent_ops(db, zone, primary, ops)
    await reassert_ptrs_after_a_deletes(db, zone, primary, ops)
    return sum(1 for r in rows if r is not None)


# Ids per ``IN`` clause: asyncpg refuses a statement with more than 32 767 bind
# parameters, and a purge sweep can hand over many subnets / many records.
_RETRACT_CHUNK = 5000

# #6208 — how many rows one delete command takes. ``command_timeout`` (``app.db``,
# 30 s) bounds a command as a whole, and a flush, or one DELETE over a list of
# ids, is one command. A deleted row costs what its foreign keys cost: without
# the indexes of #6277 a read of a whole other table, up to 170 ms measured with
# a million addresses. Fifty rows then stay far inside the limit, and the extra
# round trips are lost in the time of the delete.
DELETE_BATCH = 50


async def _queue_record_deletes(
    db: AsyncSession, records: list[DNSRecord]
) -> tuple[set[uuid.UUID], int]:
    """Queue one ``delete`` op per record, per zone in one batch, and return
    ``(groups_to_wake, zones_touched)``. A record whose zone is gone or in the
    trash is skipped: a trashed zone is not served, nothing is on the wire.
    The records must still be live rows when this runs — the RRset stamp reads
    the zone's members and removes each op's own value."""
    by_zone: dict[uuid.UUID, tuple[DNSZone, list[DNSRecord]]] = {}
    for rec in records:
        zone = rec.zone
        if zone is None or zone.deleted_at is not None:
            continue  # a zone in the trash is not served: nothing on the wire
        by_zone.setdefault(zone.id, (zone, []))[1].append(rec)
    wake: set[uuid.UUID] = set()
    # #3617 — the zones' rows locked in id order before any serial bump below:
    # bumped reverse-first, they were taken out of id order, against a DDNS
    # publish taking the forward zone first (``app.services.lock_order``).
    await lock_zone_rows(db, by_zone)
    # #1800 — reverse zones first, so a Technitium A/AAAA delete finds its PTR's
    # delete already queued and the re-assert queues no create that delete
    # would only undo.
    for zone, recs in sorted(by_zone.values(), key=lambda zr: zr[0].kind != "reverse"):
        target_serial = bump_zone_serial(zone)
        await enqueue_record_ops_batch(
            db,
            zone,
            [
                {"op": "delete", "record": record_op_payload(r), "target_serial": target_serial}
                for r in recs
            ],
        )
        wake.add(zone.group_id)
    return wake, len(by_zone)


async def purge_trashed_address_records(
    db: AsyncSession,
    address_ids: Collection[uuid.UUID],
    *,
    host_records_only: bool = False,
    keep_batch_ids: Collection[uuid.UUID] = (),
    keep_record_deletes: bool = False,
) -> int:
    """Hard-delete the trashed auto-generated records bound to these addresses
    (spatiumddi#3186).

    Called wherever an address row is deleted for good, before that delete
    flushes: the single / bulk permanent delete and the orphan purge, and the
    DHCP lease and reservation mirrors' teardown (lease expiry, release, purge,
    orphan sweep, subnet delete; static mirror removal). A record already in
    the trash — e.g. riding the batch of a zone deleted before the address —
    is not being served, so it is only deleted: left behind, the address's
    delete nulls its ``ip_address_id`` (SET NULL) and the zone's restore would
    publish a record owned by nothing.

    It is also called where an address KEEPS its row but its auto DNS is
    retracted — IPAM's DNS delete (``_sync_dns_record(action="delete")``:
    a reservation removed, a hostname or zone cleared, a lease's DDNS
    revoked, Mark as Orphan) and the blank-hostname retraction. The live
    records go through the record-op queue there; a trashed copy the select
    cannot see would otherwise come back with its zone's restore, for a host
    that no longer publishes one. ``host_records_only`` limits the purge to
    the A / AAAA / PTR the blank-hostname retraction withdraws (its aliases
    stay), and ``keep_batch_ids`` spares the aliases withdrawn into the
    address's own batches: by Mark as Orphan, which the row's Restore brings
    back (#2604), and by DNS Zone "None" (#6880).

    ``keep_record_deletes`` (Mark as Orphan, #3189) also spares a record the
    operator put in the trash through the record API: one whose batch holds
    no zone and no subnet. Purging it would delete an operator's Trash row
    for good, with no audit row; kept, it ages out with the retention sweep,
    and the Trash refuses its restore while the address is an orphan
    (:func:`app.services.ipam.orphan_aliases.orphan_record_owners`). A record
    riding a zone's (or subnet's) batch is still purged: that restore would
    bring it back for a host that no longer publishes one.

    Hand-made records are untouched, as in :func:`retract_address_records`:
    an operator's record is theirs, and keeps its place with
    ``ip_address_id`` null. Returns the row count.
    """
    ids = list(address_ids)
    total = 0
    for start in range(0, len(ids), _RETRACT_CHUNK):
        conditions: list[Any] = [
            DNSRecord.deleted_at.is_not(None),
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_address_id.in_(ids[start : start + _RETRACT_CHUNK]),
        ]
        if host_records_only:
            conditions += [
                DNSRecord.ip_alias.is_(False),
                DNSRecord.record_type.in_(["A", "AAAA", "PTR"]),
            ]
        if keep_batch_ids:
            conditions.append(
                or_(
                    DNSRecord.deletion_batch_id.is_(None),
                    DNSRecord.deletion_batch_id.not_in(list(keep_batch_ids)),
                )
            )
        if keep_record_deletes:
            batch_zone = aliased(DNSZone)
            batch_subnet = aliased(Subnet)
            conditions.append(
                or_(
                    select(batch_zone.id)
                    .where(batch_zone.deletion_batch_id == DNSRecord.deletion_batch_id)
                    .exists(),
                    select(batch_subnet.id)
                    .where(batch_subnet.deletion_batch_id == DNSRecord.deletion_batch_id)
                    .exists(),
                )
            )
        found = list(
            (
                await db.execute(
                    select(DNSRecord.id).where(*conditions).execution_options(include_deleted=True)
                )
            ).scalars()
        )
        # #6208 — one statement over them all is one command: see ``DELETE_BATCH``.
        for i in range(0, len(found), DELETE_BATCH):
            res = await db.execute(
                sa_delete(DNSRecord)
                .where(DNSRecord.id.in_(found[i : i + DELETE_BATCH]), *conditions)
                .execution_options(include_deleted=True, synchronize_session=False)
            )
            total += int(getattr(res, "rowcount", 0) or 0)
    return total


async def retract_address_records(
    db: AsyncSession, subnet_ids: Collection[uuid.UUID]
) -> tuple[int, set[uuid.UUID]]:
    """Withdraw every auto-generated DNS record IPAM published for the
    addresses of ``subnet_ids``, before those subnets are hard-deleted
    (spatiumddi#1151). Returns ``(records_retracted, dns_group_ids)`` — the
    groups to wake once the caller has committed.

    A subnet's hard delete cascades its ``ip_address`` rows, but
    ``dns_record.ip_address_id`` is ON DELETE SET NULL: left to the database,
    every A / AAAA / PTR / alias IPAM generated for those addresses survives
    as an ownerless row in a live zone — and on the wire, because in a group
    without views the agents never re-render records from the bundle, so only
    a queued delete op takes one out of BIND.

    What is withdrawn, and what is not:

    * ``auto_generated`` records only. A record an operator made by hand is
      theirs; it keeps its place with ``ip_address_id`` null, as before.
    * live records are withdrawn through the queue. One already in the
      trash — the PTRs of an auto-created reverse zone that went to the trash
      with its subnet (#1066), or the records a zone deleted before the subnet
      took into ITS batch (#2732) — is not being served, so it is only
      hard-deleted: left behind, the address's delete would null its
      ``ip_address_id`` and a later restore of its batch would publish a
      record owned by nothing.
    * records bound to these subnets' addresses only. The caller passes the
      subnets it is about to hard-delete, so every address concerned is
      really going; a sibling subnet's records in a shared zone are untouched.

    Ops go out per zone in one batch (one serial bump, one RRset resolution),
    so every op carries the zone's final RRset: a round-robin name losing two
    of its three members to the purge keeps exactly the third, whatever order
    the agent drains them in. Agent ops are rows in the caller's transaction,
    so a rolled-back purge queues nothing; an agentless primary (Windows DNS)
    is written immediately, as every record op to it is.
    """
    ids = list(subnet_ids)
    if not ids:
        return 0, set()
    count, wake, zones = await _retract_auto_records(
        db,
        [
            DNSRecord.ip_address_id.in_(
                select(IPAddress.id).where(IPAddress.subnet_id.in_(ids[i : i + _RETRACT_CHUNK]))
            )
            for i in range(0, len(ids), _RETRACT_CHUNK)
        ],
    )
    if count:
        logger.info("ipam_address_records_retracted", subnets=len(ids), records=count, zones=zones)
    return count, wake


async def retract_records_of_addresses(
    db: AsyncSession, *address_where: Any
) -> tuple[int, set[uuid.UUID]]:
    """Withdraw the auto-generated DNS records of the addresses ``address_where``
    selects, the way :func:`retract_address_records` does a subnet's (#3744).

    A subnet / block / space soft delete calls it for the DHCP lease mirrors
    its scopes' leases leave behind: their teardown runs after the delete's
    commit, in committed batches, so their records are withdrawn here, set-based,
    before the stamp, or the stamp would take them into the batch for a restore
    to bring back. Returns ``(records_retracted, dns_group_ids)``."""
    count, wake, _zones = await _retract_auto_records(
        db, [DNSRecord.ip_address_id.in_(select(IPAddress.id).where(*address_where))]
    )
    return count, wake


async def _retract_auto_records(
    db: AsyncSession, owned_by: list[Any]
) -> tuple[int, set[uuid.UUID], int]:
    """Withdraw the auto-generated records matching any of ``owned_by`` (one
    ``DNSRecord.ip_address_id`` predicate per chunk) and return
    ``(records_retracted, groups_to_wake, zones_touched)``.

    Trashed ones are only hard-deleted (#2732); live ones get one queued
    ``delete`` op per record per server (:func:`_queue_record_deletes`) and
    are then removed. Hand-made records are never touched.
    """
    found: dict[uuid.UUID, DNSRecord] = {}
    for owned in owned_by:
        # #2732 — the trashed ones, whatever batch they ride.
        await db.execute(
            sa_delete(DNSRecord)
            .where(
                DNSRecord.deleted_at.is_not(None),
                DNSRecord.auto_generated.is_(True),
                owned,
            )
            .execution_options(include_deleted=True, synchronize_session=False)
        )
        for rec in (
            await db.execute(
                select(DNSRecord)
                .where(DNSRecord.auto_generated.is_(True), owned)
                .options(selectinload(DNSRecord.zone))
            )
        ).scalars():
            # Predicates may overlap (an address passed by id AND by its
            # subnet): one record, one op.
            found.setdefault(rec.id, rec)
    if not found:
        return 0, set(), 0
    records = list(found.values())

    wake, zones = await _queue_record_deletes(db, records)

    # After the enqueue: the RRset stamp reads the zone's live members and
    # removes each op's own value (rrset._fold), so the victims are still rows.
    record_ids = list(found)
    for start in range(0, len(record_ids), _RETRACT_CHUNK):
        await db.execute(
            sa_delete(DNSRecord).where(DNSRecord.id.in_(record_ids[start : start + _RETRACT_CHUNK]))
        )
    return len(records), wake, zones


async def retract_address_dns(
    db: AsyncSession,
    address_ids: Collection[uuid.UUID] = (),
    subnet_ids: Collection[uuid.UUID] = (),
) -> int:
    """Retract the live auto-generated DNS records of addresses about to be
    deleted, the way a subnet hard delete does (spatiumddi#3200).

    The one call every integration mirror (Docker, Kubernetes, Proxmox, ...)
    makes before it removes ``IPAddress`` rows: its absence-delete
    (``address_ids``) and its subnet delete, which cascades to the subnet's
    addresses (``subnet_ids``). Left to the foreign key,
    ``dns_record.ip_address_id`` goes NULL and the record stays served with no
    owner. Same withdrawal as :func:`retract_address_records` — a ``delete``
    op per live auto record per server (RFC 2136 / driver), trashed ones only
    deleted, hand-made records untouched — and the agent wake is deferred to
    the session's commit, so it works from a Celery task, where
    ``collect_wake`` is a no-op. Pass a whole sweep's ids in one call: the cost
    is two queries per 5000 ids, not per address. MUST run before the address /
    subnet delete is flushed, or the SET NULL has already orphaned the
    records. Returns the number of live records retracted.
    """
    addr = list(address_ids)
    sub = list(subnet_ids)
    owned_by: list[Any] = [
        DNSRecord.ip_address_id.in_(addr[i : i + _RETRACT_CHUNK])
        for i in range(0, len(addr), _RETRACT_CHUNK)
    ] + [
        DNSRecord.ip_address_id.in_(
            select(IPAddress.id).where(IPAddress.subnet_id.in_(sub[i : i + _RETRACT_CHUNK]))
        )
        for i in range(0, len(sub), _RETRACT_CHUNK)
    ]
    if not owned_by:
        return 0
    count, wake, zones = await _retract_auto_records(db, owned_by)
    if count:
        defer_dns_group_wake(db, wake)
        logger.info(
            "integration_address_records_retracted",
            addresses=len(addr),
            subnets=len(sub),
            records=count,
            zones=zones,
        )
    return count


async def _apply_agentless_batch(
    db: AsyncSession,
    server: DNSServer,
    zone: DNSZone,
    ops: list[dict[str, Any]],
) -> list[DNSRecordOp | None]:
    """Queue many record ops for an agentless server, applied in one driver
    call AFTER the surrounding transaction commits (#1539).

    Writes per-op ``pending`` DNSRecordOp rows; the post-commit dispatch
    marks them applied / rescheduled so the audit trail matches the agent
    path. A whole-batch exception (WinRM auth failure, PS parse error in the
    generated script) reschedules every row with the same error — per-op
    failures (a bad record type for example) only reschedule their own row.

    #783 — the whole batch is folded and stamped with its desired RRsets in
    ONE query before any row is written, exactly as the agent batch path
    does. Folding matters here for the same reason it does there: a bulk
    delete of two of three values at one name resolves both ops against the
    same pre-delete snapshot, so reconciling each in isolation would ship
    two contradictory sets and whichever landed last would reinstate a value
    the operator deleted.
    """
    ops = [{**o, "record": dict(o["record"])} for o in ops]
    await stamp_rrsets_for_ops(db, zone, ops, agentless=True)

    op_rows: list[DNSRecordOp] = []
    first_attempt = _first_attempt(server)
    for o in ops:
        row = DNSRecordOp(
            server_id=server.id,
            zone_id=zone.id,
            zone_name=zone.name,
            op=o["op"],
            record=_with_replaced(db, zone, o["record"]),
            target_serial=o.get("target_serial"),
            state="pending",
            **first_attempt,
        )
        db.add(row)
        op_rows.append(row)
    await db.flush()
    # #1539 — one driver call per batch (Windows chunks inside it), made
    # after the commit rather than inside the transaction.
    if agentless_held.held_reason(server) is None:
        _defer_agentless(db, server, op_rows, batched=True)
    return list(op_rows)


def _change_from_op_row(op_row: DNSRecordOp) -> RecordChange | None:
    """Rebuild the driver change an agentless op row describes, for replay.

    The row carries its complete desired RRset (#783), so replaying it is
    the same whole-RRset write the original attempt made. Returns ``None``
    for rows that carry no replayable record payload (the DNSSEC signal
    op has no ``value``; it is driven by zone state, not by replay).
    """
    record = op_row.record or {}
    if "name" not in record or "type" not in record or "value" not in record:
        return None
    return RecordChange(
        op=op_row.op,  # type: ignore[arg-type]
        zone_name=op_row.zone_name,
        record=RecordData(
            name=record["name"],
            record_type=record["type"],
            value=record["value"],
            ttl=record.get("ttl"),
            priority=record.get("priority"),
            weight=record.get("weight"),
            port=record.get("port"),
        ),
        target_serial=op_row.target_serial or 0,
        rrset=rrset_from_payload(record),
        rrset_action=record.get("rrset_action") or None,
    )


async def apply_pending_agentless_ops(
    db: AsyncSession, *, now: datetime | None = None, limit: int = 200
) -> dict[str, int]:
    """Replay due ``pending`` agentless ops (#1538). **Commits ``db``.**

    Agentless failures go through :func:`fail_attempts`, which leaves the op
    ``pending`` with a ``next_attempt_at`` backoff — but an agentless server
    has no agent heartbeat to drain its queue, so without this sweep (run
    from a Celery beat task) the rescheduled op would sit forever. Also the
    recovery half of the after-commit ordering (#1539): an op row that
    committed ``pending`` and was never dispatched is drained here.

    Due rows are claimed (``in_flight``, under ``FOR UPDATE SKIP LOCKED``)
    and the claim committed BEFORE any provider is called, so neither a
    concurrent sweep nor an inline after-commit dispatch can send the same
    row, and no transaction is held open across a provider call. A row left
    ``in_flight`` past its lease (the dispatcher died mid-call) is counted
    as a failed attempt and returns to the retry path. Returns counts for
    the caller's log line.
    """
    now = now or datetime.now(UTC)
    counts = {"applied": 0, "rescheduled": 0, "skipped": 0, "recovered": 0}
    # #1932 — outstanding auto-created zones first, so a due op finds its
    # zone (the op dispatch would also create it, but a zone with no ops
    # yet has only this path). Own short sessions; ``db`` holds nothing yet.
    counts["zones"] = await provision_pending_agentless_zones(db.bind, now=now)

    stale = (
        (
            await db.execute(
                select(DNSRecordOp)
                .join(DNSServer, DNSServer.id == DNSRecordOp.server_id)
                .where(
                    DNSRecordOp.state == "in_flight",
                    DNSServer.driver.in_(sorted(AGENTLESS_DRIVERS)),
                    DNSRecordOp.next_attempt_at.is_not(None),
                    DNSRecordOp.next_attempt_at <= now,
                )
                .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
                .limit(limit)
                .with_for_update(of=DNSRecordOp, skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    if stale:
        message = (
            "the provider dispatch did not complete within its lease "
            "(the process restarted, or the call hung); retrying"
        )
        await fail_attempts(db, [(op, message) for op in stale], now=now)
        counts["recovered"] = len(stale)
        logger.warning("agentless_record_op_lease_expired", count=len(stale))

    due = (
        await db.execute(
            select(DNSRecordOp, DNSServer)
            .join(DNSServer, DNSServer.id == DNSRecordOp.server_id)
            .where(
                DNSRecordOp.state == "pending",
                DNSServer.driver.in_(sorted(AGENTLESS_DRIVERS)),
                DNSServer.is_enabled.is_(True),
                DNSServer.maintenance_mode.is_(False),
                # Settled by the zone create pass, never sent from here.
                DNSRecordOp.op != agentless_held.ZONE_CREATE,
                (DNSRecordOp.next_attempt_at.is_(None)) | (DNSRecordOp.next_attempt_at <= now),
            )
            .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
            .limit(limit)
            .with_for_update(of=DNSRecordOp, skip_locked=True)
        )
    ).all()
    servers: dict[uuid.UUID, DNSServer] = {}
    for _op, server in due:
        servers[server.id] = server
    claimed_at = datetime.now(UTC)
    claimed = await _claim(db, [op.id for op, _s in due], now=claimed_at) if due else []
    if stale or claimed:
        await db.flush()
        await db.commit()
    if not claimed:
        return counts

    zone_deletes = [op for op in claimed if op.op == agentless_held.ZONE_DELETE]
    for op in zone_deletes:
        if await agentless_held.send_zone_delete(db.bind, op.id) is None:
            counts["applied"] += 1
        else:
            counts["rescheduled"] += 1
    claimed = [op for op in claimed if op.op != agentless_held.ZONE_DELETE]
    by_server: dict[uuid.UUID, list[DNSRecordOp]] = {}
    for op in claimed:
        by_server.setdefault(op.server_id, []).append(op)
    targets = {op.id: op for op in claimed}
    for server_id, ops in by_server.items():
        outcomes = await _dispatch_claimed(
            db.bind, servers[server_id], ops, batched=False, claimed_at=claimed_at
        )
        _mirror_outcomes(targets, outcomes)
        for row in outcomes.values():
            if row.state == "applied":
                counts["applied"] += 1
            elif row.state == "superseded":
                continue
            elif row.last_error and row.last_error.startswith("op carries no replayable"):
                counts["skipped"] += 1
            else:
                counts["rescheduled"] += 1
    if counts["applied"] or counts["rescheduled"] or counts["recovered"]:
        logger.info("agentless_record_op_retry_sweep", **counts)
    return counts


async def lock_heartbeat_ops(
    db: AsyncSession,
    server_id: uuid.UUID,
    acks: Collection[dict[str, Any]],
    now: datetime,
    stale_ids: Collection[uuid.UUID] | None = None,
) -> None:
    """Lock every op a heartbeat writes — the ones it acks and the ones
    ``reset_unacknowledged_ops`` returns to the retry path — in one ascending
    statement, before the heartbeat writes the server row (#1929, the order in
    ``row_locks``). The server row used to be written first, by the autoflush
    of the heartbeat's own ``last_seen_at``, which is the reverse of the order
    a group move and the config poll take; and an op a move deleted between
    the heartbeat's read and its flush made the flush match nothing.

    ``stale_ids`` (#5367) is the bounded stale set ``stale_in_flight_ids``
    chose; the reset then writes exactly those rows. Left out, it is chosen
    here."""
    if stale_ids is None:
        stale_ids = await stale_in_flight_ids(db, server_id, now=now)
    ids: list[uuid.UUID] = []
    for ack in acks:
        try:
            ids.append(uuid.UUID(str(ack.get("op_id"))))
        except ValueError:
            continue
    await lock_op_ids(
        db,
        DNSRecordOp.server_id == server_id,
        ids_in([*ids, *stale_ids]),
    )


async def apply_acks(
    db: AsyncSession, server_id: uuid.UUID, acks: Collection[dict[str, Any]]
) -> list[tuple[str, dict[str, Any]]]:
    """Record an agent's verdicts on its ops (#1232). One load, one batched
    successor lookup, however many acks.

    Only this server's ops: an ack for another server's op is ignored, where
    it used to be applied to whatever op the id named.

    An ``ok`` marks the op applied from any state — a late ack for an op the
    unacknowledged-op reset already returned to ``pending`` is still true. An
    error is a failed attempt only while the op is ``in_flight`` AND the ack
    answers the current dispatch: the page stamps each op with ``dispatch``
    (its attempt count when shipped) and the agent echoes it. A late error for
    an earlier dispatch has already been counted — by the reset — and counting
    it again would spend the retry budget twice. An agent too old to echo
    ``dispatch`` is taken at its word, as before.

    Returns the ``(zone name, record)`` of each A/AAAA delete that applied on a
    retry (#1800). The caller commits, then passes them to
    :func:`reassert_after_retried_deletes`: the re-assert bumps the PTR's
    reverse zone, and a zone delete takes the zone row BEFORE the queued ops
    this transaction holds, so bumping it from here deadlocked with a delete of
    that zone (#3688).
    """
    parsed: list[tuple[uuid.UUID, dict[str, Any]]] = []
    for ack in acks:
        try:
            parsed.append((uuid.UUID(str(ack.get("op_id"))), ack))
        except ValueError:
            continue
    if not parsed:
        return []
    ops = {
        op.id: op
        for op in (
            await db.execute(
                select(DNSRecordOp).where(
                    DNSRecordOp.id.in_([i for i, _ in parsed]),
                    DNSRecordOp.server_id == server_id,
                )
            )
        )
        .scalars()
        .all()
    }
    now = datetime.now(UTC)
    failures: dict[uuid.UUID, tuple[DNSRecordOp, str]] = {}
    retried_deletes: list[DNSRecordOp] = []
    for op_id, ack in parsed:
        op = ops.get(op_id)
        if op is None:
            continue
        dispatch = ack.get("dispatch")
        current = not isinstance(dispatch, int) or dispatch == op.attempts
        if ack.get("result", "error") == "ok":
            if op.state != "applied":
                if op.state == "in_flight" and current:
                    op.attempts += 1
                op.state = "applied"
                op.applied_at = now
                op.last_error = None
                op.next_attempt_at = None
                op.updated_at = now
                failures.pop(op_id, None)
                if op.attempts > 1 and _is_address_delete(op.op, op.record):
                    retried_deletes.append(op)
        elif op.state == "in_flight" and current and op_id not in failures:
            failures[op_id] = (op, str(ack.get("message") or "the agent reported an error"))
    if failures:
        await fail_attempts(db, list(failures.values()), now=now)
    await db.flush()
    return [(op.zone_name, dict(op.record)) for op in retried_deletes]


async def reassert_after_retried_deletes(
    db: AsyncSession, server_id: uuid.UUID, retried: Sequence[tuple[str, dict[str, Any]]]
) -> None:
    """#1800 — re-assert PTRs a RETRIED A/AAAA delete took with it.

    Run in a transaction of its own AFTER the ack's commit (#3688): it holds no
    op row then, so taking a reverse zone row cannot deadlock with a zone delete
    (which takes the zone row, then the zone's ops). Losing it to a crash in
    between leaves the PTR for the next structural pass, as before #1800.

    The PTR ``create`` queued after the delete ships in the same page, and the
    agent keeps going past a failed op. So when the delete failed and the
    create applied, the delete's retry lands AFTER the create and Technitium
    removes the PTR again. The ack of that retry is the first moment we know
    it happened; queue the create once more. The same database guards apply
    (row live, target matches, no newer delete queued), so a PTR deleted in
    the meantime stays deleted."""
    server = await db.get(DNSServer, server_id)
    if server is None or server.driver not in PTR_CLEANUP_DRIVERS:
        return
    by_zone: dict[str, list[dict[str, Any]]] = {}
    for zone_name, record in retried:
        by_zone.setdefault(zone_name.rstrip(".").lower(), []).append(
            {"op": "delete", "record": record}
        )
    for zone_name, zone_ops in by_zone.items():
        zone = (
            (
                await db.execute(
                    select(DNSZone).where(
                        DNSZone.group_id == server.group_id,
                        func.lower(func.rtrim(DNSZone.name, ".")) == zone_name,
                    )
                )
            )
            .scalars()
            .first()
        )
        if zone is not None:
            await reassert_ptrs_after_a_deletes(db, zone, server, zone_ops, lock_zones=True)


async def ack_op(
    db: AsyncSession,
    op_id: str,
    result: str,
    message: str | None = None,
    *,
    server_id: uuid.UUID,
) -> list[tuple[str, dict[str, Any]]]:
    """One ack; see :func:`apply_acks`."""
    return await apply_acks(db, server_id, [{"op_id": op_id, "result": result, "message": message}])


def _subnet_address_records(subnet_ids: Sequence[uuid.UUID], *address_where: Any) -> list[Any]:
    """The WHERE of the live, auto-generated records of the addresses of
    ``subnet_ids``, less any address ``address_where`` rules out. The
    retraction (spatiumddi#1906) and the approval preview's counts of what a
    delete takes (spatiumddi#3511, spatiumddi#3536) select through it alike."""
    return [
        DNSRecord.auto_generated.is_(True),
        DNSRecord.deleted_at.is_(None),
        DNSRecord.ip_address_id.in_(
            select(IPAddress.id).where(IPAddress.subnet_id.in_(subnet_ids), *address_where)
        ),
    ]


async def count_records_to_retract(db: AsyncSession, batch: Any, *address_where: Any) -> int:
    """How many records :func:`retract_trashed_subnet_records` would retract
    from zones that stay if ``batch`` were applied now (spatiumddi#3536).

    Read before the apply, so it leaves out what the apply takes first: the
    records of a zone the batch holds, which ``apply_soft_delete`` stamps with
    their zone, and those of any address ``address_where`` rules out (the
    caller's rows deleted before the stamp, with their records). It only
    reads. The approval preview of a subnet, block or space delete counts
    these with the batch's records, so it names them and the approve-time
    drift check sees an address added in between.
    """
    return await _count_address_records(db, batch, address_where, in_held_zones=False)


async def count_held_records_deleted_first(
    db: AsyncSession, batch: Any, *address_where: Any
) -> int:
    """How many records of the zones ``batch`` holds belong to the addresses
    ``address_where`` names, which the caller's apply deletes before its
    stamp, with their records (the DHCP mirrors a delete tears down first,
    spatiumddi#3536).

    ``batch.counts()`` counts a held zone's records as they stand (#1231),
    but ``apply_soft_delete`` stamps only those still live then, so these are
    never trashed. It only reads. The approval preview of a subnet, block or
    space delete takes them off its count, so it names what the delete
    trashes, and a lease granted or expiring in a reverse zone the delete
    trashes leaves the preview, and the approve-time drift check, as they
    were (spatiumddi#3511).
    """
    return await _count_address_records(db, batch, address_where, in_held_zones=True)


async def _count_address_records(
    db: AsyncSession, batch: Any, address_where: Sequence[Any], *, in_held_zones: bool
) -> int:
    """How many live, auto-generated records of the addresses of ``batch``'s
    subnets, less any address ``address_where`` rules out, are in a zone the
    batch holds (``in_held_zones``) or in a zone that stays (otherwise)."""
    subnet_ids = [row.obj.id for row in batch.rows if row.resource_type == "subnet"]
    if not subnet_ids:
        return 0
    held = {row.obj.id for row in batch.rows if row.resource_type == "dns_zone"}
    total = 0
    for start in range(0, len(subnet_ids), _RETRACT_CHUNK):
        chunk = subnet_ids[start : start + _RETRACT_CHUNK]
        per_zone = await db.execute(
            select(DNSRecord.zone_id, func.count())
            .where(*_subnet_address_records(chunk, *address_where))
            .group_by(DNSRecord.zone_id)
        )
        total += sum(n for zone_id, n in per_zone.all() if (zone_id in held) == in_held_zones)
    return total


async def retract_trashed_subnet_records(
    db: AsyncSession, batch: Any, now: datetime, user_id: uuid.UUID | None
) -> tuple[int, set[uuid.UUID]]:
    """Withdraw the auto-generated DNS records of every subnet in a soft-delete
    ``batch`` and trash them with it (spatiumddi#1906).

    A soft-deleted subnet keeps its ``ip_address`` rows, so nothing ever took
    the A / AAAA / PTR / gateway PTR IPAM published for them out of service:
    in a reverse zone kept for a surviving sibling (#1066) or a forward zone
    the subnet only shared, they went on answering — authoritatively — for
    addresses IPAM no longer held. They are retracted through the record-op
    queue (agents and agentless primaries alike, #632) and stamped with the
    batch, so a restore brings them back and ``push_records_restore`` re-asserts
    them.

    Call AFTER ``apply_soft_delete``: records of a zone that itself rides the
    batch (the auto-created reverse zone, #1066) are already stamped and hidden
    — they are not served, and restore with their zone — so only the records
    in zones that STAY are found. Hand-made records are left alone, as on the
    permanent path (#1151). Returns ``(records_retracted, dns_group_ids)``.
    """
    subnet_ids = [row.obj.id for row in batch.rows if row.resource_type == "subnet"]
    if not subnet_ids:
        return 0, set()
    records: list[DNSRecord] = []
    for start in range(0, len(subnet_ids), _RETRACT_CHUNK):
        chunk = subnet_ids[start : start + _RETRACT_CHUNK]
        records.extend(
            (
                await db.execute(
                    select(DNSRecord)
                    .where(*_subnet_address_records(chunk))
                    .options(selectinload(DNSRecord.zone))
                )
            )
            .scalars()
            .all()
        )
    if not records:
        return 0, set()
    wake, _zones = await _queue_record_deletes(db, records)
    ids = [r.id for r in records]
    for start in range(0, len(ids), _RETRACT_CHUNK):
        await db.execute(
            update(DNSRecord)
            .where(DNSRecord.id.in_(ids[start : start + _RETRACT_CHUNK]))
            .values(deleted_at=now, deleted_by_user_id=user_id, deletion_batch_id=batch.batch_id)
            .execution_options(synchronize_session="evaluate")
        )
    logger.info("ipam_trashed_subnet_records_retracted", subnets=len(subnet_ids), records=len(ids))
    return len(ids), wake
