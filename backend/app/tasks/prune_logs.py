"""Hourly retention sweep for agent-shipped log entries and terminal queue rows.

Deletes ``dns_query_log_entry`` and ``dhcp_log_entry`` rows older
than ``PlatformSettings.log_retention_hours`` (default 24 h, capped at
168 h by the settings API, #2273). Query logs are operator-triage
tooling, not analytics — keeping a short rolling window caps the table
size on busy resolvers (10k+ qps means ~36M rows in an hour, so even at
24 h we're already managing a substantial table — we deliberately avoid
a longer default).

Symmetric to ``prune_metrics``: delete everything past the cutoff. Ticks on a
crontab (hourly for these, daily at a fixed UTC time for the rest, #4174),
under the default queue, and every delete is **chunked** (#1254):
``BATCH_SIZE`` rows per statement, one commit each, looping until the table
is clear of expired rows or ``TIME_BUDGET_SECONDS`` is spent. A single
``DELETE ... WHERE ts < cutoff`` over tens of millions of query-log rows was
one enormous transaction (WAL burst, lock hold, bloat); a table that did not
finish inside the budget simply continues on the next tick.

Also ages out terminal queue rows that nothing else deletes (#1254):
delivered / dead ``event_outbox``, applied / superseded / failed
``dns_record_op``, and acked / failed ``dhcp_config_op``. The hash-chained, append-only log of
mutations (#73, non-negotiable #4) is deliberately NOT pruned.

Also retires agent ingest receipts (#1077): those of the log streams a few
days after the log window, the others after ``RECEIPT_RETENTION_DAYS``. They are replay-dedupe state for the same
agent pushes these logs arrive by, so their retention lives with the rest
of agent-shipped data. Every delete here is a plain age cutoff, so the
task is safe to retry (non-negotiable #9).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import Delete, and_, delete, exists, not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.celery_app import celery_app
from app.config import settings
from app.db import task_session
from app.models.dhcp import DHCPConfigOp
from app.models.dns import DNSRecordOp, DNSZone
from app.models.dns_rpz_hit import DNSRPZHit
from app.models.dns_zone_transfer import DNSZoneTransferEvent
from app.models.event_subscription import EventOutbox
from app.models.logs import DHCPLogEntry, DNSQueryLogCounter, DNSQueryLogEntry
from app.models.settings import PlatformSettings
from app.services.agents.ingest_receipt import (
    RECEIPT_RETENTION_DAYS,
    expired_receipts_delete,
    log_receipt_retention,
)
from app.services.dns.agentless_held import ZONE_CREATE

logger = structlog.get_logger(__name__)

# Operator-triage window when no settings row exists (the column's own
# default is the same). Anyone wanting longer history should
# stand up Loki / a SIEM and ship there in addition to (or instead
# of) the agent push.
DEFAULT_RETENTION_HOURS = 24

# RPZ policy hits (issue #699) are kept far longer than raw queries and
# swept here rather than in their own task, so all agent-shipped log
# retention stays in one place.
#
# They earn the longer window: a hit is a *summary-shaped* event, not a
# firehose. A busy resolver emits tens of thousands of queries a second
# and a handful of blocklist hits a minute, so 30 days of hits is a
# fraction of a day of queries. And the question they answer — "has this
# host been reaching for blocked domains all week?" — is unanswerable
# inside a 24 h window, which is the whole reason the table exists.
# Matches the threat rollup's WINDOW_RETENTION_DAYS deliberately: both
# are behavioural evidence about clients and should age out together.
RPZ_HIT_RETENTION_DAYS = 30

# Zone-transfer events (#4495) get their own window, not the 24 h query-log
# one: like an RPZ hit a transfer is a rare, summary-shaped event, and "who
# transferred this zone last week" is unanswerable inside a day. They are an
# record of who read the whole zone, so the window matches the
# RPZ one rather than being a setting nobody will change.
ZONE_TRANSFER_RETENTION_DAYS = 30

#: Rows deleted per statement / transaction (#1254).
BATCH_SIZE = 10_000
#: Wall-clock budget for one table's chunk loop. Spent: stop and let the next
#: tick continue (every delete is an age cutoff, so resuming is free).
TIME_BUDGET_SECONDS = 240.0

#: Terminal queue rows (#1254). A delivered / applied / acked row is only
#: bookkeeping once the work is done; a failed / dead one is the operator's
#: evidence, so it is kept longer.
TERMINAL_OK_RETENTION_DAYS = 7
TERMINAL_FAILED_RETENTION_DAYS = 30


async def log_retention_hours(db: AsyncSession) -> int:
    """The configured query / activity log window, in hours (#2273).

    Shared by the prune and by the two agent ingest endpoints, which skip
    lines already older than the window instead of inserting rows the next
    prune deletes. Falls back to :data:`DEFAULT_RETENTION_HOURS` when no
    settings row exists yet.
    """
    ps = (await db.execute(select(PlatformSettings).limit(1))).scalar_one_or_none()
    if ps is not None and isinstance(ps.log_retention_hours, int) and ps.log_retention_hours > 0:
        return ps.log_retention_hours
    return DEFAULT_RETENTION_HOURS


#: Reported in place of a count when a table's delete failed, so a caller can
#: tell "could not prune" apart from "nothing to prune" (0).
FAILED = -1


def _batched(model: Any, where: Any, *, batch_size: int) -> Delete:
    """``DELETE FROM t WHERE id IN (SELECT id FROM t WHERE <where> LIMIT n)``."""
    ids = select(model.id).where(where).limit(batch_size)
    return delete(model).where(model.id.in_(ids)).execution_options(synchronize_session=False)


async def _prune_table(
    db: AsyncSession,
    name: str,
    make_stmt: Callable[[], Any],
    *,
    batch_size: int = BATCH_SIZE,
    time_budget: float = TIME_BUDGET_SECONDS,
) -> int:
    """Delete one table's expired rows in committed chunks (#1254).

    ``make_stmt`` builds the statement for one chunk, which must delete at
    most ``batch_size`` rows. Each chunk is its own transaction; the loop ends
    on a short chunk (table clear) or when ``time_budget`` seconds are spent
    (the rest waits for the next tick). On any failure (a command timeout
    included) rolls back the in-flight chunk only, keeps what already
    committed, logs it, and returns :data:`FAILED`; the rollback also returns
    the session to a usable state, so the next table runs. Every delete is a
    plain age cutoff, so a retry is safe (#9).
    """
    started = time.monotonic()
    total = 0
    try:
        while True:
            result = await db.execute(make_stmt())
            removed = int(result.rowcount or 0)
            await db.commit()
            total += removed
            if removed < batch_size:
                return total
            if time.monotonic() - started >= time_budget:
                logger.warning("log_prune_time_budget_spent", table=name, removed=total)
                return total
    except Exception as exc:
        await db.rollback()
        logger.error("log_prune_table_failed", table=name, removed=total, error=repr(exc))
        return FAILED


async def _sweep_with_session(db: AsyncSession) -> dict[str, Any]:
    """Run the prune against an explicit session.

    Split out so tests can hand in their pytest-managed session
    against the test database — the celery wrapper opens its own
    against the prod ``DATABASE_URL``.

    Each table is deleted and committed on its own (#2872): a timeout on
    the big query-log delete must not roll back the others. A table that
    failed reports :data:`FAILED` (-1) and is listed in ``failed_tables``.
    """
    retention_hours = await log_retention_hours(db)
    now = datetime.now(UTC)
    cutoff = now - timedelta(hours=retention_hours)
    rpz_cutoff = now - timedelta(days=RPZ_HIT_RETENTION_DAYS)
    transfer_cutoff = now - timedelta(days=ZONE_TRANSFER_RETENTION_DAYS)
    ok_cutoff = now - timedelta(days=TERMINAL_OK_RETENTION_DAYS)
    failed_cutoff = now - timedelta(days=TERMINAL_FAILED_RETENTION_DAYS)

    def chunk(model: Any, where: Any) -> Callable[[], Delete]:
        return lambda: _batched(model, where, batch_size=BATCH_SIZE)

    counts = {
        "dns_query_log_removed": await _prune_table(
            db, "dns_query_log_entry", chunk(DNSQueryLogEntry, DNSQueryLogEntry.ts < cutoff)
        ),
        "dns_query_log_counter_removed": await _prune_table(
            db,
            "dns_query_log_counter",
            lambda: delete(DNSQueryLogCounter).where(DNSQueryLogCounter.bucket_at < cutoff),
        ),
        "dhcp_log_removed": await _prune_table(
            db, "dhcp_log_entry", chunk(DHCPLogEntry, DHCPLogEntry.ts < cutoff)
        ),
        "dns_rpz_hit_removed": await _prune_table(
            db, "dns_rpz_hit", chunk(DNSRPZHit, DNSRPZHit.ts < rpz_cutoff)
        ),
        "event_outbox_removed": await _prune_table(
            db,
            "event_outbox",
            chunk(
                EventOutbox,
                or_(
                    and_(EventOutbox.state == "delivered", EventOutbox.modified_at < ok_cutoff),
                    and_(EventOutbox.state == "dead", EventOutbox.modified_at < failed_cutoff),
                ),
            ),
        ),
        "dns_record_op_removed": await _prune_table(
            db,
            "dns_record_op",
            chunk(
                DNSRecordOp,
                or_(
                    and_(
                        DNSRecordOp.state.in_(("applied", "superseded")),
                        DNSRecordOp.updated_at < ok_cutoff,
                        # The note of which servers have a zone that another
                        # one is still owed (#7084).
                        not_(
                            and_(
                                DNSRecordOp.op == ZONE_CREATE,
                                exists().where(
                                    DNSZone.id == DNSRecordOp.zone_id,
                                    DNSZone.agentless_create_due_at.is_not(None),
                                ),
                            )
                        ),
                    ),
                    and_(DNSRecordOp.state == "failed", DNSRecordOp.updated_at < failed_cutoff),
                ),
            ),
        ),
        "dhcp_config_op_removed": await _prune_table(
            db,
            "dhcp_config_op",
            chunk(
                DHCPConfigOp,
                or_(
                    and_(DHCPConfigOp.status == "acked", DHCPConfigOp.created_at < ok_cutoff),
                    and_(DHCPConfigOp.status == "failed", DHCPConfigOp.created_at < failed_cutoff),
                ),
            ),
        ),
        "dns_zone_transfer_removed": await _prune_table(
            db,
            "dns_zone_transfer_event",
            chunk(DNSZoneTransferEvent, DNSZoneTransferEvent.ts < transfer_cutoff),
        ),
        "agent_ingest_receipt_removed": await _prune_table(
            db,
            "agent_ingest_receipt",
            lambda: expired_receipts_delete(
                now=now, log_retention_hours=retention_hours, batch_size=BATCH_SIZE
            ),
        ),
    }
    failed = [k.removesuffix("_removed") for k, v in counts.items() if v == FAILED]
    return {
        **counts,
        "failed_tables": failed,
        "retention_hours": retention_hours,
        "rpz_retention_days": RPZ_HIT_RETENTION_DAYS,
        "zone_transfer_retention_days": ZONE_TRANSFER_RETENTION_DAYS,
        "receipt_retention_days": RECEIPT_RETENTION_DAYS,
        "log_receipt_retention_hours": int(
            log_receipt_retention(retention_hours).total_seconds() // 3600
        ),
        "terminal_ok_retention_days": TERMINAL_OK_RETENTION_DAYS,
        "terminal_failed_retention_days": TERMINAL_FAILED_RETENTION_DAYS,
    }


async def _sweep() -> dict[str, Any]:
    async with task_session(command_timeout=settings.task_db_long_command_timeout) as db:
        return await _sweep_with_session(db)


@celery_app.task(name="app.tasks.prune_logs.prune_log_entries")
def prune_log_entries() -> dict[str, Any]:
    result = asyncio.run(_sweep())
    logger.info("log_entries_pruned", **result)
    return result
