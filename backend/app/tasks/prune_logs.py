"""Hourly retention sweep for agent ingest receipts and terminal queue rows.

The agent-shipped log tables, ``dns_query_log_entry``, ``dhcp_log_entry``
and ``dns_rpz_hit``, are time-partitioned (#2185) and their retention is a
partition drop, run by ``maintain_log_partitions`` (see
``app.services.logs.partitions``); nothing here deletes from them.

What is left here ticks on a crontab (hourly at :05 UTC, #4174), under the
default queue, and every delete is **chunked** (#1254): ``BATCH_SIZE`` rows
per statement, one commit each, looping until the table is clear of expired
rows or ``TIME_BUDGET_SECONDS`` is spent. A table that did not finish inside
the budget simply continues on the next tick.

* terminal queue rows that nothing else deletes (#1254): delivered / dead
  ``event_outbox``, applied / superseded / failed ``dns_record_op``, and
  acked / failed ``dhcp_config_op``. The hash-chained, append-only log of
  mutations (#73, non-negotiable #4) is deliberately NOT pruned.
* two agent-fed tables that are not partitioned: the exact query counters
  ``dns_query_log_counter`` (#4730), on the query log's window, and
  ``dns_zone_transfer_event`` (#4495), after ``ZONE_TRANSFER_RETENTION_DAYS``.
* agent ingest receipts (#1077) older than ``RECEIPT_RETENTION_DAYS``:
  replay-dedupe state for the same agent pushes the logs arrive by.

Every delete is a plain age cutoff, so the task is safe to retry
(non-negotiable #9). ``log_retention_hours`` lives with the partition
maintenance (``app.services.logs.partitions``), which applies the window.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import Delete, and_, delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.celery_app import celery_app
from app.config import settings
from app.db import task_session
from app.models.dhcp import DHCPConfigOp
from app.models.dns import DNSRecordOp
from app.models.dns_zone_transfer import DNSZoneTransferEvent
from app.models.event_subscription import EventOutbox
from app.models.logs import DNSQueryLogCounter
from app.services.agents.ingest_receipt import RECEIPT_RETENTION_DAYS, prune_receipts
from app.services.logs.partitions import RPZ_HIT_RETENTION_DAYS, log_retention_hours

logger = structlog.get_logger(__name__)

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
    """
    retention_hours = await log_retention_hours(db)
    now = datetime.now(UTC)
    cutoff = now - timedelta(hours=retention_hours)
    transfer_cutoff = now - timedelta(days=ZONE_TRANSFER_RETENTION_DAYS)
    ok_cutoff = now - timedelta(days=TERMINAL_OK_RETENTION_DAYS)
    failed_cutoff = now - timedelta(days=TERMINAL_FAILED_RETENTION_DAYS)

    def chunk(model: Any, where: Any) -> Callable[[], Delete]:
        return lambda: _batched(model, where, batch_size=BATCH_SIZE)

    counts = {
        "dns_query_log_counter_removed": await _prune_table(
            db,
            "dns_query_log_counter",
            lambda: delete(DNSQueryLogCounter).where(DNSQueryLogCounter.bucket_at < cutoff),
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
    }
    try:
        receipts_removed = await prune_receipts(db)
        await db.commit()
    except Exception as exc:
        await db.rollback()
        logger.error("log_prune_table_failed", table="agent_ingest_receipt", error=repr(exc))
        receipts_removed = FAILED
    counts["agent_ingest_receipt_removed"] = receipts_removed
    failed = [k.removesuffix("_removed") for k, v in counts.items() if v == FAILED]
    return {
        **counts,
        "failed_tables": failed,
        "retention_hours": retention_hours,
        "rpz_retention_days": RPZ_HIT_RETENTION_DAYS,
        "zone_transfer_retention_days": ZONE_TRANSFER_RETENTION_DAYS,
        "receipt_retention_days": RECEIPT_RETENTION_DAYS,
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
