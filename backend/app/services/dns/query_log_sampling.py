"""Query-log sampling: the exact counters an agent ships beside a 1-in-N log (#4730).

The agent keeps every query's contribution to a handful of counters whether or
not it ships the line, and sends them in the same batch as the sampled lines.
That makes them replay-safe by the same ``batch_id`` the rows are (#1077): a
batch already committed is answered as a duplicate before anything here runs.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.logs import DNSQueryLogCounter

#: Dimensions the agent counts, besides the grand ``total``.
DIMENSIONS: tuple[str, ...] = ("qtype", "rcode", "client", "name")
#: Most keys stored per dimension per batch; the agent sends at most ~100.
MAX_KEYS_PER_DIM = 500
#: RCODEs whose rows the agent always keeps, so they stand for one query.
ALWAYS_KEPT_RCODES = frozenset({"SERVFAIL", "REFUSED"})
#: Key the agent folds the tail of a high-cardinality dimension into.
OTHER = "_other"


class QueryLogCounters(BaseModel):
    """Counts over every query line the agent saw since its previous batch."""

    total: int = Field(default=0, ge=0)
    qtype: dict[str, int] = Field(default_factory=dict)
    rcode: dict[str, int] = Field(default_factory=dict)
    client: dict[str, int] = Field(default_factory=dict)
    name: dict[str, int] = Field(default_factory=dict)
    #: When the agent cut the interval. Replayed batches keep their own time.
    at: datetime | None = None


def counter_rows(
    counters: QueryLogCounters, *, now: datetime
) -> tuple[datetime, dict[tuple[str, str], int]]:
    """The minute bucket and ``(dimension, key) -> count`` map to store."""
    at = counters.at or now
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    at = min(at, now).replace(second=0, microsecond=0)
    rows: dict[tuple[str, str], int] = {}
    if counters.total > 0:
        rows[("total", "")] = counters.total
    for dim in DIMENSIONS:
        for key, n in list(getattr(counters, dim).items())[:MAX_KEYS_PER_DIM]:
            if n <= 0:
                continue
            k = key.replace("\x00", "")[:512]
            if dim in ("qtype", "rcode"):
                k = k.upper()
            rows[(dim, k)] = rows.get((dim, k), 0) + n
    return at, rows


async def store_counters(
    db: AsyncSession,
    server_id: uuid.UUID,
    counters: QueryLogCounters,
    *,
    now: datetime,
    cutoff: datetime,
) -> int:
    """Add the batch's counters to their minute bucket; returns rows written.

    A bucket older than the query-log retention is skipped: the prune would
    delete it on its next run (the same rule the rows follow).
    """
    at, rows = counter_rows(counters, now=now)
    if not rows or at < cutoff.replace(second=0, microsecond=0):
        return 0
    stmt = pg_insert(DNSQueryLogCounter).values(
        [
            {
                "server_id": server_id,
                "bucket_at": at,
                "dimension": dim,
                "key": key,
                "count": n,
            }
            # Sorted: two concurrent inserts into the same buckets must take
            # their row locks in the same order or they can deadlock.
            for (dim, key), n in sorted(rows.items())
        ]
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=["server_id", "bucket_at", "dimension", "key"],
        set_={"count": DNSQueryLogCounter.count + stmt.excluded.count},
    )
    await db.execute(stmt)
    return len(rows)
