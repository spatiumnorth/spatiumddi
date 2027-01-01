"""A minute's metric-sample row and its two writers (#6213, #6645).

A heartbeat writes a minute's row for the agent's memory (#4193) before the
counter report for that minute arrives, with the counters still at their 0
defaults. Read as a sample, it says the server answered nothing for a minute
(``counted_minute``). The report is then added to that row (``add_counters``).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, func, or_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.metrics import DHCPMetricSample, DNSMetricSample

# The agent reports every 60 s, stamped with the minute it reports in.
_REPORT_DUE = timedelta(seconds=90)


def counted_minute(model: type[DNSMetricSample] | type[DHCPMetricSample]) -> ColumnElement[bool]:
    """``WHERE`` clause for every reader of the counters: leaves out a young row
    without any. A row still empty once the report is overdue is kept, so a
    server that gets no traffic reads 0."""
    due = model.bucket_at < datetime.now(UTC) - _REPORT_DUE
    if model is DNSMetricSample:
        return or_(DNSMetricSample.queries_total > 0, due)
    dhcp = DHCPMetricSample
    return or_(
        dhcp.discover > 0,
        dhcp.offer > 0,
        dhcp.request > 0,
        dhcp.ack > 0,
        dhcp.nak > 0,
        dhcp.decline > 0,
        dhcp.release > 0,
        dhcp.inform > 0,
        # Only a counter report writes the loss columns, so one that measured
        # them is in even when every count is 0.
        dhcp.receive_drop.is_not(None),
        dhcp.socket_drop.is_not(None),
        dhcp.queue_evicted.is_not(None),
        due,
    )


async def add_counters(
    db: AsyncSession,
    model: type[DNSMetricSample] | type[DHCPMetricSample],
    *,
    server_id: uuid.UUID,
    bucket_at: datetime,
    counters: dict[str, int | None],
) -> None:
    """Add one counter report to its minute's row, or make the row.

    One statement, not a look and then an insert (#6645). The heartbeat's
    transaction can still be open when the report comes: the look finds no row,
    and the insert waits for that transaction and fails on the primary key. The
    agent takes the 409 for a verdict on its report and throws it away.

    ``None`` is a counter the agent did not measure. It leaves what the row
    has: another report's count, or NULL while nobody has measured the minute.
    """
    report = pg_insert(model).values(server_id=server_id, bucket_at=bucket_at, **counters)
    await db.execute(
        report.on_conflict_do_update(
            index_elements=["server_id", "bucket_at"],
            set_={
                name: func.coalesce(getattr(model, name), 0) + report.excluded[name]
                for name, count in counters.items()
                if count is not None
            },
        )
    )
