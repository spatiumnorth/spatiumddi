"""Which metric-sample rows stand for a minute of counters (#6213).

A heartbeat writes a minute's row for the agent's memory (#4193) before the
counter report for that minute arrives, with the counters still at their 0
defaults. Read as a sample, it says the server answered nothing for a minute.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, or_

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
