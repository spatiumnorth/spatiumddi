"""Zone-transfer events seen by a DNS server's own log (issue #4495).

A BIND9 server logs every zone-transfer request it serves or refuses
(``xfer-out`` and ``security`` categories). The agent ships those lines on the
same stream as the query log and the control plane stores one row per
``started`` / ``completed`` / ``refused`` / ``failed`` line, so an operator can
see who transferred a zone and who asked and was turned away.

A separate table from ``dns_query_log_entry`` for the reason ``dns_rpz_hit`` is:
the columns differ, and a transfer is a rare, summary-shaped event worth
keeping for weeks where the raw query log is a 24 h triage window.

``zone_id`` is resolved at ingest from the server's group and the zone name
(and the view, when the line names one). It is NULL for a name the control plane
does not hold, which still deserves a row: a refused request for a zone nobody
configured is exactly what a probe looks like.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import INET, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

#: ``started`` carries the TSIG key; ``completed`` carries the byte count and
#: the serial; ``refused`` is a request the server denied; ``failed`` one that
#: began and did not finish.
TRANSFER_RESULTS = ("started", "completed", "refused", "failed")


class DNSZoneTransferEvent(Base):
    """One zone-transfer log line: a request served, refused or failed."""

    __tablename__ = "dns_zone_transfer_event"
    __table_args__ = (
        # The Transfers list on a zone page, newest first.
        Index("ix_dns_zone_transfer_zone_ts", "zone_id", "ts"),
        # The alert evaluators + the retention sweep.
        Index("ix_dns_zone_transfer_result_ts", "result", "ts"),
        Index("ix_dns_zone_transfer_ts", "ts"),
        # The server delete's SET NULL looks rows up by server.
        Index("ix_dns_zone_transfer_server_id", "server_id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # SET NULL: a transfer is evidence about a client, not the server, so it
    # outlives the server's deletion; ``server_name`` keeps it attributable.
    server_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("dns_server.id", ondelete="SET NULL"), nullable=True
    )
    server_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    zone_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("dns_zone.id", ondelete="SET NULL"), nullable=True
    )
    # As named logged it, normalised to a trailing dot, lower case.
    zone_name: Mapped[str] = mapped_column(String(255), nullable=False)
    view: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    client_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    client_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # AXFR | IXFR; null when the line does not say (a "failed" line).
    transfer_type: Mapped[str | None] = mapped_column(String(8), nullable=True)
    result: Mapped[str] = mapped_column(String(12), nullable=False)
    # TSIG key the client signed the request with, when it did.
    tsig_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    serial: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    bytes_sent: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    raw: Mapped[str] = mapped_column(Text, nullable=False, default="")
