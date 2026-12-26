"""Per-server query/activity log entries shipped from agents.

Each row is one parsed log line. Agents tail their daemon's log file
(BIND9 query log, Kea ``kea-dhcp4.log``), batch new lines, and POST
to the control plane every few seconds. The control plane parses
lines into structured columns and stores them here for the Logs UI.

This is **operator triage**, not analytics. We keep a short rolling
window (default 24 h) so the UI stays responsive and the table size
is bounded; longer retention belongs in Loki / a SIEM.

Both tables are ``PARTITION BY RANGE (ts)`` (#2185), so retention is a
partition drop rather than a mass ``DELETE``. ``ts`` is therefore part of the
primary key, and a row can only be stored where a partition covers its
timestamp; ``app.services.logs.partitions`` creates and retires them and
tells ingest what is covered.

``server_id`` is deliberately not a foreign key (#2185). With one, attaching
a partition locks the referenced server table and dropping a retired one takes
``ACCESS EXCLUSIVE`` there, and every connected agent's long poll holds that
table in a transaction most of the time, so neither would get through on a
live install. Deleting a server keeps its entries (#4173) all the same: the
delete detaches them itself (``server_id`` NULL, ``server_name`` stamped)
instead of leaving it to ``ON DELETE SET NULL``, and the retention drop ages
them out as usual.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import INET, MACADDR, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class DNSQueryLogEntry(Base):
    """One parsed BIND9 query log line.

    Example raw line:

        ``client @0x... 192.0.2.5#54321 (example.com): query: example.com IN A +E(0)K (10.0.0.1)``

    We extract the client IP / port, qname, qclass, qtype, and the
    flags string into structured columns; the full original line is
    kept in ``raw`` for cases the parser doesn't fully understand.

    ``rcode`` / ``answer_count`` come from a *second* line — BIND's
    ``responses`` category — stamped onto this row at ingest when the
    operator has opted into response logging (issue #914).
    """

    __tablename__ = "dns_query_log_entry"
    __table_args__ = (
        Index("ix_dns_query_log_server_ts", "server_id", "ts"),
        Index("ix_dns_query_log_ts", "ts"),
        {"postgresql_partition_by": "RANGE (ts)"},
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # No foreign key (#2185), but the same contract as #4173: the row records what
    # a client asked, not anything about the server, so a server delete detaches
    # it (NULL ``server_id``, ``server_name`` stamped) rather than erasing it.
    # NULL ``server_id`` means "the server was deleted", never "unknown server".
    server_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    server_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    client_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    client_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    qname: Mapped[str | None] = mapped_column(String(512), nullable=True)
    qclass: Mapped[str | None] = mapped_column(String(8), nullable=True)
    qtype: Mapped[str | None] = mapped_column(String(16), nullable=True)
    flags: Mapped[str | None] = mapped_column(String(64), nullable=True)
    view: Mapped[str | None] = mapped_column(String(255), nullable=True)
    raw: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # ── What the client actually got back (issue #914) ────────────────
    #
    # BIND's ``queries`` category is request-side by design: it logs the
    # question on arrival and says nothing about the answer. So until
    # #914 the log could prove a query reached the server and could not
    # distinguish the five outcomes an operator is actually triaging —
    # NOERROR, NOERROR-with-no-answers (NODATA), NXDOMAIN, REFUSED,
    # SERVFAIL — which is the difference between "it is not DNS" and
    # "an ACL is rejecting this client".
    #
    # These are filled from BIND's separate ``responses`` category
    # (``responselog yes;``, BIND 9.20+), correlated back onto the query
    # row at ingest. They are NULL whenever that is off or the driver
    # has no equivalent, and **NULL means UNKNOWN, never NOERROR** —
    # rendering an unrecorded outcome as "fine" is the one failure mode
    # this column exists to prevent.
    rcode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: RRs in the answer section. NOERROR with ``answer_count == 0`` is a
    #: NODATA response — the name exists but carries no record of that
    #: type — which is a different fault from NXDOMAIN and reads
    #: identically without this.
    answer_count: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # ── Sampling (#4730) ──────────────────────────────────────────────
    #
    # The agent may ship one query in ``sample_rate`` (the group's
    # ``query_log_sample_rate``). ``sample_weight`` is how many queries this
    # row stands for: ``sample_rate`` for a row the sampler picked, 1 for a row
    # that is always kept (SERVFAIL / REFUSED) and for every row of an
    # unsampled group. Summing it, not counting rows, gives the estimate. The
    # exact figures live in ``dns_query_log_counter``.
    sample_rate: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    sample_weight: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )

    # ── How the server produced the answer (issue #4251) ──────────────
    #
    # ``authoritative`` / ``cache`` / ``forwarded`` / ``recursion`` —
    # filled only when the daemon's own log says so (PowerDNS
    # Authoritative's per-query verdict today). BIND9's ``queries`` /
    # ``responses`` categories carry nothing of the kind, so BIND rows
    # stay NULL until a dnstap pipeline exists (#3580). **NULL means
    # UNKNOWN, never "authoritative"**: nothing is inferred from zone
    # membership or the rcode.
    answer_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: Upstream resolver address for ``forwarded`` / ``recursion``, when the
    #: reporting flavor names one. No flavor populates it yet.
    answer_upstream: Mapped[str | None] = mapped_column(String(64), nullable=True)


class DNSQueryLogCounter(Base):
    """Exact per-minute query counters shipped beside a sampled query log (#4730).

    One row per ``(server, minute, dimension, key)``. ``dimension`` is
    ``total`` (key ``""``), ``qtype``, ``rcode``, ``client`` or ``name``; the
    client and name dimensions carry the heaviest keys of each agent batch plus
    an ``_other`` remainder. Counted by the agent over EVERY query line, sampled
    out or not, so these are the figures that stay correct when the log is a
    1-in-N sample. Rows accumulate (a replayed batch is deduplicated by its
    ``batch_id`` before it gets here) and age out with the query log.

    ``server_id`` has no foreign key: removing a server keeps its log rows, so
    its counters stay too, or past totals would drop (#6065). A counter whose
    server no longer exists is read with the orphaned log rows.
    """

    __tablename__ = "dns_query_log_counter"
    __table_args__ = (Index("ix_dns_query_log_counter_bucket", "bucket_at"),)

    server_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    bucket_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    dimension: Mapped[str] = mapped_column(String(16), primary_key=True)
    key: Mapped[str] = mapped_column(String(512), primary_key=True)
    count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)


class DHCPLogEntry(Base):
    """One parsed Kea ``kea-dhcp4.log`` line.

    Kea's stock log format:

        ``2026-04-25 16:30:01.123 INFO  [kea-dhcp4.leases/12345.139...] DHCP4_LEASE_ALLOC [hwtype=1 aa:bb:cc:dd:ee:ff], cid=[no info], tid=0x12345678: lease 192.0.2.10 has been allocated for 3600 seconds``

    Structured columns capture the most-filterable bits (severity,
    log code, MAC, IP, transaction ID); the full original line stays
    in ``raw``.
    """

    __tablename__ = "dhcp_log_entry"
    __table_args__ = (
        Index("ix_dhcp_log_server_ts", "server_id", "ts"),
        Index("ix_dhcp_log_ts", "ts"),
        {"postgresql_partition_by": "RANGE (ts)"},
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # No foreign key (#2185), but the same contract as #4173: the row records what
    # a client asked, not anything about the server, so a server delete detaches
    # it (NULL ``server_id``, ``server_name`` stamped) rather than erasing it.
    # NULL ``server_id`` means "the server was deleted", never "unknown server".
    server_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    server_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(MACADDR, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(INET, nullable=True)
    transaction_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw: Mapped[str] = mapped_column(Text, nullable=False, default="")


__all__ = ["DNSQueryLogEntry", "DHCPLogEntry"]
