"""Scheduled Certificate Transparency watch (issue #4735).

The on-demand CT lookup (``services/tls_cert/ct_log.py``, #118) answers "what
has been logged for this host?" only when an operator asks. This is the
standing version: the operator names the domains to watch and the issuers they
expect, a beat task looks each domain up on a schedule, remembers what it has
seen, and alerts on a newly logged certificate whose issuer is not expected.

OFF-PREM and default off. Every lookup sends the watched domain name to the CT
search service (crt.sh); that disclosure is documented in ``docs/PRIVACY.md``.

Three tables:

* :class:`CTWatchDomain` — one operator-chosen domain + its schedule + the
  last-run bookkeeping (``baselined_at`` is NULL until the first successful
  lookup, which records history silently).
* :class:`CTWatchCertificate` — one logged certificate per ``(domain, issuer,
  serial)``; stored idempotently so a re-run never duplicates or re-alerts.
* :class:`CTWatchAllowedIssuer` — the issuers the operator expects, matched as
  a case-insensitive substring of the certificate's issuer name.

Only public material (what a CT log already publishes) is stored.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class CTWatchDomain(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "ct_watch_domain"

    # Lower-cased, no trailing dot, no wildcard prefix. Unique.
    domain: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    interval_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, default=24, server_default="24"
    )
    # Set when the operator picked the domain from a zone; SET NULL so
    # deleting the zone leaves the watch (and its history) alone.
    dns_zone_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("dns_zone.id", ondelete="SET NULL"), nullable=True
    )

    next_check_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # NULL until the first successful lookup: that run records the history as
    # a baseline and never alerts on it.
    baselined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )


class CTWatchCertificate(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "ct_watch_certificate"
    __table_args__ = (
        UniqueConstraint(
            "watch_domain_id", "issuer_name", "serial_number", name="uq_ct_watch_cert_identity"
        ),
        Index("ix_ct_watch_certificate_domain_first_seen", "watch_domain_id", "first_seen_at"),
    )

    watch_domain_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ct_watch_domain.id", ondelete="CASCADE"), nullable=False
    )
    # crt.sh's log-entry id — a stable handle back to the public record.
    ct_entry_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    serial_number: Mapped[str] = mapped_column(String(128), nullable=False)
    issuer_name: Mapped[str] = mapped_column(String(1024), nullable=False)
    common_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sans_json: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    logged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    # True for rows recorded by the silent first run.
    baseline: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Set when an alert event was opened for this certificate.
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CTWatchAllowedIssuer(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "ct_watch_allowed_issuer"

    # Case-insensitive substring of the certificate's issuer name, e.g.
    # "Let's Encrypt". Stored as typed (trimmed); unique case-insensitively
    # via the API (and a functional index would add nothing a 409 doesn't).
    pattern: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)
