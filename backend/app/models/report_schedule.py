"""Scheduled report delivery by email (issue #4494).

A ``ReportSchedule`` names one report (``report_kind``), a weekly or
monthly cadence in UTC, the recipients, and the SMTP forwarding target
that carries the mail. A beat sweep claims each due row atomically
(``next_run_at`` is advanced in the same ``UPDATE`` that wins the claim),
renders the report with the owner's permissions as of that moment, and
mails it.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ReportSchedule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "report_schedule"
    __table_args__ = (
        UniqueConstraint("name", name="uq_report_schedule_name"),
        Index("ix_report_schedule_due", "enabled", "next_run_at"),
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # One of ``app.services.report_schedules.REPORT_KINDS``.
    report_kind: Mapped[str] = mapped_column(String(48), nullable=False)
    # ``csv`` (attachment + inline table) | ``inline`` (inline table only).
    format: Mapped[str] = mapped_column(
        String(16), nullable=False, default="csv", server_default="csv"
    )
    # ``weekly`` | ``monthly``.
    cadence: Mapped[str] = mapped_column(String(16), nullable=False)
    # 0 = Monday .. 6 = Sunday; weekly only.
    day_of_week: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # 1..28 (capped so every month has the day); monthly only.
    day_of_month: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hour_utc: Mapped[int] = mapped_column(Integer, nullable=False, default=8, server_default="8")
    recipients: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    # The SMTP ``audit_forward_target`` whose host / credentials / sender
    # carry the mail. SET NULL on delete: the schedule then fails with a
    # clear status instead of vanishing.
    smtp_target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("audit_forward_target.id", ondelete="SET NULL"),
        nullable=True,
    )
    # Reports render with this user's permissions at run time.
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # ``ok`` | ``failed`` | ``denied``; NULL = never ran.
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
