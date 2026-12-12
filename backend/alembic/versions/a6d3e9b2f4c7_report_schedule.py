"""report_schedule: scheduled report delivery by email (#4494)

Creates ``report_schedule``: one row per scheduled report (kind, weekly or
monthly cadence in UTC, recipients, the SMTP forwarding target that carries
the mail, the owner whose permissions the report renders with, and the
last-run outcome). No seed row: no schedule exists until an operator makes
one.

Revision ID: a6d3e9b2f4c7
Revises: d5b2f8a1c3e7
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a6d3e9b2f4c7"
down_revision: str | None = "d5b2f8a1c3e7"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "report_schedule",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("report_kind", sa.String(length=48), nullable=False),
        sa.Column("format", sa.String(length=16), server_default="csv", nullable=False),
        sa.Column("cadence", sa.String(length=16), nullable=False),
        sa.Column("day_of_week", sa.Integer(), nullable=True),
        sa.Column("day_of_month", sa.Integer(), nullable=True),
        sa.Column("hour_utc", sa.Integer(), server_default="8", nullable=False),
        sa.Column(
            "recipients",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("smtp_target_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=16), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["smtp_target_id"], ["audit_forward_target.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["owner_user_id"], ["user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_report_schedule_name"),
    )
    op.create_index("ix_report_schedule_due", "report_schedule", ["enabled", "next_run_at"])


def downgrade() -> None:
    op.drop_index("ix_report_schedule_due", table_name="report_schedule")
    op.drop_table("report_schedule")
