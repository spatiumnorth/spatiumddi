"""audit_forward_target: the last delivery result (#6036)

Adds ``last_success_at``, ``last_failure_at``, ``failing_since`` and
``last_error``. All nullable with no backfill: NULL means nothing has been
reported, not that the target works.

Revision ID: e3a7c5d91f24
Revises: b7d4e1a93c52
Create Date: 2026-12-21 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "e3a7c5d91f24"
down_revision: str | None = "b7d4e1a93c52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "audit_forward_target",
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "audit_forward_target",
        sa.Column("last_failure_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "audit_forward_target",
        sa.Column("failing_since", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("audit_forward_target", sa.Column("last_error", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("audit_forward_target", "last_error")
    op.drop_column("audit_forward_target", "failing_since")
    op.drop_column("audit_forward_target", "last_failure_at")
    op.drop_column("audit_forward_target", "last_success_at")
