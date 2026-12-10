"""internal_error_occurrence: keep each occurrence of a captured error (#5067).

``internal_error`` holds one row per fingerprint with an ``occurrence_count``
and a ``last_seen_at``; the individual times between the first and the last
were never stored. This adds the child table the capture path now appends to
(newest N per error, trimmed in the capture transaction). Existing rows get no
backfill: the times in between were never recorded, and their count stays.

Revision ID: a5c1e7d92b46
Revises: f3a7c1d94e52
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision: str = "a5c1e7d92b46"
down_revision: str | None = "f3a7c1d94e52"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "internal_error_occurrence",
        sa.Column(
            "id",
            UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("error_id", UUID(as_uuid=True), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("request_id", sa.String(64), nullable=True),
        sa.Column("route_or_task", sa.String(255), nullable=True),
        sa.ForeignKeyConstraint(["error_id"], ["internal_error.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_internal_error_occurrence_error_time",
        "internal_error_occurrence",
        ["error_id", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_internal_error_occurrence_error_time", table_name="internal_error_occurrence"
    )
    op.drop_table("internal_error_occurrence")
