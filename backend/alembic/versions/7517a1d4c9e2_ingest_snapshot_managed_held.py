"""DNS ingest snapshot: what each server was seen to hold of our records (#7517)

Nullable with no default on purpose: NULL means the row predates the column, so
the first report after an upgrade deletes nothing from a server.

Revision ID: 7517a1d4c9e2
Revises: c3a8f5d1b649
Create Date: 2026-12-31
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "7517a1d4c9e2"
down_revision = "c3a8f5d1b649"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dns_ingest_snapshot",
        sa.Column("managed_held", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("dns_ingest_snapshot", "managed_held")
