"""subnet: record a discovery sweep that did not finish (#6268)

Revision ID: b7d2f4a91c36
Revises: 7c4031f46ffc
Create Date: 2026-12-23

``subnet.last_discovery_at`` is when a sweep last finished. These two columns
describe the latest sweep while it has not: running, or why it was stopped.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "b7d2f4a91c36"
down_revision = "7c4031f46ffc"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "subnet",
        sa.Column("discovery_unfinished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("subnet", sa.Column("discovery_unfinished_reason", sa.String(32), nullable=True))


def downgrade() -> None:
    op.drop_column("subnet", "discovery_unfinished_reason")
    op.drop_column("subnet", "discovery_unfinished_at")
