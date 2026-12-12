"""DNS views: rebinding protection (#4728)

Adds ``dns_view.deny_answer_private`` / ``deny_answer_ranges`` /
``deny_answer_except_from``. Off by default, so every existing view renders
exactly as before.

Revision ID: d5b9c2e7a416
Revises: d4a7c2e9f1b3
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "d5b9c2e7a416"
down_revision = "d4a7c2e9f1b3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dns_view",
        sa.Column("deny_answer_private", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.add_column(
        "dns_view",
        sa.Column("deny_answer_ranges", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "dns_view",
        sa.Column(
            "deny_answer_except_from", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
    )


def downgrade() -> None:
    op.drop_column("dns_view", "deny_answer_except_from")
    op.drop_column("dns_view", "deny_answer_ranges")
    op.drop_column("dns_view", "deny_answer_private")
