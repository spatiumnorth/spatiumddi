"""DNS content filtering: cached services catalog + per-list selections (#3298).

Two tables. ``dns_content_filter_catalog`` is the single-row cache of the
per-service catalog fetched at runtime from AdGuard's HostlistsRegistry
(opt-in, default off; ``enabled`` is the operator's switch for the fetch).
``dns_content_filter_selection`` records which services an operator picked
for which blocklist; the entries they materialise are ordinary
``dns_blocklist_entry`` rows with ``source = 'service'``, so no column
changes. The ``dns.content_filtering`` module ships off from the in-code catalog
and is deliberately not seeded here: a stored module row means an operator
changed it.

Revision ID: b7e4d2a91c58
Revises: f3a7c1d94e52
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "b7e4d2a91c58"
down_revision: str | None = "f3a7c1d94e52"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "dns_content_filter_catalog",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("services", postgresql.JSONB(), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=20), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
    )
    op.create_table(
        "dns_content_filter_selection",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "list_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("dns_blocklist.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("service_id", sa.String(length=100), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.UniqueConstraint("list_id", "service_id", name="uq_dns_content_filter_selection"),
    )
    op.create_index(
        "ix_dns_content_filter_selection_list_id", "dns_content_filter_selection", ["list_id"]
    )


def downgrade() -> None:
    op.drop_index(
        "ix_dns_content_filter_selection_list_id", table_name="dns_content_filter_selection"
    )
    op.drop_table("dns_content_filter_selection")
    op.drop_table("dns_content_filter_catalog")
