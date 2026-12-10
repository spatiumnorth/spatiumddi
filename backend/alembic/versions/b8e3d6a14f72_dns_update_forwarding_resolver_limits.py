"""DNS BIND9 allow-update-forwarding, stale-refresh-time and recursion limits (#3570)

Adds ``allow_update_forwarding`` (empty list), ``stale_refresh_time``,
``max_recursion_queries`` and ``max_query_count`` to ``dns_server_options``,
and a nullable ``allow_update_forwarding`` to ``dns_zone``. Every column is a
no-op by default (empty / NULL), so existing groups and zones render a
byte-identical named.conf until an operator opts in.

Revision ID: b8e3d6a14f72
Revises: f3a7c1d94e52
Create Date: 2026-12-10 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "b8e3d6a14f72"
down_revision: str | None = "f3a7c1d94e52"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "dns_server_options",
        sa.Column(
            "allow_update_forwarding",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "dns_server_options", sa.Column("stale_refresh_time", sa.Integer(), nullable=True)
    )
    op.add_column(
        "dns_server_options", sa.Column("max_recursion_queries", sa.Integer(), nullable=True)
    )
    op.add_column("dns_server_options", sa.Column("max_query_count", sa.Integer(), nullable=True))
    op.add_column(
        "dns_zone",
        sa.Column(
            "allow_update_forwarding", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
    )


def downgrade() -> None:
    op.drop_column("dns_zone", "allow_update_forwarding")
    op.drop_column("dns_server_options", "max_query_count")
    op.drop_column("dns_server_options", "max_recursion_queries")
    op.drop_column("dns_server_options", "stale_refresh_time")
    op.drop_column("dns_server_options", "allow_update_forwarding")
