"""DNS query-log sampling at the agent, with exact counters (#4730).

* ``dns_server_options.query_log_sample_rate`` — keep one query in N
  (default 1, every query: an existing group behaves exactly as before).
* ``dns_query_log_entry.sample_rate`` / ``.sample_weight`` — what the agent
  sampled at and how many queries the row stands for. Both default to 1, so
  every existing row reads as an unsampled, exact row.
* ``dns_query_log_counter`` — the exact per-minute counters the agent ships
  beside a sampled log (total, qtype, rcode, client, name).

Revision ID: a4e7c91d3b58
Revises: d4a7c2e9f1b3
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a4e7c91d3b58"
down_revision: str | None = "d4a7c2e9f1b3"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column(
        "dns_server_options",
        sa.Column("query_log_sample_rate", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "dns_query_log_entry",
        sa.Column("sample_rate", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "dns_query_log_entry",
        sa.Column("sample_weight", sa.Integer(), nullable=False, server_default="1"),
    )
    op.create_table(
        "dns_query_log_counter",
        sa.Column(
            "server_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("dns_server.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("bucket_at", sa.DateTime(timezone=True), primary_key=True),
        sa.Column("dimension", sa.String(length=16), primary_key=True),
        sa.Column("key", sa.String(length=512), primary_key=True),
        sa.Column("count", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.create_index("ix_dns_query_log_counter_bucket", "dns_query_log_counter", ["bucket_at"])


def downgrade() -> None:
    op.drop_index("ix_dns_query_log_counter_bucket", table_name="dns_query_log_counter")
    op.drop_table("dns_query_log_counter")
    op.drop_column("dns_query_log_entry", "sample_weight")
    op.drop_column("dns_query_log_entry", "sample_rate")
    op.drop_column("dns_server_options", "query_log_sample_rate")
