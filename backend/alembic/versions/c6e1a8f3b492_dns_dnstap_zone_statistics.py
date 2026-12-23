"""BIND9 dnstap per server group and per-zone statistics (#5974)

Adds ``dns_server_options.dnstap`` (NULL = never set), ``dns_zone.statistics_enabled``
(off), ``dns_server.agent_lacks_dnstap`` (what an agent's image cannot do) and
the ``dns_zone_metric_sample`` time series.

Revision ID: c6e1a8f3b492
Revises: c8d3f5a7e219
Create Date: 2026-12-21 00:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "c6e1a8f3b492"
down_revision = "c8d3f5a7e219"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dns_server_options",
        sa.Column("dnstap", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "dns_zone",
        sa.Column(
            "statistics_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
    )
    op.add_column(
        "dns_server",
        sa.Column(
            "agent_lacks_dnstap", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
    )
    op.create_table(
        "dns_zone_metric_sample",
        sa.Column("server_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("zone_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("bucket_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("queries", sa.BigInteger(), nullable=False),
        sa.Column("noerror", sa.BigInteger(), nullable=False),
        sa.Column("nxdomain", sa.BigInteger(), nullable=False),
        sa.Column("servfail", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(["server_id"], ["dns_server.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["zone_id"], ["dns_zone.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint(
            "server_id", "zone_id", "bucket_at", name="pk_dns_zone_metric_sample"
        ),
    )
    op.create_index(
        "ix_dns_zone_metric_sample_zone_bucket",
        "dns_zone_metric_sample",
        ["zone_id", "bucket_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_dns_zone_metric_sample_zone_bucket", table_name="dns_zone_metric_sample")
    op.drop_table("dns_zone_metric_sample")
    op.drop_column("dns_server", "agent_lacks_dnstap")
    op.drop_column("dns_zone", "statistics_enabled")
    op.drop_column("dns_server_options", "dnstap")
