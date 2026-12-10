"""dns: per-zone transfer events (#4495).

A BIND9 server logs every zone-transfer request it serves or refuses and
SpatiumDDI collected none of it, so an operator could not see who transferred
a zone or who asked and was refused. One row per ``xfer-out`` / ``security``
log line the agent ships. ``zone_id`` and ``server_id`` are SET NULL so a
deleted zone or server leaves the evidence behind, attributed by name.

Revision ID: a6d2e8f1b573
Revises: f3a7c1d94e52
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import INET, UUID

revision: str = "a6d2e8f1b573"
down_revision: str | None = "f3a7c1d94e52"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "dns_zone_transfer_event",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("server_id", UUID(as_uuid=True), nullable=True),
        sa.Column("server_name", sa.String(length=255), nullable=True),
        sa.Column("zone_id", UUID(as_uuid=True), nullable=True),
        sa.Column("zone_name", sa.String(length=255), nullable=False),
        sa.Column("view", sa.String(length=255), nullable=True),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("client_ip", INET(), nullable=True),
        sa.Column("client_port", sa.Integer(), nullable=True),
        sa.Column("transfer_type", sa.String(length=8), nullable=True),
        sa.Column("result", sa.String(length=12), nullable=False),
        sa.Column("tsig_key", sa.String(length=255), nullable=True),
        sa.Column("serial", sa.BigInteger(), nullable=True),
        sa.Column("bytes_sent", sa.BigInteger(), nullable=True),
        sa.Column("raw", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.ForeignKeyConstraint(["server_id"], ["dns_server.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["zone_id"], ["dns_zone.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_dns_zone_transfer_zone_ts", "dns_zone_transfer_event", ["zone_id", "ts"]
    )
    op.create_index(
        "ix_dns_zone_transfer_result_ts", "dns_zone_transfer_event", ["result", "ts"]
    )
    op.create_index("ix_dns_zone_transfer_ts", "dns_zone_transfer_event", ["ts"])
    op.create_index("ix_dns_zone_transfer_server_id", "dns_zone_transfer_event", ["server_id"])


def downgrade() -> None:
    op.drop_index("ix_dns_zone_transfer_server_id", table_name="dns_zone_transfer_event")
    op.drop_index("ix_dns_zone_transfer_ts", table_name="dns_zone_transfer_event")
    op.drop_index("ix_dns_zone_transfer_result_ts", table_name="dns_zone_transfer_event")
    op.drop_index("ix_dns_zone_transfer_zone_ts", table_name="dns_zone_transfer_event")
    op.drop_table("dns_zone_transfer_event")
