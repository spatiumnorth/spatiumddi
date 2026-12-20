"""LoRaWAN registry — gateways, NetID and DevAddr blocks (#4747, part of #543)

Adds the ``network.lorawan`` feature module's three tables:

* ``lorawan_netid`` — an operator-assigned 24-bit NetID. ``netid_type``
  is a denormalized, CHECK-enforced copy of the value's own top 3 bits
  (same convention as ``bacnet_device.subnet_id``), so every reader can
  filter on Type without re-deriving it.
* ``lorawan_devaddr_block`` — a DevAddr sub-range carved out of one
  NetID, ``ON DELETE CASCADE`` from its NetID like an IPAM subnet from
  its block. Overlap-with-siblings and outside-prefix validation is
  conformity-check + API-layer territory (it needs the NetID's own
  Type, which a table-local ``CHECK`` cannot look up).
* ``lorawan_gateway`` — one gateway, keyed on its ``UNIQUE`` EUI-64,
  optionally anchored to an IPAM address (nullable, ``ON DELETE SET
  NULL``: the ``lorawan_gateway_no_address`` conformity check needs an
  unanchored gateway to be a representable, visible state).

Per CLAUDE.md non-negotiable #14 (#1069), this does NOT seed a
module-settings row — ``network.lorawan`` ships default-off via the
catalog's ``default_enabled=False``, and a seeded row here would make
that dead code on every fresh install (see
migration ``a9f2c71e34b8``).

No device rows (DevEUI/JoinEUI/activation) in this phase — the issue
defers that pending a scale review. No root or session keys are ever
stored; see ``app.models.lorawan`` for the full specification citation.

Revision ID: b3f7a2c9e615
Revises: a4c8e17b92d6, a5c9e2b71d36
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "b3f7a2c9e615"
down_revision: str | tuple[str, ...] | None = ("a4c8e17b92d6", "a5c9e2b71d36")
branch_labels: str | None = None
depends_on: str | None = None

_DEFAULT_PORT = 1700


def upgrade() -> None:
    op.create_table(
        "lorawan_netid",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("netid_value", sa.Integer(), nullable=False),
        sa.Column("netid_type", sa.Integer(), nullable=False),
        sa.Column("is_public", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("name", sa.String(length=255), nullable=False, server_default=sa.text("''")),
        sa.Column("notes", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("tags", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column(
            "custom_fields",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("netid_value", name="uq_lorawan_netid_value"),
        sa.CheckConstraint(
            "netid_value >= 0 AND netid_value <= 16777215", name="ck_lorawan_netid_value_range"
        ),
        sa.CheckConstraint(
            "netid_type >= 0 AND netid_type <= 7", name="ck_lorawan_netid_type_range"
        ),
        sa.CheckConstraint(
            "netid_type = (netid_value >> 21) & 7", name="ck_lorawan_netid_type_matches_value"
        ),
    )
    op.create_index("ix_lorawan_netid_type", "lorawan_netid", ["netid_type"])

    op.create_table(
        "lorawan_devaddr_block",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("netid_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("start_devaddr", sa.BigInteger(), nullable=False),
        sa.Column("end_devaddr", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False, server_default=sa.text("''")),
        sa.Column("notes", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("tags", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column(
            "custom_fields",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.ForeignKeyConstraint(["netid_id"], ["lorawan_netid.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "start_devaddr >= 0 AND start_devaddr <= 4294967295",
            name="ck_lorawan_block_start_range",
        ),
        sa.CheckConstraint(
            "end_devaddr >= 0 AND end_devaddr <= 4294967295", name="ck_lorawan_block_end_range"
        ),
        sa.CheckConstraint(
            "end_devaddr >= start_devaddr", name="ck_lorawan_block_end_after_start"
        ),
    )
    op.create_index("ix_lorawan_block_netid_id", "lorawan_devaddr_block", ["netid_id"])
    op.create_index(
        "ix_lorawan_block_start", "lorawan_devaddr_block", ["netid_id", "start_devaddr"]
    )

    op.create_table(
        "lorawan_gateway",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("ip_address_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("subnet_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("gateway_eui", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False, server_default=sa.text("''")),
        sa.Column("vendor", sa.String(length=255), nullable=False, server_default=sa.text("''")),
        sa.Column(
            "model_name", sa.String(length=255), nullable=False, server_default=sa.text("''")
        ),
        sa.Column(
            "location", sa.String(length=255), nullable=False, server_default=sa.text("''")
        ),
        sa.Column("channel_plan", sa.String(length=16), nullable=True),
        sa.Column(
            "port", sa.Integer(), nullable=False, server_default=sa.text(str(_DEFAULT_PORT))
        ),
        sa.Column(
            "seen_via", sa.String(length=16), nullable=False, server_default=sa.text("'manual'")
        ),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("tags", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column(
            "custom_fields",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.ForeignKeyConstraint(["ip_address_id"], ["ip_address.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["subnet_id"], ["subnet.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("gateway_eui", name="uq_lorawan_gateway_eui"),
        sa.CheckConstraint("octet_length(gateway_eui) = 16", name="ck_lorawan_gateway_eui_length"),
        sa.CheckConstraint("port >= 1 AND port <= 65535", name="ck_lorawan_gateway_port"),
    )
    op.create_index("ix_lorawan_gateway_ip_address_id", "lorawan_gateway", ["ip_address_id"])


def downgrade() -> None:
    op.drop_index("ix_lorawan_gateway_ip_address_id", table_name="lorawan_gateway")
    op.drop_table("lorawan_gateway")

    op.drop_index("ix_lorawan_block_start", table_name="lorawan_devaddr_block")
    op.drop_index("ix_lorawan_block_netid_id", table_name="lorawan_devaddr_block")
    op.drop_table("lorawan_devaddr_block")

    op.drop_index("ix_lorawan_netid_type", table_name="lorawan_netid")
    op.drop_table("lorawan_netid")
