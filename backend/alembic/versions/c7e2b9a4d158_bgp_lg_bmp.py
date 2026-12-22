"""BGP Looking Glass: BMP ingest (#4625)

Revision ID: c7e2b9a4d158
Revises: a6d2e8f1b573
Create Date: 2026-12-21 12:00:00.000000

Adds ``bgp_lg_bmp_router`` (the routers a collector accepts a BMP session
from) and the columns that keep what BMP delivers apart from the collector's
own peering sessions: ``bgp_lg_peer.source`` / ``bmp_router_id`` /
``bmp_peer_type`` / ``peer_distinguisher`` / ``peer_bgp_id`` /
``last_down_reason`` and ``bgp_lg_route.rib_view`` / ``path_id``.

The two uniqueness rules become partial unique indexes: the old rule for
``bgp`` rows, unchanged, and one of their own for BMP rows.

Downgrade deletes the BMP rows first (they have no meaning without these
columns, and would break the old uniqueness rules).
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c7e2b9a4d158"
down_revision: Union[str, None] = "a6d2e8f1b573"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "bgp_lg_bmp_router",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column(
            "collector_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("looking_glass_collector.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_address", postgresql.INET(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "views",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[\"post_policy\", \"loc_rib\"]'::jsonb"),
        ),
        sa.Column("max_routes", sa.Integer(), nullable=False, server_default=sa.text("500000")),
        sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("state", sa.String(16), nullable=False, server_default=sa.text("'never'")),
        sa.Column("sys_name", sa.String(255), nullable=True),
        sa.Column("sys_descr", sa.Text(), nullable=True),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("disconnected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("route_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("stats", postgresql.JSONB(), nullable=True),
        sa.UniqueConstraint("collector_id", "source_address", name="uq_bgp_lg_bmp_router_addr"),
    )

    op.add_column(
        "bgp_lg_peer",
        sa.Column("source", sa.String(8), nullable=False, server_default=sa.text("'bgp'")),
    )
    op.add_column(
        "bgp_lg_peer",
        sa.Column(
            "bmp_router_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("bgp_lg_bmp_router.id", ondelete="CASCADE"),
            nullable=True,
        ),
    )
    op.add_column("bgp_lg_peer", sa.Column("bmp_peer_type", sa.Integer(), nullable=True))
    op.add_column(
        "bgp_lg_peer",
        sa.Column("peer_distinguisher", sa.String(64), nullable=False, server_default=sa.text("''")),
    )
    op.add_column("bgp_lg_peer", sa.Column("peer_bgp_id", sa.String(45), nullable=True))
    op.add_column("bgp_lg_peer", sa.Column("last_down_reason", sa.Text(), nullable=True))
    op.create_index("ix_bgp_lg_peer_bmp_router_id", "bgp_lg_peer", ["bmp_router_id"])
    op.drop_constraint("uq_bgp_lg_peer_addr", "bgp_lg_peer", type_="unique")
    op.create_index(
        "uq_bgp_lg_peer_addr",
        "bgp_lg_peer",
        ["collector_id", "peer_address"],
        unique=True,
        postgresql_where=sa.text("source = 'bgp'"),
    )
    op.create_index(
        "uq_bgp_lg_peer_bmp",
        "bgp_lg_peer",
        ["bmp_router_id", "bmp_peer_type", "peer_distinguisher", "peer_address"],
        unique=True,
        postgresql_where=sa.text("source = 'bmp'"),
    )

    op.add_column(
        "bgp_lg_route",
        sa.Column("rib_view", sa.String(16), nullable=False, server_default=sa.text("'bgp'")),
    )
    op.add_column(
        "bgp_lg_route",
        sa.Column("path_id", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
    )
    op.drop_constraint("uq_bgp_lg_route", "bgp_lg_route", type_="unique")
    op.create_index(
        "uq_bgp_lg_route",
        "bgp_lg_route",
        ["peer_id", "prefix", "next_hop", "route_distinguisher"],
        unique=True,
        postgresql_where=sa.text("rib_view = 'bgp'"),
    )
    op.create_index(
        "uq_bgp_lg_route_bmp",
        "bgp_lg_route",
        ["peer_id", "rib_view", "prefix", "route_distinguisher", "path_id"],
        unique=True,
        postgresql_where=sa.text("rib_view <> 'bgp'"),
    )


def downgrade() -> None:
    op.execute("DELETE FROM bgp_lg_peer WHERE source = 'bmp'")

    op.drop_index("uq_bgp_lg_route_bmp", table_name="bgp_lg_route")
    op.drop_index("uq_bgp_lg_route", table_name="bgp_lg_route")
    op.create_unique_constraint(
        "uq_bgp_lg_route",
        "bgp_lg_route",
        ["peer_id", "prefix", "next_hop", "route_distinguisher"],
    )
    op.drop_column("bgp_lg_route", "path_id")
    op.drop_column("bgp_lg_route", "rib_view")

    op.drop_index("uq_bgp_lg_peer_bmp", table_name="bgp_lg_peer")
    op.drop_index("uq_bgp_lg_peer_addr", table_name="bgp_lg_peer")
    op.create_unique_constraint(
        "uq_bgp_lg_peer_addr", "bgp_lg_peer", ["collector_id", "peer_address"]
    )
    op.drop_index("ix_bgp_lg_peer_bmp_router_id", table_name="bgp_lg_peer")
    op.drop_column("bgp_lg_peer", "last_down_reason")
    op.drop_column("bgp_lg_peer", "peer_bgp_id")
    op.drop_column("bgp_lg_peer", "peer_distinguisher")
    op.drop_column("bgp_lg_peer", "bmp_peer_type")
    op.drop_column("bgp_lg_peer", "bmp_router_id")
    op.drop_column("bgp_lg_peer", "source")
    op.drop_table("bgp_lg_bmp_router")
