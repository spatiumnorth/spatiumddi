"""DNS delegation health: ``dns_delegation_check`` + two platform switches (#4736).

Adds ``dns_delegation_check``, one row per zone holding the latest result of
the scheduled delegation check (status, findings, the parent's and the zone's
own NS sets), and two ``platform_settings`` booleans, both default false: the
switch for the scheduled sweep and the separate opt-in for asking the public
DNS about a public zone.

Revision ID: a4c8e17b92d6
Revises: f3a7c1d94e52
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a4c8e17b92d6"
down_revision: str | None = "f3a7c1d94e52"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "dns_delegation_check",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("zone_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=True),
        sa.Column("parent_name", sa.String(length=255), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "findings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("parent_ns", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("child_ns", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "checked_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["zone_id"], ["dns_zone.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("zone_id", name="uq_dns_delegation_check_zone"),
    )
    op.create_index("ix_dns_delegation_check_status", "dns_delegation_check", ["status"])
    op.add_column(
        "platform_settings",
        sa.Column(
            "dns_delegation_check_enabled",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
    )
    op.add_column(
        "platform_settings",
        sa.Column(
            "dns_delegation_public_lookup_enabled",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_column("platform_settings", "dns_delegation_public_lookup_enabled")
    op.drop_column("platform_settings", "dns_delegation_check_enabled")
    op.drop_index("ix_dns_delegation_check_status", table_name="dns_delegation_check")
    op.drop_table("dns_delegation_check")
