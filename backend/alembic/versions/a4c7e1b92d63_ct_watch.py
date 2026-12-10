"""Scheduled Certificate Transparency watch tables (#4735).

Three tables: ``ct_watch_domain`` (operator-chosen domains + schedule),
``ct_watch_certificate`` (logged certificates, unique per domain / issuer /
serial so a re-run is idempotent) and ``ct_watch_allowed_issuer``.

Revision ID: a4c7e1b92d63
Revises: f3a7c1d94e52
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a4c7e1b92d63"
down_revision: str | None = "f3a7c1d94e52"
branch_labels: tuple[str, ...] | None = None
depends_on: tuple[str, ...] | None = None


def _ts() -> list[sa.Column]:
    return [
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column(
            "modified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    ]


def upgrade() -> None:
    op.create_table(
        "ct_watch_domain",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("interval_hours", sa.Integer(), server_default=sa.text("24"), nullable=False),
        sa.Column("dns_zone_id", sa.UUID(), nullable=True),
        sa.Column("next_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baselined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "consecutive_failures", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        *_ts(),
        sa.ForeignKeyConstraint(["dns_zone_id"], ["dns_zone.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("domain"),
    )
    op.create_index("ix_ct_watch_domain_next_check_at", "ct_watch_domain", ["next_check_at"])
    op.create_table(
        "ct_watch_certificate",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("watch_domain_id", sa.UUID(), nullable=False),
        sa.Column("ct_entry_id", sa.BigInteger(), nullable=True),
        sa.Column("serial_number", sa.String(length=128), nullable=False),
        sa.Column("issuer_name", sa.String(length=1024), nullable=False),
        sa.Column("common_name", sa.String(length=255), nullable=True),
        sa.Column(
            "sans_json",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("logged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("baseline", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("alerted_at", sa.DateTime(timezone=True), nullable=True),
        *_ts(),
        sa.ForeignKeyConstraint(["watch_domain_id"], ["ct_watch_domain.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "watch_domain_id", "issuer_name", "serial_number", name="uq_ct_watch_cert_identity"
        ),
    )
    op.create_index(
        "ix_ct_watch_certificate_domain_first_seen",
        "ct_watch_certificate",
        ["watch_domain_id", "first_seen_at"],
    )
    op.create_table(
        "ct_watch_allowed_issuer",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("pattern", sa.String(length=255), nullable=False),
        sa.Column("note", sa.String(length=255), nullable=True),
        *_ts(),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("pattern"),
    )


def downgrade() -> None:
    op.drop_table("ct_watch_allowed_issuer")
    op.drop_index("ix_ct_watch_certificate_domain_first_seen", table_name="ct_watch_certificate")
    op.drop_table("ct_watch_certificate")
    op.drop_index("ix_ct_watch_domain_next_check_at", table_name="ct_watch_domain")
    op.drop_table("ct_watch_domain")
