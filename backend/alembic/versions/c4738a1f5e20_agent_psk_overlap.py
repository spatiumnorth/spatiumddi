"""Agent pre-shared key overlap (#4738).

``agent_psk_overlap`` holds, while an operator's overlap is open, the digest
of the previous agent key; ``agent_key_id`` on the three agent server tables
holds the fingerprint each agent last reported.

Revision ID: c4738a1f5e20
Revises: a6d2e8f1b573
Create Date: 2026-12-21
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "c4738a1f5e20"
down_revision = "a6d2e8f1b573"
branch_labels = None
depends_on = None

_AGENT_TABLES = ("dns_server", "dhcp_server", "looking_glass_collector")


def upgrade() -> None:
    op.create_table(
        "agent_psk_overlap",
        sa.Column("kind", sa.String(length=8), primary_key=True),
        sa.Column("previous_key_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_key_id", sa.String(length=16), nullable=False),
        sa.Column("new_key_id", sa.String(length=16), nullable=True),
        sa.Column(
            "opened_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("opened_by", sa.String(length=255), nullable=False),
    )
    for table in _AGENT_TABLES:
        op.add_column(table, sa.Column("agent_key_id", sa.String(length=16), nullable=True))


def downgrade() -> None:
    for table in _AGENT_TABLES:
        op.drop_column(table, "agent_key_id")
    op.drop_table("agent_psk_overlap")
