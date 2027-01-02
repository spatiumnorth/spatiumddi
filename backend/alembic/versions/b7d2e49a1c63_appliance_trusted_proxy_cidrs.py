"""platform_settings.trusted_proxy_cidrs: the appliance's trusted reverse proxy.

The reverse proxy in front of the appliance's frontend nginx (#6129), as a
JSONB list of canonical CIDRs. Empty (the default, and what every existing row
gets) trusts no proxy, which is the behaviour before this column.

Revision ID: b7d2e49a1c63
Revises: c5a1e9d4f730
Create Date: 2026-12-23
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "b7d2e49a1c63"
down_revision = "c5a1e9d4f730"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "platform_settings",
        sa.Column(
            "trusted_proxy_cidrs",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("platform_settings", "trusted_proxy_cidrs")
