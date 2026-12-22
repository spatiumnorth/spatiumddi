"""DNS server options: trust-anchor telemetry, off unless opted in (#5976)

Adds ``dns_server_options.trust_anchor_telemetry``, NOT NULL with a server
default of false, so every existing group is off after the upgrade. BIND's own
default is on; the BIND9 agent now renders ``trust-anchor-telemetry no`` unless
the group turns this on.

Revision ID: c4f8a1d96b37
Revises: b7d4e1a93c52
Create Date: 2026-12-21 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c4f8a1d96b37"
down_revision = "b7d4e1a93c52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dns_server_options",
        sa.Column(
            "trust_anchor_telemetry",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )


def downgrade() -> None:
    op.drop_column("dns_server_options", "trust_anchor_telemetry")
