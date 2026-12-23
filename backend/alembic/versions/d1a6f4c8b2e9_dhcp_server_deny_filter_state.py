"""dhcp_server.deny_filter_state (#6180)

What the last MAC block sync saw on a Windows DHCP server's Deny filter list:
the entries SpatiumDDI did not add, whether the list is enforced, and a read
error if there was one. NULL means the list has never been read.

Revision ID: d1a6f4c8b2e9
Revises: c4f8a1d96b37
Create Date: 2026-12-22
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "d1a6f4c8b2e9"
down_revision = "c4f8a1d96b37"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dhcp_server",
        sa.Column("deny_filter_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("dhcp_server", "deny_filter_state")
