"""dhcp_server.deny_filter_state and deny_legacy_blocks (#6180)

``deny_filter_state`` is what the last MAC block sync saw on a Windows DHCP
server's Deny filter list: the entries SpatiumDDI did not add, whether the
list is enforced, and a read error if there was one. NULL means the list has
never been read.

``deny_legacy_blocks`` is filled here, for each Windows server, with the MAC
blocks of its group: releases before 1.1.2 wrote their Deny entries without a
marker, with the block's description, or its reason when that was empty. The
first sync after the upgrade recognises those entries by that exact text.
Disabled and expired blocks count too: they have a row, and their entry was
never removed.

Revision ID: d1a6f4c8b2e9
Revises: b7d4e1a93c52
Create Date: 2026-12-22
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "d1a6f4c8b2e9"
# 1.1.2 has this one right after 1.1.1's last migration: keep it here (#7423).
down_revision = "b7d4e1a93c52"
branch_labels = None
depends_on = None


SNAPSHOT_LEGACY_BLOCKS = """
UPDATE dhcp_server AS s SET deny_legacy_blocks = b.blocks
FROM (
    SELECT group_id, jsonb_agg(jsonb_build_object(
        'mac', mac_address::text,
        'text', coalesce(nullif(description, ''), nullif(reason, ''), 'other')
    )) AS blocks
    FROM dhcp_mac_block
    GROUP BY group_id
) AS b
WHERE s.server_group_id = b.group_id AND s.driver = 'windows_dhcp'
"""


def upgrade() -> None:
    op.add_column(
        "dhcp_server",
        sa.Column("deny_filter_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "dhcp_server",
        sa.Column("deny_legacy_blocks", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.execute(SNAPSHOT_LEGACY_BLOCKS)


def downgrade() -> None:
    op.drop_column("dhcp_server", "deny_legacy_blocks")
    op.drop_column("dhcp_server", "deny_filter_state")
