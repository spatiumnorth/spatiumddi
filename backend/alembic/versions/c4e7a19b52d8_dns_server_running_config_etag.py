"""dns_server.running_config_etag (#7660)

The bundle a DNS agent says it runs. NULL: its agent does not report it, and
under views a record op is marked applied at render time, as before. No
backfill: every server starts NULL until its agent's next heartbeat, and ops
queued before the upgrade are handled by the next render.

Revision ID: c4e7a19b52d8
Revises: f2a6d8c04b97
Create Date: 2027-01-02 12:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c4e7a19b52d8"
down_revision = "f2a6d8c04b97"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("dns_server", sa.Column("running_config_etag", sa.String(128), nullable=True))


def downgrade() -> None:
    op.execute("ALTER TABLE dns_server DROP COLUMN IF EXISTS running_config_etag")
