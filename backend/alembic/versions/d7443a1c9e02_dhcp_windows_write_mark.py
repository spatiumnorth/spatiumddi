"""Count the write-throughs to each Windows DHCP server (#7443)

A lease pull drops what it read from a server that SpatiumDDI wrote to
meanwhile. The counter is how it sees a write that began and ended within the
read; see ``app.services.dhcp.windows_write_mark``.

Revision ID: d7443a1c9e02
Revises: a7c3e9f1b624
Create Date: 2026-12-31 12:00:00.000000
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "d7443a1c9e02"
down_revision = "a7c3e9f1b624"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dhcp_windows_write_mark",
        sa.Column("server_id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("writes", sa.BigInteger(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("dhcp_windows_write_mark")
