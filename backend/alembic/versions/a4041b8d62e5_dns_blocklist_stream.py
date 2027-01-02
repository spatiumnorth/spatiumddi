"""Rendered block lists are stored once, and agents can fetch them apart (#4041)

``dns_blocklist_render`` holds the entries of one response-policy zone as a
bundle carries them, keyed on a hash of everything the render read, so a
bundle re-rendered for a record change reads no block list. It is a cache: a
missing row is built again.

``dns_server.agent_reads_blocklist_stream`` is what the server's agent said
last (``blocklist-stream`` in ``X-Spatium-Agent-Features``). Its bundle then
names each zone's entries by their SHA-256 instead of carrying them.
``dns_agent_bundle.blocklist_stream`` says which of the two shapes a stored
bundle is, and ``blocklist_keys`` which renders it points at.

Only new columns with a constant or no default, and a new table: nothing is
rewritten.

Revision ID: a4041b8d62e5
Revises: c4e7a19b52d8
Create Date: 2027-01-02 09:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "a4041b8d62e5"
down_revision: str | None = "c4e7a19b52d8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dns_blocklist_render",
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("present", sa.Boolean(), nullable=False),
        sa.Column("exceptions", postgresql.JSONB(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=True),
        sa.Column("rpz_sha256", sa.String(128), nullable=True),
        sa.Column("wire_gz", sa.LargeBinary(), nullable=True),
        sa.Column("canon_gz", sa.LargeBinary(), nullable=True),
        sa.Column(
            "built_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("key"),
    )
    op.add_column(
        "dns_server",
        sa.Column(
            "agent_reads_blocklist_stream",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        "dns_agent_bundle",
        sa.Column("blocklist_stream", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "dns_agent_bundle",
        sa.Column("blocklist_keys", postgresql.ARRAY(sa.String(64)), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("dns_agent_bundle", "blocklist_keys")
    op.drop_column("dns_agent_bundle", "blocklist_stream")
    op.drop_column("dns_server", "agent_reads_blocklist_stream")
    op.drop_table("dns_blocklist_render")
