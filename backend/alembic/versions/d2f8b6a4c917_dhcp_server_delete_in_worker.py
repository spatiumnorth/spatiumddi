"""Mark a DHCP server that a worker is taking out (#6977)

Deleting a DHCP server set ``server_id`` to NULL in every line of its activity
log, and deleted its leases, inside the HTTP request and under the audit-chain
lock. Now the request marks the row and a worker does the rest, as for a DNS
server since #4173 (``c4e7a1d93b52``).

* ``removing_at``: when the delete was asked for. NULL = not being removed.
* ``removing_name`` and ``removing_group_id``: what the server was called and
  which group it served. A marked row gives both up at once, so its agent, or
  its replacement, can register under that name while the worker is busy.
  ``removing_group_id`` has no foreign key: the group may be deleted meanwhile.
* ``uq_dhcp_server_name`` and ``ix_dhcp_server_agent_id`` stay unique, for the
  servers that are not being removed. A partial index is no key of the table.
  An UPDATE of a key waits for every transaction that inserts a row pointing at
  the server, so the mark, which holds the audit-chain lock, would wait for the
  lease reports of that server that are under way.

Code from before this revision neither reads nor writes the new columns, and
finds the same names and agents unique. The table has one row for each DHCP
server, so neither the columns nor the indexes keep anybody waiting.

Revision ID: d2f8b6a4c917
Revises: b4e1c7a92d35
Create Date: 2026-12-29 08:00:00.000000
"""

from __future__ import annotations

from alembic import op

revision = "d2f8b6a4c917"
down_revision = "b4e1c7a92d35"
branch_labels = None
depends_on = None

_COLUMNS = (
    ("removing_at", "timestamptz"),
    ("removing_name", "varchar(255)"),
    ("removing_group_id", "uuid"),
)


def upgrade() -> None:
    for name, kind in _COLUMNS:
        op.execute(f"ALTER TABLE dhcp_server ADD COLUMN IF NOT EXISTS {name} {kind}")
    op.execute("ALTER TABLE dhcp_server DROP CONSTRAINT IF EXISTS uq_dhcp_server_name")
    op.execute("DROP INDEX IF EXISTS uq_dhcp_server_name, ix_dhcp_server_agent_id")
    op.execute(
        "CREATE UNIQUE INDEX uq_dhcp_server_name ON dhcp_server (name) WHERE removing_at IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX ix_dhcp_server_agent_id ON dhcp_server (agent_id) "
        "WHERE removing_at IS NULL"
    )


def downgrade() -> None:
    # A server whose removal is not over stays as what it is by then, one with no
    # group and no agent, under a name of its own. Deleting it again removes it.
    op.execute("DROP INDEX uq_dhcp_server_name, ix_dhcp_server_agent_id")
    op.execute("ALTER TABLE dhcp_server ADD CONSTRAINT uq_dhcp_server_name UNIQUE (name)")
    op.execute("CREATE UNIQUE INDEX ix_dhcp_server_agent_id ON dhcp_server (agent_id)")
    for name, _kind in reversed(_COLUMNS):
        op.drop_column("dhcp_server", name)
