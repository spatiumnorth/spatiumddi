"""Query-log counters outlive their DNS server (#6065).

Removing a server keeps its log rows and clears their ``server_id``. The exact
counters of a sampled log were ON DELETE CASCADE and went with the server, so
past totals dropped. They now keep the removed server's id, with no foreign
key, and age out with the query log.

Revision ID: c8d3f5a7e219
Revises: a4e7c91d3b58
"""

from __future__ import annotations

from alembic import op

revision: str = "c8d3f5a7e219"
down_revision: str | None = "a4e7c91d3b58"
branch_labels: str | None = None
depends_on: str | None = None

_FK = "dns_query_log_counter_server_id_fkey"


def upgrade() -> None:
    op.drop_constraint(_FK, "dns_query_log_counter", type_="foreignkey")


def downgrade() -> None:
    op.execute(
        "DELETE FROM dns_query_log_counter " "WHERE server_id NOT IN (SELECT id FROM dns_server)"
    )
    op.create_foreign_key(
        _FK, "dns_query_log_counter", "dns_server", ["server_id"], ["id"], ondelete="CASCADE"
    )
