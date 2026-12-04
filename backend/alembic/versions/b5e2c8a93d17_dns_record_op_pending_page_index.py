"""dns_record_op: partial index serving the pending-ops page (#5317)

``ix_dns_record_op_server_pending`` on ``(server_id, created_at, seq, id)``,
only over ``pending`` rows. ``agent_config.page_pending_ops`` reads a
server's next page as ``server_id = ? AND state = 'pending' ORDER BY
created_at, seq, id LIMIT n``. With only ``ix_dns_record_op_server_created``
to go on, Postgres walked that index and tested ``state`` on each heap row, so
a page first passed every op the server had ever applied that is older than
its first pending one; applied rows are never pruned (#1254). At 2M ops per
server one page cost 22 s. Through this index the page seeks to the server's
first pending op and stops after ``LIMIT`` rows, whatever history the table
holds.

Partial, so it holds only the queue and costs nothing to keep for history.
Built non-concurrently, as ``d8e1b5a26c47`` and ``f27379a82b17`` were:
Alembic runs each revision in a transaction. The build is one sequential scan
that holds writes to the table meanwhile; the index is small because almost
every row is excluded by the predicate.

Revision ID: b5e2c8a93d17
Revises: f4a7d2c81e59
Create Date: 2026-12-04 09:00:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "b5e2c8a93d17"
down_revision = "f4a7d2c81e59"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_dns_record_op_server_pending",
        "dns_record_op",
        ["server_id", "created_at", "seq", "id"],
        postgresql_where=sa.text("state = 'pending'"),
    )


def downgrade() -> None:
    op.drop_index("ix_dns_record_op_server_pending", table_name="dns_record_op")
