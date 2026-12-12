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

Built CONCURRENTLY, unlike ``d8e1b5a26c47`` / ``f27379a82b17``: this is the
revision an install whose table already holds millions of rows runs (the
report had 14M, 7 GB of heap), and a plain ``CREATE INDEX`` holds writes to
``dns_record_op`` for the whole heap scan while the previous release is still
serving (``env.py``: it runs against every committed revision until the new
pods take over), so every record change, agent ack and dispatch would queue
behind the build. ``CREATE INDEX CONCURRENTLY`` cannot run in a transaction,
hence the autocommit block (the revision's own transaction is committed
first; ``alembic_version`` moves in a new one after it).

A concurrent build that fails part-way (``lock_timeout`` while it waits for
older transactions, which ``env.py``'s guard then retries) leaves an INVALID
index of that name behind. ``IF NOT EXISTS`` would then skip the build and
keep an index no query can use, so an invalid leftover is dropped first and
the retry builds it afresh.

Revision ID: b5e2c8a93d17
Revises: d7a3b9c15e48
Create Date: 2026-12-04 09:00:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "b5e2c8a93d17"
down_revision = "d7a3b9c15e48"
branch_labels = None
depends_on = None

INDEX = "ix_dns_record_op_server_pending"


def _invalid_leftover() -> bool:
    if op.get_context().as_sql:
        return False
    return bool(
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE c.relname = :name AND c.relnamespace = to_regnamespace(current_schema()) "
                "AND NOT i.indisvalid"
            ),
            {"name": INDEX},
        )
        .first()
    )


def upgrade() -> None:
    with op.get_context().autocommit_block():
        if _invalid_leftover():
            op.drop_index(INDEX, table_name="dns_record_op", postgresql_concurrently=True)
        op.create_index(
            INDEX,
            "dns_record_op",
            ["server_id", "created_at", "seq", "id"],
            postgresql_where=sa.text("state = 'pending'"),
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index(
            INDEX, table_name="dns_record_op", postgresql_concurrently=True, if_exists=True
        )
