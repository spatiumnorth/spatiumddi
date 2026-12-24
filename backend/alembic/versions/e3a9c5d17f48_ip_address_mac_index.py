"""Index ``ip_address.mac_address`` (#6411)

Every device sighting looks a MAC up (``classify_mac``, the presence, WoL and
fingerprint paths), and the only index on the column was the trigram one for
search, so each lookup read the whole table.

Partial (``IS NOT NULL``): every lookup is an equality, ``IN`` or a join, none
of which matches a null, and many addresses carry no MAC.

Built CONCURRENTLY, as ``b5e2c8a93d17`` was: ``ip_address`` can hold millions
of rows, and a plain ``CREATE INDEX`` holds writes to the table for the whole
build while the previous release is still serving. It cannot run in a
transaction, hence the autocommit block. A build that fails part-way
(``lock_timeout`` while it waits for older transactions, which ``env.py``'s
guard retries) leaves an INVALID index of that name, which ``IF NOT EXISTS``
would keep: it is dropped first.

Revision ID: e3a9c5d17f48
Revises: c4a8e1f7b2d9
Create Date: 2026-12-24 12:30:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "e3a9c5d17f48"
down_revision = "c4a8e1f7b2d9"
branch_labels = None
depends_on = None

INDEX = "ix_ip_address_mac_address"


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
            op.drop_index(INDEX, table_name="ip_address", postgresql_concurrently=True)
        op.create_index(
            INDEX,
            "ip_address",
            ["mac_address"],
            postgresql_where=sa.text("mac_address IS NOT NULL"),
            postgresql_concurrently=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index(INDEX, table_name="ip_address", postgresql_concurrently=True, if_exists=True)
