"""Index the foreign keys an address or a DNS record delete follows (#6277)

For every ``ip_address`` row deleted, PostgreSQL looks up the rows that point
at it, and for every ``dns_record`` row, the addresses that point at that.
Four of those columns had no index, so each deleted row read a whole table:

* ``dns_record.ip_address_id``
* ``ip_address.dns_record_id``
* ``firewall_endpoint_object.ip_address_id``
* ``wol_run_target.ip_address_id``

All four are partial (``IS NOT NULL``): the foreign key's own lookup is an
equality, which never matches a null.

Built CONCURRENTLY, as ``b5e2c8a93d17`` was: ``ip_address`` and ``dns_record``
can hold millions of rows, and a plain ``CREATE INDEX`` holds writes to the
table for the whole build while the previous release is still serving. It
cannot run in a transaction, hence the autocommit block. A build that fails
part-way (``lock_timeout`` while it waits for older transactions, which
``env.py``'s guard retries) leaves an INVALID index of that name, which
``IF NOT EXISTS`` would keep: it is dropped first.

Revision ID: a7c3e9f1b624
Revises: d1a6f4c8b2e9
Create Date: 2026-12-23 21:00:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "a7c3e9f1b624"
down_revision = "d1a6f4c8b2e9"
branch_labels = None
depends_on = None

# (index, table, column)
INDEXES = (
    ("ix_dns_record_ip_address_id", "dns_record", "ip_address_id"),
    ("ix_ip_address_dns_record_id", "ip_address", "dns_record_id"),
    ("ix_firewall_endpoint_object_ip_address_id", "firewall_endpoint_object", "ip_address_id"),
    ("ix_wol_run_target_ip_address_id", "wol_run_target", "ip_address_id"),
)


def _invalid_leftover(index: str) -> bool:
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
            {"name": index},
        )
        .first()
    )


def upgrade() -> None:
    with op.get_context().autocommit_block():
        for index, table, column in INDEXES:
            if _invalid_leftover(index):
                op.drop_index(index, table_name=table, postgresql_concurrently=True)
            op.create_index(
                index,
                table,
                [column],
                postgresql_where=sa.text(f"{column} IS NOT NULL"),
                postgresql_concurrently=True,
                if_not_exists=True,
            )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for index, table, _column in INDEXES:
            op.drop_index(index, table_name=table, postgresql_concurrently=True, if_exists=True)
