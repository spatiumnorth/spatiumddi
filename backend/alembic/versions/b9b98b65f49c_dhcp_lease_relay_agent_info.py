"""dhcp_lease / dhcp_lease_history relay agent information (#54)

Kea stores the option-82 body a relay sent for a lease once
``store-extended-info`` is on (rendered for every group with an option-82
class). The agent now ships it, and these columns hold it: on ``dhcp_lease``
the whole body plus its circuit-id (sub-option 1) and remote-id (sub-option
2), each uppercase hex; on ``dhcp_lease_history`` the circuit-id and
remote-id, copied when the lease leaves the active set. Two partial indexes
serve the circuit-id / remote-id lease filters.

Every existing row gets NULL, which reads as "no option 82 recorded" — which
is exactly what is known about it. Nothing is backfilled: the next lease
event for a relayed lease fills it in.

The indexes are built ``CONCURRENTLY``: every lease event writes to
``dhcp_lease``, and a plain build would hold those writes up. That commits the
columns first, so each step may run again after an interrupted build, and an
index such a build left unfinished is dropped and built anew.

Revision ID: b9b98b65f49c
Revises: a4c7e1b92d63
Create Date: 2026-11-21 12:00:00.000000
"""

import sqlalchemy as sa
from alembic import op

revision = "b9b98b65f49c"
down_revision = "a4c7e1b92d63"
branch_labels = None
depends_on = None

INDEXES = {
    "ix_dhcp_lease_relay_circuit": "relay_circuit_id",
    "ix_dhcp_lease_relay_remote": "relay_remote_id",
}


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
    for column in ("relay_agent_info", "relay_circuit_id", "relay_remote_id"):
        op.execute(f"ALTER TABLE dhcp_lease ADD COLUMN IF NOT EXISTS {column} varchar(510)")
    for column in ("relay_circuit_id", "relay_remote_id"):
        op.execute(f"ALTER TABLE dhcp_lease_history ADD COLUMN IF NOT EXISTS {column} varchar(510)")
    with op.get_context().autocommit_block():
        for index, column in INDEXES.items():
            if _invalid_leftover(index):
                op.drop_index(index, table_name="dhcp_lease", postgresql_concurrently=True)
            op.create_index(
                index,
                "dhcp_lease",
                [column],
                postgresql_where=sa.text(f"{column} IS NOT NULL"),
                postgresql_concurrently=True,
                if_not_exists=True,
            )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for index in reversed(INDEXES):
            op.drop_index(
                index, table_name="dhcp_lease", postgresql_concurrently=True, if_exists=True
            )
    for column in ("relay_circuit_id", "relay_remote_id"):
        op.drop_column("dhcp_lease_history", column)
    for column in ("relay_agent_info", "relay_circuit_id", "relay_remote_id"):
        op.drop_column("dhcp_lease", column)
