"""Store the Kea subnet id of each DHCP scope (#6867).

``dhcp_scope.kea_subnet_id`` is the number Kea files the scope's leases under.
It was made by the agent from the CIDR, so resizing a subnet changed it and
Kea stopped counting every lease it had handed out. The column is filled with
exactly the number the agent makes today, so nothing changes in Kea at the
upgrade.

Two live scopes of one group and family can make the same number (the same CIDR
in two IP spaces, one of them inactive). Kea renders only active ones, so an
active scope keeps the number and the others take the next free one.

Revision ID: b4e1c7a92d35
Revises: c6157a9e0d24
"""

from __future__ import annotations

import hashlib

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "b4e1c7a92d35"
down_revision = "c6157a9e0d24"
branch_labels = None
depends_on = None


def _agent_subnet_id(cidr: str) -> int:
    """Frozen copy of the agent's ``_stable_subnet_id``."""
    return int.from_bytes(hashlib.sha256(cidr.encode("utf-8")).digest()[:4], "big") or 1


def upgrade() -> None:
    op.add_column("dhcp_scope", sa.Column("kea_subnet_id", sa.BigInteger(), nullable=True))

    scope = sa.table(
        "dhcp_scope",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("group_id", postgresql.UUID(as_uuid=True)),
        sa.column("subnet_id", postgresql.UUID(as_uuid=True)),
        sa.column("address_family", sa.String()),
        sa.column("is_active", sa.Boolean()),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("deleted_at", sa.DateTime(timezone=True)),
    )
    # The column type the bundle reads ``network`` through, so ``str()`` of it
    # is the very string the agent is sent.
    subnet = sa.table(
        "subnet",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("network", postgresql.CIDR()),
    )
    bind = op.get_bind()
    rows = bind.execute(
        sa.select(
            scope.c.id,
            scope.c.group_id,
            scope.c.address_family,
            scope.c.deleted_at,
            subnet.c.network,
        )
        .join_from(scope, subnet, subnet.c.id == scope.c.subnet_id)
        # Live before trashed, active before inactive, oldest first: the order
        # in which a shared number is kept.
        .order_by(
            scope.c.deleted_at.is_not(None),
            scope.c.is_active.desc(),
            scope.c.created_at,
            scope.c.id,
        )
    ).all()

    ids: list[str] = []
    numbers: list[int] = []
    live: set[tuple[object, str, int]] = set()
    for row in rows:
        number = _agent_subnet_id(str(row.network))
        if row.deleted_at is None:
            while (row.group_id, row.address_family, number) in live:
                number = number + 1 if number < 4294967294 else 1
            live.add((row.group_id, row.address_family, number))
        ids.append(str(row.id))
        numbers.append(number)

    if ids:
        bind.execute(
            sa.text(
                "UPDATE dhcp_scope SET kea_subnet_id = v.number "
                "FROM unnest(CAST(:ids AS uuid[]), CAST(:numbers AS bigint[])) "
                "AS v(id, number) WHERE dhcp_scope.id = v.id"
            ),
            {"ids": ids, "numbers": numbers},
        )

    op.create_index(
        "uq_dhcp_scope_group_kea_subnet_id",
        "dhcp_scope",
        ["group_id", "address_family", "kea_subnet_id"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_dhcp_scope_group_kea_subnet_id", table_name="dhcp_scope")
    op.drop_column("dhcp_scope", "kea_subnet_id")
