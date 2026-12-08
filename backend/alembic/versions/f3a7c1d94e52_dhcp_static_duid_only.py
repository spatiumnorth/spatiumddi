"""DUID-only DHCPv6 reservations: nullable static MAC, ``ip_address.duid`` (#3900).

A DHCPv6 client is identified by its DUID, and the reservation model already
carried one (#368), but ``dhcp_static_assignment.mac_address`` was NOT NULL so a
reservation keyed on the DUID alone could not be stored, and an IPAM address
row had nowhere to hold one. This makes the MAC nullable behind a CHECK that
still demands an identifier (a MAC or a DUID), adds a per-scope unique index
on the DUID, and adds ``ip_address.duid`` so a ``static_dhcp`` v6 address
can carry it into the reservation it mirrors to.

Existing data is brought into the shape the new code expects first. The DUID
column widens to 400, as ``dhcp_lease.duid`` is: RFC 8415's 130 octets are 389
characters in the canonical form. A DUID stored before it was validated is
rewritten in the canonical colon form when it parses, and a blank one becomes
NULL. Where two live reservations of one scope carry the same DUID (Kea refuses
such a config anyway), every one but the oldest drops it and keeps its MAC, so
the unique index can be built. Finally ``ip_address.duid`` is filled from the
live reservation a row is linked to: without that, the first IPAM edit of the
row would mirror an empty DUID back and switch the reservation to its MAC.

Revision ID: f3a7c1d94e52
Revises: d7b3a95c1e48
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "f3a7c1d94e52"
down_revision: str | None = "d7b3a95c1e48"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.alter_column(
        "dhcp_static_assignment",
        "duid",
        type_=sa.String(length=400),
        existing_type=sa.String(length=255),
        existing_nullable=True,
    )
    op.execute("UPDATE dhcp_static_assignment SET duid = NULL WHERE btrim(duid) = ''")
    # Canonical colon-hex (``canonical_duid``): hex digits and ``:`` / ``-`` /
    # ``.`` only, a whole number of 3-130 octets. Anything else is left as it
    # was; the API refuses it on the next edit.
    op.execute(r"""
        UPDATE dhcp_static_assignment
        SET duid = rtrim(
            regexp_replace(regexp_replace(lower(btrim(duid)), '[:.-]', '', 'g'), '(..)', '\1:', 'g'),
            ':'
        )
        WHERE duid IS NOT NULL
          AND lower(btrim(duid)) ~ '^[0-9a-f:.-]+$'
          AND regexp_replace(lower(btrim(duid)), '[:.-]', '', 'g') ~ '^([0-9a-f]{2}){3,130}$'
        """)
    op.execute("""
        UPDATE dhcp_static_assignment AS st
        SET duid = NULL
        FROM (
            SELECT id, row_number() OVER (
                PARTITION BY scope_id, duid ORDER BY created_at, id
            ) AS n
            FROM dhcp_static_assignment
            WHERE deleted_at IS NULL AND duid IS NOT NULL
        ) AS ranked
        WHERE st.id = ranked.id AND ranked.n > 1
        """)
    op.alter_column("dhcp_static_assignment", "mac_address", nullable=True)
    op.create_check_constraint(
        "ck_dhcp_static_identity",
        "dhcp_static_assignment",
        "mac_address IS NOT NULL OR duid IS NOT NULL",
    )
    op.create_index(
        "uq_dhcp_static_scope_duid",
        "dhcp_static_assignment",
        ["scope_id", "duid"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL AND duid IS NOT NULL"),
    )
    op.add_column("ip_address", sa.Column("duid", sa.String(length=400), nullable=True))
    op.execute("""
        UPDATE ip_address AS ip
        SET duid = st.duid
        FROM dhcp_static_assignment AS st
        WHERE st.deleted_at IS NULL
          AND st.duid IS NOT NULL
          AND family(ip.address) = 6
          AND (st.ip_address_id = ip.id OR ip.static_assignment_id = st.id::text)
        """)


def downgrade() -> None:
    op.drop_column("ip_address", "duid")
    op.drop_index("uq_dhcp_static_scope_duid", table_name="dhcp_static_assignment")
    op.drop_constraint("ck_dhcp_static_identity", "dhcp_static_assignment", type_="check")
    # A DUID-only reservation has no MAC to restore; it cannot survive the
    # NOT NULL column, so it goes (its scope re-learns the client by lease).
    op.execute("DELETE FROM dhcp_static_assignment WHERE mac_address IS NULL")
    op.alter_column("dhcp_static_assignment", "mac_address", nullable=False)
    # A DUID longer than the old column falls back to the reservation's MAC.
    op.execute("UPDATE dhcp_static_assignment SET duid = NULL WHERE length(duid) > 255")
    op.alter_column(
        "dhcp_static_assignment",
        "duid",
        type_=sa.String(length=255),
        existing_type=sa.String(length=400),
        existing_nullable=True,
    )
