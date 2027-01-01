"""Drop eleven indexes that exactly repeat a unique index (#7246)

Each has the same table, columns, order and operator classes as the index of a
unique constraint, so PostgreSQL never needs both and every write updates
both. On a large block list the entry table's copy alone is tens of MB.

An index is dropped only when its unique twin is there, valid and identical;
otherwise it stays. ``ix_dhcp_server_name`` is not listed: its twin,
``uq_dhcp_server_name``, is partial (#6977), so it does not cover every row.

``CONCURRENTLY``, so reads and writes of the tables go on while this waits for
a running feed refresh: a plain ``DROP INDEX`` queues an ``ACCESS EXCLUSIVE``
lock that every later query on the table waits behind. It cannot run in a
transaction, hence the autocommit blocks. ``env.py``'s lock timeout and retry
apply; a drop or build that timed out leaves an invalid index, which the
retry drops (and, going down, builds afresh).

Revision ID: c3a8f5d1b649
Revises: b7e4a1c95f20
Create Date: 2026-12-30 09:05:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "c3a8f5d1b649"
down_revision = "b7e4a1c95f20"
branch_labels = None
depends_on = None

# (redundant index, table, columns, the unique index that stays)
DUPLICATES: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    (
        "ix_dns_blocklist_entry_list_domain",
        "dns_blocklist_entry",
        ("list_id", "domain"),
        "uq_dns_blocklist_entry_list_domain",
    ),
    (
        "ix_dns_blocklist_exception_list_domain",
        "dns_blocklist_exception",
        ("list_id", "domain"),
        "uq_dns_blocklist_exception_list_domain",
    ),
    ("ix_dns_server_group_name", "dns_server_group", ("name",), "dns_server_group_name_key"),
    (
        "ix_dns_server_options_group_id",
        "dns_server_options",
        ("group_id",),
        "dns_server_options_group_id_key",
    ),
    ("ix_dnssec_policy_name", "dnssec_policy", ("name",), "uq_dnssec_policy_name"),
    ("ix_dhcp_server_group_name", "dhcp_server_group", ("name",), "dhcp_server_group_name_key"),
    ("ix_mac_allowlist_mac", "mac_allowlist", ("mac_address",), "uq_mac_allowlist_mac"),
    ("ix_router_name", "router", ("name",), "uq_router_name"),
    ("ix_vrf_name", "vrf", ("name",), "uq_vrf_name"),
    ("ix_network_device_name", "network_device", ("name",), "uq_network_device_name"),
    ("ix_fw_rule_policy_seq", "firewall_rule", ("policy_id", "seq"), "uq_fw_rule_policy_seq"),
)

_HAS_TWIN = sa.text("""
    SELECT 1
      FROM pg_index d
      JOIN pg_index k ON k.indrelid = d.indrelid AND k.indexrelid <> d.indexrelid
     WHERE d.indexrelid = to_regclass(:index)
       AND k.indexrelid = to_regclass(:twin)
       AND k.indisunique AND k.indisvalid AND k.indisready AND k.indimmediate
       AND k.indkey::text = d.indkey::text
       AND k.indclass::text = d.indclass::text
       AND k.indcollation::text = d.indcollation::text
       AND k.indoption::text = d.indoption::text
       AND k.indpred IS NULL AND d.indpred IS NULL
       AND k.indexprs IS NULL AND d.indexprs IS NULL
    """)


def _is_invalid(index: str) -> bool:
    if op.get_context().as_sql:
        return False
    return bool(
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM pg_index WHERE indexrelid = to_regclass(:index) AND NOT indisvalid"
            ),
            {"index": index},
        )
        .first()
    )


def upgrade() -> None:
    # Offline SQL cannot look for the twin, so it drops nothing.
    if op.get_context().as_sql:
        return
    with op.get_context().autocommit_block():
        for index, table, _columns, twin in DUPLICATES:
            if op.get_bind().execute(_HAS_TWIN, {"index": index, "twin": twin}).first():
                op.drop_index(index, table_name=table, postgresql_concurrently=True, if_exists=True)


def downgrade() -> None:
    # Older revisions drop most of these by name on their way further down.
    with op.get_context().autocommit_block():
        for index, table, columns, _twin in DUPLICATES:
            if _is_invalid(index):
                op.drop_index(index, table_name=table, postgresql_concurrently=True)
            op.create_index(
                index, table, list(columns), postgresql_concurrently=True, if_not_exists=True
            )
