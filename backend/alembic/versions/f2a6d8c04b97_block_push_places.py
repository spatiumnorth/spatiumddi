"""Keep where Block Sync put a value on a device (#6990)

A lift took a value out of the alias, tag or site that the target is set to
*now*, so a value that had been put into another one stayed on the device.
``network_block_push.places`` holds what it was put into: the alias
(OPNsense), the tag (PAN-OS), the site (UniFi), or ``<network>/<client>``
(Meraki).

The rows that are there get the alias, tag or site that is set now, which is
where a lift would have looked for them. NULL = not known: a Meraki row from
before, a push that the device never took, or one whose target names no alias or
tag now (the next pass writes down the one that is set then). Code from before this
revision neither reads nor writes the column.

Revision ID: f2a6d8c04b97
Revises: d7443a1c9e02
Create Date: 2026-12-31 09:30:00.000000
"""

from __future__ import annotations

from alembic import op

revision = "f2a6d8c04b97"
down_revision = "d7443a1c9e02"
branch_labels = None
depends_on = None

# (target kind, its table, the place that is set now)
_SET_NOW = (
    ("opnsense", "opnsense_router", "btrim(t.block_alias_name)"),
    ("paloalto", "panos_firewall", "btrim(t.block_tag_name)"),
    ("unifi", "unifi_controller", "coalesce(nullif(btrim(t.block_sync_site), ''), 'default')"),
)


def upgrade() -> None:
    op.execute("ALTER TABLE network_block_push ADD COLUMN IF NOT EXISTS places jsonb")
    for kind, table, place in _SET_NOW:
        op.execute(
            f"UPDATE network_block_push p SET places = jsonb_build_array({place}) "
            f"FROM {table} t WHERE p.target_kind = '{kind}' AND p.target_id = t.id "
            f"AND p.places IS NULL AND p.last_pushed_at IS NOT NULL AND {place} <> ''"
        )


def downgrade() -> None:
    op.execute("ALTER TABLE network_block_push DROP COLUMN IF EXISTS places")
