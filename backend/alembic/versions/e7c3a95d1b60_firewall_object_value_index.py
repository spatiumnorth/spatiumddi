"""Drop the index on a firewall object's value (#6998)

``firewall_endpoint_object.value`` is what a firewall says about an object, and
for an address group that is the names of all its members in one text. An index
on it takes no more than 2,704 bytes a row, so a group with some hundred members
was refused, and the sync of the whole firewall ended with it. No query uses the
index: objects are read by their firewall, and the one search in the values
looks for a piece of them.

Going back, the index returns for the values that are sure to fit. The release
before does not need it for the others, and stores them too from then on.

Revision ID: e7c3a95d1b60
Revises: c3a8f5d1b649
Create Date: 2026-12-31 07:00:00.000000
"""

from __future__ import annotations

from alembic import op

revision = "e7c3a95d1b60"
down_revision = "c3a8f5d1b649"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_firewall_object_value")


def downgrade() -> None:
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_firewall_object_value "
        "ON firewall_endpoint_object (value) WHERE octet_length(value) <= 2600"
    )
