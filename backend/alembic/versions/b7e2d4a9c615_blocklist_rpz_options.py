"""Per-list RPZ options on ``dns_blocklist`` (#3575).

Adds nullable ``rpz_policy`` / ``rpz_ede`` / ``rpz_log`` /
``rpz_max_policy_ttl`` / ``rpz_recursive_only``. NULL is "not set", so every
stored list renders exactly as before.

Revision ID: b7e2d4a9c615
Revises: d5b2f8a1c3e7
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "b7e2d4a9c615"
down_revision: str | None = "d5b2f8a1c3e7"
branch_labels: str | None = None
depends_on: str | None = None

_COLUMNS = (
    ("rpz_policy", sa.String(length=16)),
    ("rpz_ede", sa.String(length=16)),
    ("rpz_log", sa.Boolean()),
    ("rpz_max_policy_ttl", sa.Integer()),
    ("rpz_recursive_only", sa.Boolean()),
)


def upgrade() -> None:
    for name, type_ in _COLUMNS:
        op.add_column("dns_blocklist", sa.Column(name, type_, nullable=True))


def downgrade() -> None:
    for name, _ in reversed(_COLUMNS):
        op.drop_column("dns_blocklist", name)
