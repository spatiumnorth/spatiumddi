"""Normalise stored ``dhcp_pool.pool_type`` values (#5526).

``PUT /dhcp/pools/{id}`` used to store any ``pool_type`` the create refuses,
and every renderer keeps a pool only when its type is exactly one of
``dynamic`` / ``excluded`` / ``reserved`` / ``pd``. Fold the rows a wrongly
cased or padded value ("Dynamic", " excluded ") left behind back to the
type they name, and an empty type to ``dynamic`` (what the agent's render
served for it). A value that names no type at all is left as stored: there
is no way to know what the operator meant, and the API now refuses to write
one.

Data-only; no schema change. ``downgrade`` is a no-op (the original values
are not recoverable and were never valid).

Revision ID: d5e7a2c94b16
Revises: c4d8a1f6b329
"""

from __future__ import annotations

from alembic import op

revision: str = "d5e7a2c94b16"
down_revision: str | None = "c4d8a1f6b329"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE dhcp_pool SET pool_type = lower(btrim(pool_type)) "
        "WHERE pool_type <> lower(btrim(pool_type)) "
        "AND lower(btrim(pool_type)) IN ('dynamic', 'excluded', 'reserved', 'pd')"
    )
    op.execute("UPDATE dhcp_pool SET pool_type = 'dynamic' WHERE btrim(pool_type) = ''")


def downgrade() -> None:
    pass
