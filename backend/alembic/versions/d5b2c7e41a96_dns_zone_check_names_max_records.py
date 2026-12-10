"""DNS zones: per-zone ``check-names`` and ``max-records-per-type`` (#3582)

Adds ``dns_zone.check_names`` (``fail`` / ``warn`` / ``ignore``) and
``dns_zone.max_records_per_type``. Both are NULL on every existing row, which
renders no clause in the zone statement and validates with the same
``check-names fail`` / BIND default limit of 100 as before.

Revision ID: d5b2c7e41a96
Revises: f3a7c1d94e52
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "d5b2c7e41a96"
down_revision = "f3a7c1d94e52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("dns_zone", sa.Column("check_names", sa.String(length=10), nullable=True))
    op.add_column("dns_zone", sa.Column("max_records_per_type", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("dns_zone", "max_records_per_type")
    op.drop_column("dns_zone", "check_names")
