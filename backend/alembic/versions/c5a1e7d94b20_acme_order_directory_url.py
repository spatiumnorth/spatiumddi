"""acme_order.directory_url — pin an order to the CA it was placed under (#5361)

Revision ID: c5a1e7d94b20
Revises: a7d3f9c1e268
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

revision = "c5a1e7d94b20"
down_revision = "a7d3f9c1e268"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Nullable, no backfill: NULL means the order predates the column and
    # run_order pins it to the account's directory on its first run.
    op.add_column("acme_order", sa.Column("directory_url", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("acme_order", "directory_url")
