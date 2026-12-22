"""``appliance.trial_approval`` -- which trial a pending approval belongs to.

Issue #6074 -- "Approve trial" stores the wanted default slot until the node
reports it. When the node could not commit, the request stayed for good and
could later make a slot the default with no trial. This column binds it to the
approved trial (the slot's version and the boot it ran in). NULL = the pending
default, if any, is not a trial approval.

Revision ID: c4a8e1f7b2d9
Revises: c4f8a1d96b37
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "c4a8e1f7b2d9"
down_revision = "c4f8a1d96b37"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "appliance",
        sa.Column("trial_approval", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("appliance", "trial_approval")
