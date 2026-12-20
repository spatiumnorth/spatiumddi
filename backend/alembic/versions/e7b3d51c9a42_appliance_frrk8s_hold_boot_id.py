"""Issue #5702 — appliance.frrk8s_hold_boot_id.

The boot id during which a durable switch to a release that predates the
MetalLB ``frrk8s.external`` value was accepted. The heartbeat handler clears
``desired_default_slot`` before the node reboots, so without a marker the
supervisor's ``external: false`` hold would lapse before the reboot. NULL =
no hold; purely additive.

Revision ID: e7b3d51c9a42
Revises: d4a8c27e91f3
Create Date: 2026-12-15
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "e7b3d51c9a42"
down_revision: str | None = "d4a8c27e91f3"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column(
        "appliance",
        sa.Column("frrk8s_hold_boot_id", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("appliance", "frrk8s_hold_boot_id")
