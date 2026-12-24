"""Why an auto-created zone is not on its agentless server yet (#6157).

``dns_zone.agentless_create_error`` holds the server's refusal of the last
create attempt, beside the ``agentless_create_due_at`` marker the retry sweep
reads. Without it the failure was visible only in a log line.

Revision ID: c6157a9e0d24
Revises: c4a8e1f7b2d9
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c6157a9e0d24"
down_revision = "c4a8e1f7b2d9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("dns_zone", sa.Column("agentless_create_error", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("dns_zone", "agentless_create_error")
