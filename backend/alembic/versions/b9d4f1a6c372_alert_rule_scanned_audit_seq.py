"""Read the audit log by ``seq`` in compliance_change alert rules (#6409)

``alert_rule.last_scanned_audit_seq`` is the newest ``audit_log.seq`` a rule
has read. It stays NULL here: the evaluator derives it from
``last_scanned_audit_at`` on its next pass, so an upgrade neither skips nor
repeats a change.

Revision ID: b9d4f1a6c372
Revises: b7d2f4a91c36
Create Date: 2026-12-24 12:00:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "b9d4f1a6c372"
down_revision = "b7d2f4a91c36"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alert_rule", sa.Column("last_scanned_audit_seq", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("alert_rule", "last_scanned_audit_seq")
