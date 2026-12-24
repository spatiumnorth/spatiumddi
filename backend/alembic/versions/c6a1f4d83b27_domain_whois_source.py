"""Domain registration data: its source, and why the last lookup failed (#6190).

Revision ID: c6a1f4d83b27
Revises: c7e2b9a4d158
Create Date: 2026-12-23 08:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c6a1f4d83b27"
down_revision = "c7e2b9a4d158"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("domain", sa.Column("data_source", sa.String(length=8), nullable=True))
    op.add_column("domain", sa.Column("data_fetched_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("domain", sa.Column("lookup_error", sa.String(length=32), nullable=True))
    op.add_column("domain", sa.Column("lookup_server", sa.String(length=255), nullable=True))
    # Everything recorded so far came from RDAP. When it did is only known for
    # a row whose last attempt succeeded.
    op.execute("UPDATE domain SET data_source = 'rdap' WHERE whois_data IS NOT NULL")
    op.execute(
        "UPDATE domain SET data_fetched_at = whois_last_checked_at "
        "WHERE data_source = 'rdap' "
        "AND whois_state IN ('ok', 'drift', 'expiring', 'expired')"
    )
    # The DNSSEC alert rule recorded "unsigned" for domains no registry had
    # ever answered for. Left in place, the first answer for a signed name
    # would read as a change. These baselines were never delivered.
    op.execute(
        "DELETE FROM alert_event e USING alert_rule r, domain d "
        "WHERE r.id = e.rule_id AND r.rule_type = 'domain_dnssec_status_changed' "
        "AND e.subject_id = d.id::text AND d.data_source IS NULL "
        "AND e.last_observed_value->>'from' IS NULL"
    )


def downgrade() -> None:
    op.drop_column("domain", "lookup_server")
    op.drop_column("domain", "lookup_error")
    op.drop_column("domain", "data_fetched_at")
    op.drop_column("domain", "data_source")
