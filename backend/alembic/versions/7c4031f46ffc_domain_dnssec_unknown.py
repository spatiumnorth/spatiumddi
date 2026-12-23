"""domain.dnssec_signed: NULL until a registry has answered (#6255)

The column was NOT NULL with a ``false`` default, so a domain nothing had
looked up read as "unsigned". This drops both, sets NULL on every row no
registry has answered for, and removes the silent "False" baselines the
``domain_dnssec_status_changed`` alert rule recorded for those rows, so
their first answer is not reported as a change.

"No answer" is ``whois_data IS NULL``: a successful lookup stores the
response, and a failed or skipped one keeps what was there. A stored ``true``
can only come from an answer and is left alone.

Downgrade writes ``false`` back over the NULLs; the deleted baselines are
recorded again by the next alert round.

Revision ID: 7c4031f46ffc
Revises: e3a7c5d91f24
Create Date: 2026-12-23 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "7c4031f46ffc"
down_revision: str | None = "e3a7c5d91f24"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "domain",
        "dnssec_signed",
        existing_type=sa.Boolean(),
        nullable=True,
        server_default=None,
    )
    op.execute(
        "UPDATE domain SET dnssec_signed = NULL WHERE NOT dnssec_signed "
        "AND (whois_data IS NULL OR jsonb_typeof(whois_data) = 'null')"
    )
    op.execute(
        "DELETE FROM alert_event e USING alert_rule r, domain d "
        "WHERE r.id = e.rule_id AND r.rule_type = 'domain_dnssec_status_changed' "
        "AND e.subject_id = d.id::text AND d.dnssec_signed IS NULL "
        "AND e.last_observed_value->>'from' IS NULL"
    )


def downgrade() -> None:
    op.execute("UPDATE domain SET dnssec_signed = false WHERE dnssec_signed IS NULL")
    op.alter_column(
        "domain",
        "dnssec_signed",
        existing_type=sa.Boolean(),
        nullable=False,
        server_default=sa.text("false"),
    )
