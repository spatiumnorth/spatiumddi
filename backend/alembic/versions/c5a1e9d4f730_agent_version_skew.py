"""Show which DNS / DHCP agents run another release (#5941)

``version_skew_since`` on ``dns_server`` and ``dhcp_server``: since when an
alert pass has found the agent on another release than the control plane.
Nullable, no backfill: NULL is "not different, or not yet looked at", and the
first pass stamps it.

And one row: the ``agent_version_skew`` alert rule ("Agent on another
release"), DISABLED, inserted only when no rule of that type or name exists.
Seeded here, once, rather than at app startup (the #2138 pattern), so an
operator who deletes it keeps it deleted. The downgrade leaves it alone, since
by then it may carry operator edits and its events.

Revision ID: c5a1e9d4f730
Revises: b3f7a2c9e615
"""

from __future__ import annotations

import uuid

import sqlalchemy as sa

from alembic import op

revision: str = "c5a1e9d4f730"
down_revision: str | None = "b3f7a2c9e615"
branch_labels: str | None = None
depends_on: str | None = None


RULE_NAME = "Agent on another release"

RULE_DESCRIPTION = (
    "Fires when a DNS or DHCP agent has run another release than the control "
    "plane for longer than the set number of days, usually an agent an upgrade "
    "did not reach. Disabled by default. Auto-resolves once the agent reports "
    "the control plane's release."
)

# Module-level so the test suite, which builds its schema with ``create_all``
# rather than by migrating, runs the exact statement.
SEED_RULE_SQL = sa.text("""
    INSERT INTO alert_rule (
        id, name, description, rule_type, severity, threshold_days,
        enabled, notify_syslog, notify_webhook, notify_smtp
    )
    SELECT CAST(:id AS UUID), CAST(:name AS VARCHAR), CAST(:description AS TEXT),
           'agent_version_skew', 'warning', 1,
           false, true, true, false
    WHERE NOT EXISTS (
        SELECT 1 FROM alert_rule
        WHERE rule_type = 'agent_version_skew'
           OR name = CAST(:name AS VARCHAR)
    )
    """)


def seed_params() -> dict[str, object]:
    return {"id": uuid.uuid4(), "name": RULE_NAME, "description": RULE_DESCRIPTION}


def upgrade() -> None:
    for table in ("dns_server", "dhcp_server"):
        op.add_column(
            table, sa.Column("version_skew_since", sa.DateTime(timezone=True), nullable=True)
        )
    op.get_bind().execute(SEED_RULE_SQL, seed_params())


def downgrade() -> None:
    for table in ("dns_server", "dhcp_server"):
        op.drop_column(table, "version_skew_since")
