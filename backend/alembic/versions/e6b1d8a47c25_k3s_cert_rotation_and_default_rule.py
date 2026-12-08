"""appliance: automatic k3s certificate renewal + the k3s_api_cert_expiring rule (#5368)

k3s issues one-year certificates and renews them only when it starts, and
nothing restarts k3s on a node that is left alone. Three nullable columns on
``appliance`` carry the control plane's one-node-at-a-time renewal grant:

* ``k3s_cert_rotate_requested_at`` — the open grant (NULL = none).
* ``k3s_cert_rotate_last_attempt_at`` — when the last grant ended, for the
  back-off after a failed attempt.
* ``k3s_cert_rotate_last_error`` — what the last failed attempt reported.

No backfill: NULL means "never asked" for all three.

And one row: a ``k3s_api_cert_expiring`` alert rule ("k3s certificate
expiring", warning, 30 days, enabled), inserted only when no rule of that type
or name exists. The automatic renewal opens at 60 days, so this rule fires only
when it did not happen. Seeded HERE, once, rather than at app startup, for the
reason ``c8e2a5f71d39`` gives for ``secret_expiring``: deleting the rule is
final. The downgrade leaves the rule alone.

Revision ID: e6b1d8a47c25
Revises: d7b3a95c1e48
Create Date: 2026-12-07 12:00:00.000000
"""

import uuid

import sqlalchemy as sa

from alembic import op

revision = "e6b1d8a47c25"
down_revision = "d7b3a95c1e48"
branch_labels = None
depends_on = None


K3S_CERT_RULE_NAME = "k3s certificate expiring"

K3S_CERT_RULE_DESCRIPTION = (
    "Fires for each appliance whose k3s API server certificate expires within "
    "the threshold. The supervisor renews it automatically from 60 days out, "
    "one node at a time, so this fires only when that did not happen: the "
    "alert carries the last failure the node reported. Severity escalates as "
    "expiry nears; resolves when the certificate is renewed."
)

# Module-level so the test suite, which builds its schema with ``create_all``
# rather than by migrating, runs the exact statement.
SEED_K3S_CERT_RULE_SQL = sa.text("""
    INSERT INTO alert_rule (
        id, name, description, rule_type, severity, threshold_days,
        enabled, notify_syslog, notify_webhook, notify_smtp
    )
    SELECT CAST(:id AS UUID), CAST(:name AS VARCHAR), CAST(:description AS TEXT),
           'k3s_api_cert_expiring', 'warning', 30,
           true, true, true, false
    WHERE NOT EXISTS (
        SELECT 1 FROM alert_rule
        WHERE rule_type = 'k3s_api_cert_expiring' OR name = CAST(:name AS VARCHAR)
    )
    """)


def seed_params() -> dict[str, object]:
    return {
        "id": uuid.uuid4(),
        "name": K3S_CERT_RULE_NAME,
        "description": K3S_CERT_RULE_DESCRIPTION,
    }


def upgrade() -> None:
    op.add_column(
        "appliance",
        sa.Column("k3s_cert_rotate_requested_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "appliance",
        sa.Column("k3s_cert_rotate_last_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "appliance",
        sa.Column("k3s_cert_rotate_last_error", sa.String(length=512), nullable=True),
    )
    op.get_bind().execute(SEED_K3S_CERT_RULE_SQL, seed_params())


def downgrade() -> None:
    op.drop_column("appliance", "k3s_cert_rotate_last_error")
    op.drop_column("appliance", "k3s_cert_rotate_last_attempt_at")
    op.drop_column("appliance", "k3s_cert_rotate_requested_at")
