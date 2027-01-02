"""``dhcp_server.discover_watch_state`` -- is the agent's DISCOVER watch running.

Issue #5704 -- the ``dhcp_discover_flood`` alert reads only what the Kea
agent's DISCOVER watch ships, and nothing told the operator whether any agent
was running it. The control plane now turns the watch on from the rule and the
agent reports whether it is actually counting; this column stores that report
(``running`` / ``off`` / ``failed``). NULL = never reported (an older agent, or
an agentless driver), which is UNKNOWN and never read as ``off``.

Revision ID: b7d4e1a93c52
Revises: a5c9e2b71d36
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "b7d4e1a93c52"
down_revision = "a5c9e2b71d36"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dhcp_server", sa.Column("discover_watch_state", sa.String(length=20), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("dhcp_server", "discover_watch_state")
