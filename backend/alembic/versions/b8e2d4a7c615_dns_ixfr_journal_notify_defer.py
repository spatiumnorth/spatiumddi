"""DNS BIND9 ixfr-from-differences, max-journal-size and notify-defer (#3576)

Adds three nullable columns to ``dns_server_options``: ``ixfr_from_differences``,
``max_journal_size`` (bytes) and ``notify_defer`` (seconds). All default to NULL,
which renders nothing, so existing groups keep a byte-identical named.conf until
an operator opts in.

Revision ID: b8e2d4a7c615
Revises: d4a7c2e9f1b3
Create Date: 2026-12-10 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "b8e2d4a7c615"
down_revision: str | None = "d4a7c2e9f1b3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "dns_server_options", sa.Column("ixfr_from_differences", sa.String(20), nullable=True)
    )
    op.add_column("dns_server_options", sa.Column("max_journal_size", sa.BigInteger(), nullable=True))
    op.add_column("dns_server_options", sa.Column("notify_defer", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("dns_server_options", "notify_defer")
    op.drop_column("dns_server_options", "max_journal_size")
    op.drop_column("dns_server_options", "ixfr_from_differences")
