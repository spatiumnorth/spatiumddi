"""More ``dnssec-policy`` knobs: CSK mode, signature timing, CDS / CDNSKEY (#3573).

Adds ``key_mode`` (``split`` = the existing ksk + zsk pair, ``csk`` = one
combined key) and ``csk_lifetime_days`` with the defaults every existing row
should read as, plus ten nullable columns for the signature / TTL / safety /
purge timings and CDS / CDNSKEY publication. NULL means "the operator never
set it": the agent renders nothing for it and BIND keeps its own default, so
an existing policy renders exactly as it did.

The built-in ``default`` row alone becomes ``csk``: BIND's own default policy
signs with one combined key (#5636), and nothing of that row is sent to BIND.

Revision ID: a3d5e7f9b1c2
Revises: b3f7a2c9e615
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a3d5e7f9b1c2"
down_revision: str | None = "b3f7a2c9e615"
branch_labels: str | None = None
depends_on: str | None = None

_NULLABLE_INTS = (
    "signatures_validity_days",
    "signatures_validity_dnskey_days",
    "signatures_refresh_days",
    "dnskey_ttl_seconds",
    "max_zone_ttl_seconds",
    "publish_safety_hours",
    "retire_safety_hours",
    "purge_keys_days",
)

_BUILTIN_DEFAULT_IS_CSK = (
    "UPDATE dnssec_policy SET key_mode = 'csk' WHERE name = 'default' AND is_builtin"
)


def upgrade() -> None:
    op.add_column(
        "dnssec_policy",
        sa.Column("key_mode", sa.String(length=8), server_default="split", nullable=False),
    )
    op.add_column(
        "dnssec_policy",
        sa.Column("csk_lifetime_days", sa.Integer(), server_default="0", nullable=False),
    )
    for name in _NULLABLE_INTS:
        op.add_column("dnssec_policy", sa.Column(name, sa.Integer(), nullable=True))
    op.add_column("dnssec_policy", sa.Column("cdnskey", sa.Boolean(), nullable=True))
    op.add_column(
        "dnssec_policy",
        sa.Column("cds_digest_types", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.execute(_BUILTIN_DEFAULT_IS_CSK)


def downgrade() -> None:
    op.drop_column("dnssec_policy", "cds_digest_types")
    op.drop_column("dnssec_policy", "cdnskey")
    for name in reversed(_NULLABLE_INTS):
        op.drop_column("dnssec_policy", name)
    op.drop_column("dnssec_policy", "csk_lifetime_days")
    op.drop_column("dnssec_policy", "key_mode")
