"""Issue #5636 — the built-in ``default`` DNSSEC policy is a CSK, not KSK + ZSK.

BIND's own ``default`` policy signs with one combined signing key (CSK,
ECDSAP256SHA256, NSEC) that never rolls. The row seeded by ``f2b6d4a91c37``
said "unlimited KSK + 90-day auto-rolled ZSK", and the policy list and
``GET /dns/dnssec-policies`` repeated it. Neither number is ever sent to BIND
(the config builder ships custom policies only), so only the stored
description and the ZSK lifetime change: 90 -> 0 (unlimited).

Matches the built-in row the way the seed does (by name) and also requires
``is_builtin``, so a custom policy is never touched. Data-only; no schema
change.

Revision ID: a5c9e2b71d36
Revises: e7b3d51c9a42
Create Date: 2026-12-17
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "a5c9e2b71d36"
down_revision: str | None = "e7b3d51c9a42"
branch_labels: str | None = None
depends_on: str | None = None

_NEW_DESCRIPTION = (
    "BIND9 built-in default policy: ECDSAP256SHA256, NSEC, one combined "
    "signing key (CSK) with an unlimited lifetime."
)
_OLD_DESCRIPTION = (
    "BIND9 built-in default policy: ECDSAP256SHA256, NSEC, "
    "unlimited KSK + 90-day auto-rolled ZSK."
)


def _set(description: str, zsk_lifetime_days: int) -> None:
    op.execute(
        sa.text(
            "UPDATE dnssec_policy SET description = :d, zsk_lifetime_days = :z "
            "WHERE name = 'default' AND is_builtin"
        ).bindparams(d=description, z=zsk_lifetime_days)
    )


def upgrade() -> None:
    _set(_NEW_DESCRIPTION, 0)


def downgrade() -> None:
    _set(_OLD_DESCRIPTION, 90)
