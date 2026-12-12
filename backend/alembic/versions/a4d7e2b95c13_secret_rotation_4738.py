"""Scheduled rotation of API tokens and webhook signing secrets (#4738).

Adds the per-secret rotation policy and the overlap-window state. No data
moves: every rotation column is NULL / off, so nothing rotates until an
operator opts a token or a subscription in.

* ``api_token``: ``rotation_days`` (NULL = never rotated by schedule),
  ``rotation_overlap_days``, ``rotated_at``, ``successor_token_id`` (the
  token issued when this one rotated; the old token then expires at the end
  of the overlap) and ``successor_secret_encrypted`` (the successor's raw
  value held Fernet-encrypted ONLY until its owner picks it up once, or the
  old token expires).
* ``event_subscription``: ``secret_rotation_days``,
  ``secret_rotation_overlap_days``, ``secret_rotated_at``,
  ``previous_secret_encrypted`` + ``previous_secret_expires_at`` (the
  overlap window during which deliveries are signed with both secrets) and
  ``secret_reveal_pending`` (a scheduled rotation minted a secret nobody
  has seen yet).

Revision ID: a4d7e2b95c13
Revises: d4a7c2e9f1b3
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a4d7e2b95c13"
down_revision: str | None = "d4a7c2e9f1b3"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column("api_token", sa.Column("rotation_days", sa.Integer(), nullable=True))
    op.add_column(
        "api_token",
        sa.Column(
            "rotation_overlap_days", sa.Integer(), nullable=False, server_default=sa.text("7")
        ),
    )
    op.add_column("api_token", sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "api_token",
        sa.Column("successor_token_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "api_token", sa.Column("successor_secret_encrypted", sa.LargeBinary(), nullable=True)
    )
    op.create_foreign_key(
        "fk_api_token_successor_token_id",
        "api_token",
        "api_token",
        ["successor_token_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.add_column("event_subscription", sa.Column("secret_rotation_days", sa.Integer()))
    op.add_column(
        "event_subscription",
        sa.Column(
            "secret_rotation_overlap_days",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("7"),
        ),
    )
    op.add_column(
        "event_subscription",
        sa.Column("secret_rotated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "event_subscription",
        sa.Column("previous_secret_encrypted", sa.LargeBinary(), nullable=True),
    )
    op.add_column(
        "event_subscription",
        sa.Column("previous_secret_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "event_subscription",
        sa.Column(
            "secret_reveal_pending", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
    )


def downgrade() -> None:
    for col in (
        "secret_reveal_pending",
        "previous_secret_expires_at",
        "previous_secret_encrypted",
        "secret_rotated_at",
        "secret_rotation_overlap_days",
        "secret_rotation_days",
    ):
        op.drop_column("event_subscription", col)
    op.drop_constraint("fk_api_token_successor_token_id", "api_token", type_="foreignkey")
    for col in (
        "successor_secret_encrypted",
        "successor_token_id",
        "rotated_at",
        "rotation_overlap_days",
        "rotation_days",
    ):
        op.drop_column("api_token", col)
