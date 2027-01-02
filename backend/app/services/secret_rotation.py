"""Scheduled rotation of API tokens and webhook signing secrets (#4738).

One rule runs through both: **a rotation never strands a consumer.** The old
value keeps working for an explicit overlap window while the new one is
handed over, and only then stops.

* **API tokens.** Rotating issues a successor (same owner, scopes, grants and
  policy) and shortens the OLD token's ``expires_at`` to the end of the
  overlap, so both authenticate until then and the old one lapses by itself
  through the normal expiry check. A manual rotate returns the successor's
  raw value in the response. A scheduled one has no caller to hand it to, so
  the raw value is held Fernet-encrypted on the old token until its owner
  collects it once (``reveal_token_successor``) or the old token expires.
* **Webhook signing secrets.** Rotating moves the current secret to
  ``previous_secret_encrypted`` for the overlap, and deliveries are signed
  with both (``event_delivery``). A scheduled rotation flags
  ``secret_reveal_pending`` until an operator reads the new secret once.

Agent pre-shared keys are NOT rotated on a schedule: they are environment
variables of the control plane and of every agent, which nothing here can
change. :mod:`app.services.agent_psk` gives the operator an overlap for
changing one by hand. See docs/features/AUTH.md.

No secret value ever reaches an audit row, a log line or the MCP surface;
audit rows carry prefixes, ids and dates only.
"""

from __future__ import annotations

import secrets as _secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str, encrypt_str
from app.core.security import generate_api_token
from app.models.auth import APIToken
from app.models.event_subscription import EventSubscription
from app.services.time_bound_grants import load_user_with_grants
from app.tasks._system_audit import add_system_audit

logger = structlog.get_logger(__name__)

MIN_ROTATION_DAYS = 1
MAX_ROTATION_DAYS = 3650
MIN_OVERLAP_DAYS = 1
MAX_OVERLAP_DAYS = 90


class RotationRefused(Exception):
    """The rotation cannot run for a reason the caller should report (409)."""


def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


# ── API tokens ────────────────────────────────────────────────────────────


async def rotate_api_token(
    db: AsyncSession,
    token: APIToken,
    *,
    overlap_days: int | None = None,
    escrow: bool,
    now: datetime | None = None,
) -> tuple[APIToken, str]:
    """Issue ``token``'s successor and start the old token's overlap window.

    Returns ``(successor, raw_value)``. With ``escrow`` the raw value is also
    stored (encrypted) on ``token`` for its owner to collect once. The caller
    writes the audit row and commits.
    """
    now = now or datetime.now(UTC)
    if token.successor_token_id is not None:
        raise RotationRefused("This API token has already been rotated.")
    if not token.is_active:
        raise RotationRefused("A revoked API token cannot be rotated.")
    expires = _aware(token.expires_at)
    if expires is not None and expires <= now:
        raise RotationRefused("An expired API token cannot be rotated.")
    if token.user_id is None:
        raise RotationRefused("An ownerless API token cannot be rotated.")

    overlap = overlap_days or token.rotation_overlap_days or 7
    raw, _prefix, token_hash = generate_api_token()
    created = _aware(token.created_at)
    lifetime = (expires - created) if (expires is not None and created is not None) else None
    successor = APIToken(
        name=token.name,
        description=token.description,
        token_hash=token_hash,
        prefix=raw[:10],
        scope=token.scope,
        user_id=token.user_id,
        created_by_user_id=token.created_by_user_id,
        allowed_paths=token.allowed_paths,
        permissions=token.permissions,
        scopes=list(token.scopes or []),
        resource_grants=token.resource_grants,
        expires_at=(now + lifetime) if lifetime is not None and lifetime > timedelta(0) else None,
        is_active=True,
        rotation_days=token.rotation_days,
        rotation_overlap_days=token.rotation_overlap_days,
    )
    db.add(successor)
    await db.flush()

    cutoff = now + timedelta(days=overlap)
    if expires is None or expires > cutoff:
        token.expires_at = cutoff
    token.successor_token_id = successor.id
    token.rotated_at = now
    token.successor_secret_encrypted = encrypt_str(raw) if escrow else None
    return successor, raw


def token_rotation_audit_value(
    old: APIToken, successor: APIToken, *, trigger: str
) -> dict[str, Any]:
    """Audit payload for a token rotation. Prefixes and dates only."""
    return {
        "trigger": trigger,
        "old_prefix": old.prefix,
        "successor_id": str(successor.id),
        "successor_prefix": successor.prefix,
        "old_expires_at": old.expires_at.isoformat() if old.expires_at else None,
    }


async def reveal_token_successor(db: AsyncSession, token: APIToken) -> tuple[APIToken, str]:
    """Hand the owner the escrowed successor value, exactly once."""
    if not token.successor_secret_encrypted or token.successor_token_id is None:
        raise RotationRefused("There is no successor token waiting to be collected.")
    # The old token's lifetime bounds the pickup window: a revoked or expired
    # token's escrow is dead even if the sweep has not wiped it yet.
    expires = _aware(token.expires_at)
    if not token.is_active or (expires is not None and expires <= datetime.now(UTC)):
        raise RotationRefused("The old token is no longer valid; its successor can't be collected.")
    successor = await db.get(APIToken, token.successor_token_id)
    try:
        raw = decrypt_str(token.successor_secret_encrypted)
    except Exception as exc:  # noqa: BLE001
        raise RotationRefused(
            "The stored successor token can no longer be decrypted; rotate the token again."
        ) from exc
    if successor is None:
        raise RotationRefused("The successor token no longer exists; rotate the token again.")
    token.successor_secret_encrypted = None
    return successor, raw


# ── Webhook signing secrets ───────────────────────────────────────────────


def webhook_overlap_open(sub: EventSubscription, now: datetime | None = None) -> bool:
    expires = _aware(sub.previous_secret_expires_at)
    return (
        bool(sub.previous_secret_encrypted)
        and expires is not None
        and expires > (now or datetime.now(UTC))
    )


def rotate_webhook_secret(
    sub: EventSubscription,
    *,
    overlap_days: int | None = None,
    reveal_pending: bool,
    now: datetime | None = None,
) -> str:
    """Mint a new signing secret and start the overlap. Returns the new value;
    the caller writes the audit row and commits."""
    now = now or datetime.now(UTC)
    if not sub.secret_encrypted:
        raise RotationRefused("This subscription has no signing secret to rotate.")
    if webhook_overlap_open(sub, now):
        raise RotationRefused(
            "A rotation is already in its overlap window; wait for it to end first."
        )
    overlap = overlap_days or sub.secret_rotation_overlap_days or 7
    plaintext = _secrets.token_urlsafe(32)
    sub.previous_secret_encrypted = sub.secret_encrypted
    sub.previous_secret_expires_at = now + timedelta(days=overlap)
    sub.secret_encrypted = encrypt_str(plaintext)
    sub.secret_rotated_at = now
    sub.secret_reveal_pending = reveal_pending
    return plaintext


def reveal_webhook_secret(sub: EventSubscription) -> str:
    if not sub.secret_reveal_pending or not sub.secret_encrypted:
        raise RotationRefused("There is no rotated secret waiting to be collected.")
    plaintext = decrypt_str(sub.secret_encrypted)
    sub.secret_reveal_pending = False
    return plaintext


def webhook_next_rotation_at(sub: EventSubscription) -> datetime | None:
    if not sub.secret_rotation_days or not sub.secret_encrypted:
        return None
    base = _aware(sub.secret_rotated_at) or _aware(sub.created_at)
    return base + timedelta(days=sub.secret_rotation_days) if base else None


# ── The sweep ─────────────────────────────────────────────────────────────


async def run_rotation_sweep(db: AsyncSession, now: datetime | None = None) -> dict[str, int]:
    """Rotate everything that is due and close finished overlaps.

    Idempotent: a rotated secret records ``rotated_at`` / ``successor_token_id``
    so it is not due again, and rows are claimed ``FOR UPDATE SKIP LOCKED`` so
    two workers never rotate the same one. Commits once.
    """
    now = now or datetime.now(UTC)
    out = {"webhooks_rotated": 0, "overlaps_ended": 0, "tokens_rotated": 0, "escrow_cleared": 0}

    subs = (
        (
            await db.execute(
                select(EventSubscription)
                .where(EventSubscription.secret_rotation_days.is_not(None))
                .where(EventSubscription.enabled.is_(True))
                .where(EventSubscription.secret_encrypted.is_not(None))
                .with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    for sub in subs:
        due = webhook_next_rotation_at(sub)
        if due is None or due > now or webhook_overlap_open(sub, now):
            continue
        rotate_webhook_secret(sub, reveal_pending=True, now=now)
        add_system_audit(
            db,
            action="rotate",
            resource_type="event_subscription",
            resource_id=str(sub.id),
            resource_display=sub.name,
            new_value={
                "trigger": "schedule",
                "secret_rotated_at": now.isoformat(),
                "overlap_ends_at": (
                    sub.previous_secret_expires_at.isoformat()  # type: ignore[union-attr]
                    if sub.previous_secret_expires_at
                    else None
                ),
                "reveal_pending": True,
            },
        )
        out["webhooks_rotated"] += 1

    ended = (
        (
            await db.execute(
                select(EventSubscription)
                .where(EventSubscription.previous_secret_encrypted.is_not(None))
                .where(EventSubscription.previous_secret_expires_at <= now)
                .with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    for sub in ended:
        sub.previous_secret_encrypted = None
        sub.previous_secret_expires_at = None
        add_system_audit(
            db,
            action="update",
            resource_type="event_subscription",
            resource_id=str(sub.id),
            resource_display=sub.name,
            new_value={"overlap_ended": True, "previous_secret_cleared": True},
        )
        out["overlaps_ended"] += 1

    tokens = (
        (
            await db.execute(
                select(APIToken)
                .where(APIToken.rotation_days.is_not(None))
                .where(APIToken.is_active.is_(True))
                .where(APIToken.successor_token_id.is_(None))
                .where(APIToken.user_id.is_not(None))
                .with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    for tok in tokens:
        due = tok.next_rotation_at
        due = _aware(due)
        expires = _aware(tok.expires_at)
        if due is None or due > now or (expires is not None and expires <= now):
            continue
        owner = await load_user_with_grants(db, tok.user_id) if tok.user_id else None
        if owner is None or not owner.is_active:
            continue
        # The overlap can't outlast the interval, or predecessors would stack
        # up live (each with its own uncollected successor).
        overlap = min(tok.rotation_overlap_days or 7, tok.rotation_days or 7)
        successor, _raw = await rotate_api_token(
            db, tok, overlap_days=overlap, escrow=True, now=now
        )
        add_system_audit(
            db,
            action="rotate",
            resource_type="api_token",
            resource_id=str(tok.id),
            resource_display=tok.name,
            new_value=token_rotation_audit_value(tok, successor, trigger="schedule"),
        )
        out["tokens_rotated"] += 1

    stale = (
        (
            await db.execute(
                select(APIToken)
                .where(APIToken.successor_secret_encrypted.is_not(None))
                .with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    for tok in stale:
        expires = _aware(tok.expires_at)
        if tok.is_active and (expires is None or expires > now):
            continue
        tok.successor_secret_encrypted = None
        add_system_audit(
            db,
            action="update",
            resource_type="api_token",
            resource_id=str(tok.id),
            resource_display=tok.name,
            new_value={"successor_pickup_expired": True},
        )
        out["escrow_cleared"] += 1

    await db.commit()
    return out
