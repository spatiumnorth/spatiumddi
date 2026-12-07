"""Automatic k3s certificate renewal, one node at a time (#5368).

k3s issues its client and server certificates for one year and renews them
only when it starts. Nothing restarts k3s on a node that is left alone, so the
control plane hands each node a renewal GRANT once the expiry the supervisor
reports falls inside ``K3S_CERT_ROTATE_WINDOW_DAYS``. The grant rides the
heartbeat response (``rotate_k3s_certs``); the supervisor then asks its host
runner to stop k3s, run ``k3s certificate rotate`` and start it again.

Coordination lives here, not on the hosts: a restart takes a control-plane
node's etcd member down, so at most ONE node holds an open grant at a time
(taken under a Postgres advisory lock so concurrent heartbeats cannot both win),
and none is handed out while a rolling OS upgrade is running. A grant ends when
the node reports a renewed certificate, reports a failure, or after
``K3S_CERT_ROTATE_GRANT_TTL``. A failed or timed-out attempt backs off for
``K3S_CERT_ROTATE_BACKOFF`` so a node that cannot rotate is not restarted in a
loop; the failure is kept on the row and shown on Fleet.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import Appliance
from app.models.audit import AuditLog

logger = structlog.get_logger(__name__)

#: A node whose k3s certificate expires within this many days is renewed.
#: k3s itself renews at 90 days on start; 60 leaves a month for the back-off
#: retries to succeed before the 30-day alert rule fires.
K3S_CERT_ROTATE_WINDOW_DAYS = 60
#: How long a grant may stay open without a result before it is closed as failed.
K3S_CERT_ROTATE_GRANT_TTL = timedelta(minutes=30)
#: Minimum gap between two attempts on one node after a failed or timed-out one.
K3S_CERT_ROTATE_BACKOFF = timedelta(hours=6)

# Arbitrary stable bigint for ``pg_advisory_xact_lock`` (see bootstrap.py's).
_GRANT_LOCK_KEY = 5368_0001


def grant_id(row: Appliance) -> int | None:
    """The identifier the supervisor echoes back so a stale result is ignored."""
    if row.k3s_cert_rotate_requested_at is None:
        return None
    return int(row.k3s_cert_rotate_requested_at.timestamp())


def _audit(
    db: AsyncSession, row: Appliance, action: str, result: str, detail: dict[str, object]
) -> None:
    # Added to the heartbeat's session; the handler's commit writes it with the
    # row change (non-negotiable #4).
    db.add(
        AuditLog(
            user_id=None,
            user_display_name="system",
            auth_source="system",
            action=action,
            resource_type="appliance",
            resource_id=str(row.id),
            resource_display=row.hostname,
            result=result,
            new_value=detail,
        )
    )


async def settle_and_grant(
    db: AsyncSession,
    row: Appliance,
    *,
    reported_grant: int | None,
    reported_result: str | None,
    reported_error: str | None,
    now: datetime | None = None,
) -> int | None:
    """Close or keep ``row``'s open grant, or hand it a new one.

    Returns the grant id to deliver on this heartbeat, or ``None``. The caller
    commits. ``row.k3s_api_cert_expires_at`` is the value this heartbeat just
    reported."""
    now = now or datetime.now(UTC)
    window_end = now + timedelta(days=K3S_CERT_ROTATE_WINDOW_DAYS)
    expires = row.k3s_api_cert_expires_at

    if row.k3s_cert_rotate_requested_at is not None:
        started = row.k3s_cert_rotate_requested_at
        if expires is not None and expires > window_end:
            row.k3s_cert_rotate_requested_at = None
            row.k3s_cert_rotate_last_attempt_at = now
            row.k3s_cert_rotate_last_error = None
            _audit(
                db,
                row,
                "appliance.k3s_cert_rotated",
                "success",
                {"expires_at": expires.isoformat(), "renewed": "automatically"},
            )
            logger.info(
                "appliance_k3s_cert_rotated", appliance_id=str(row.id), hostname=row.hostname
            )
            return None
        error: str | None = None
        if reported_result == "failed" and reported_grant == int(started.timestamp()):
            error = (reported_error or "k3s certificate rotation failed")[:512]
        elif now - started >= K3S_CERT_ROTATE_GRANT_TTL:
            error = "no result from the node within 30 minutes"
        if error is not None:
            row.k3s_cert_rotate_requested_at = None
            row.k3s_cert_rotate_last_attempt_at = now
            row.k3s_cert_rotate_last_error = error
            _audit(
                db,
                row,
                "appliance.k3s_cert_rotation_failed",
                "failure",
                {
                    "error": error,
                    "retry_after_hours": K3S_CERT_ROTATE_BACKOFF.total_seconds() / 3600,
                },
            )
            logger.warning(
                "appliance_k3s_cert_rotation_failed",
                appliance_id=str(row.id),
                hostname=row.hostname,
                error=error,
            )
            return None
        return grant_id(row)

    if expires is None or expires > window_end:
        return None
    last = row.k3s_cert_rotate_last_attempt_at
    if last is not None and now - last < K3S_CERT_ROTATE_BACKOFF:
        return None

    # One node at a time. Lock first so two heartbeats cannot both see "free".
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _GRANT_LOCK_KEY})
    busy = (
        await db.execute(
            select(Appliance.id).where(
                Appliance.id != row.id,
                Appliance.revoked_at.is_(None),
                Appliance.k3s_cert_rotate_requested_at.is_not(None),
                Appliance.k3s_cert_rotate_requested_at > now - K3S_CERT_ROTATE_GRANT_TTL,
            )
        )
    ).first()
    if busy is not None:
        return None
    from app.services.appliance.firewall_lease import upgrade_in_flight  # noqa: PLC0415

    if await upgrade_in_flight(db):
        return None

    row.k3s_cert_rotate_requested_at = now.replace(microsecond=0)
    _audit(
        db,
        row,
        "appliance.k3s_cert_rotation_started",
        "success",
        {"expires_at": expires.isoformat(), "window_days": K3S_CERT_ROTATE_WINDOW_DAYS},
    )
    logger.info(
        "appliance_k3s_cert_rotation_granted",
        appliance_id=str(row.id),
        hostname=row.hostname,
        expires_at=expires.isoformat(),
    )
    return grant_id(row)
