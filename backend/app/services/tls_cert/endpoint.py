"""What a TLS target stops knowing when it is pointed somewhere else (#7023)."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent
from app.models.tls_cert import IDENTITY_FIELDS, STATE_UNKNOWN, TLSCertProbe, TLSCertTarget


async def forget_endpoint(db: AsyncSession, target: TLSCertTarget) -> None:
    """Drop everything observed at the previous host / port / server name and
    make the target due. No commit.

    That is the certificate on the row, the probe history (the chain view reads
    the newest successful probe), the links derived from the old certificate or
    record, and the alerts about it.
    """
    for field in IDENTITY_FIELDS:
        setattr(target, field, [] if field == "sans_json" else None)
    target.state = STATE_UNKNOWN
    target.last_error = None
    target.consecutive_failures = 0
    target.last_checked_at = None
    target.next_check_at = None
    target.dns_record_id = None
    target.dns_zone_id = None
    target.domain_id = None
    target.ip_address_id = None
    await db.execute(delete(TLSCertProbe).where(TLSCertProbe.target_id == target.id))

    now = datetime.now(UTC)
    events = await db.scalars(
        select(AlertEvent).where(
            AlertEvent.subject_type == "tls_cert", AlertEvent.subject_id == str(target.id)
        )
    )
    for event in events:
        if event.resolved_at is None:
            event.resolved_at = now
        # Reassign, not mutate: JSONB isn't change-tracked in place.
        observed = dict(event.last_observed_value or {})
        # A hand-resolved event must not keep the new endpoint quiet (#2498).
        if "resolved_by" in observed:
            observed["manual_cleared"] = True
        # The changed / issuer-changed rules compare against "to"; with none,
        # the first certificate of the new endpoint is a silent baseline.
        if "to" in observed:
            observed["to"] = None
        if observed != (event.last_observed_value or {}):
            event.last_observed_value = observed
