"""CT watch engine: look a domain up, store what is new, open alerts (#4735).

Pure orchestration over the provider and the database, kept apart from the
Celery task so tests can drive it with a fake provider.

Rules the whole feature rests on:

* **First run baselines.** A domain with ``baselined_at`` NULL records every
  certificate it finds with ``baseline=True`` and opens no alert: history is
  not news. A failed first lookup leaves ``baselined_at`` NULL, so the next
  success is the baseline.
* **Idempotent.** Certificates are keyed on ``(domain, issuer, serial)``; a
  re-run inserts nothing it has seen and so never re-alerts.
* **Last good state survives a failure.** A failed lookup touches only the
  bookkeeping columns and backs the schedule off; stored certificates stay.
* **Alert = new AND unexpected.** A certificate logged since the last run
  whose issuer matches no allow-list pattern. An empty allow-list therefore
  means every new certificate is unexpected.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.ct_watch import CTWatchAllowedIssuer, CTWatchCertificate, CTWatchDomain
from app.services import alerts as alert_service
from app.services.ct_watch.provider import CTEntry, CTFetchError, CTProvider

logger = structlog.get_logger(__name__)

RULE_TYPE = alert_service.RULE_TYPE_CT_UNEXPECTED_CERT
_BACKOFF_BASE_MINUTES = 15


def issuer_allowed(issuer_name: str, patterns: list[str]) -> bool:
    low = issuer_name.lower()
    return any(p.strip().lower() in low for p in patterns if p.strip())


def next_check_after_success(interval_hours: int, now: datetime) -> datetime:
    """Next run: the interval plus up to 10 % jitter, so domains added
    together do not stay in lockstep against a rate-limited service."""
    return now + timedelta(hours=interval_hours) * (1 + random.random() * 0.1)  # noqa: S311


def next_check_after_failure(failures: int, interval_hours: int, now: datetime) -> datetime:
    """Exponential backoff from 15 min, never past the normal interval."""
    delay = timedelta(minutes=_BACKOFF_BASE_MINUTES * (2 ** max(0, failures - 1)))
    return now + min(delay, timedelta(hours=interval_hours))


@dataclass
class CheckResult:
    ok: bool
    new_certs: int = 0
    alerts_opened: int = 0
    baselined: bool = False
    error: str | None = None
    pending: list[tuple[AlertRule, AlertEvent]] = field(default_factory=list)


async def check_domain(
    db: AsyncSession,
    watch: CTWatchDomain,
    provider: CTProvider,
    *,
    now: datetime | None = None,
) -> CheckResult:
    """Run one lookup for ``watch``. Caller commits, then delivers
    ``result.pending`` with ``alerts.deliver_deferred``."""
    now = now or datetime.now(UTC)
    watch.last_checked_at = now
    try:
        entries = await provider.fetch(watch.domain)
    except CTFetchError as exc:
        watch.last_error = str(exc)
        watch.consecutive_failures = (watch.consecutive_failures or 0) + 1
        watch.next_check_at = next_check_after_failure(
            watch.consecutive_failures, watch.interval_hours, now
        )
        logger.info("ct_watch_lookup_failed", domain=watch.domain, error=str(exc))
        return CheckResult(ok=False, error=str(exc))

    known = {
        (issuer, serial)
        for issuer, serial in (
            await db.execute(
                select(CTWatchCertificate.issuer_name, CTWatchCertificate.serial_number).where(
                    CTWatchCertificate.watch_domain_id == watch.id
                )
            )
        ).all()
    }
    fresh: list[CTEntry] = [e for e in entries if (e.issuer_name, e.serial_number) not in known]
    first_run = watch.baselined_at is None

    patterns = [p for (p,) in (await db.execute(select(CTWatchAllowedIssuer.pattern))).all()]
    rule = (
        await db.execute(select(AlertRule).where(AlertRule.rule_type == RULE_TYPE).limit(1))
    ).scalar_one_or_none()
    alerting = rule is not None and rule.enabled and not first_run

    result = CheckResult(ok=True, new_certs=len(fresh), baselined=first_run)
    targets = await alert_service.audit_forward._load_targets() if alerting else []  # noqa: SLF001
    with alert_service.defer_deliveries() as pending:
        for entry in fresh:
            cert = CTWatchCertificate(
                watch_domain_id=watch.id,
                ct_entry_id=entry.ct_entry_id,
                serial_number=entry.serial_number,
                issuer_name=entry.issuer_name,
                common_name=entry.common_name,
                sans_json=list(entry.sans),
                not_before=entry.not_before,
                not_after=entry.not_after,
                logged_at=entry.logged_at,
                first_seen_at=now,
                baseline=first_run,
            )
            db.add(cert)
            await db.flush()
            if alerting and rule is not None and not issuer_allowed(entry.issuer_name, patterns):
                cert.alerted_at = now
                event = AlertEvent(
                    rule_id=rule.id,
                    subject_type="ct_certificate",
                    subject_id=str(cert.id),
                    subject_display=entry.common_name or watch.domain,
                    severity=rule.severity,
                    message=(
                        f"Certificate Transparency: a certificate for {watch.domain} "
                        f"({entry.common_name or ', '.join(entry.sans[:3])}) was logged by an "
                        f"issuer that is not on the allow-list: {entry.issuer_name}"
                    ),
                    fired_at=now,
                    last_observed_value={
                        "domain": watch.domain,
                        "issuer": entry.issuer_name,
                        "serial": entry.serial_number,
                        "sans": list(entry.sans[:20]),
                        "not_before": entry.not_before.isoformat() if entry.not_before else None,
                        "not_after": entry.not_after.isoformat() if entry.not_after else None,
                        "ct_entry_id": entry.ct_entry_id,
                    },
                )
                db.add(event)
                await db.flush()
                await alert_service._deliver_or_defer(rule, event, targets)  # noqa: SLF001
                result.alerts_opened += 1
        result.pending = list(pending)

    if first_run:
        watch.baselined_at = now
    watch.last_success_at = now
    watch.last_error = None
    watch.consecutive_failures = 0
    watch.next_check_at = next_check_after_success(watch.interval_hours, now)
    return result
