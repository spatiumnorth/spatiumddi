"""Scheduled report delivery by email (issue #4494).

Renders one of the Top-N reports (the same ``compute_*`` helpers the
``/reports`` endpoints and the copilot tools use) with the schedule
owner's permissions as of the run, and mails it through the SMTP
forwarding target the schedule names. No mail stack of its own: the
transport is ``audit_forward._send_smtp`` and the host, credentials and
sender come from an operator-configured SMTP target (docs/PRIVACY.md).
"""

from __future__ import annotations

import csv
import io
import re
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.permissions import user_has_permission
from app.models.auth import Group, User
from app.models.report_schedule import ReportSchedule
from app.services import audit_forward
from app.services.reports_topn import (
    compute_top_dns_clients,
    compute_top_modified_resources,
    compute_top_owners,
    compute_top_subnets,
)

logger = structlog.get_logger(__name__)

CADENCES = ("weekly", "monthly")
FORMATS = ("csv", "inline")
MAX_RECIPIENTS = 20

# Deliberately loose: one local part, one @, a dotted domain, nothing that
# could end a header line or start a second address.
_EMAIL_RE = re.compile(
    r"^[^@\s,;<>\"'()\[\]\\]{1,64}@[^@\s,;<>\"'()\[\]\\]{1,255}\.[A-Za-z0-9-]{2,63}$"
)


def is_valid_email(addr: str) -> bool:
    return len(addr) <= 254 and bool(_EMAIL_RE.match(addr))


@dataclass(frozen=True)
class ReportKind:
    label: str
    permission: tuple[str, str]
    columns: tuple[str, ...]
    compute: Callable[[AsyncSession], Awaitable[list[Any]]]


REPORT_KINDS: dict[str, ReportKind] = {
    "top_subnets_by_utilization": ReportKind(
        "Top subnets by utilization",
        ("read", "subnet"),
        ("name", "network", "utilization_percent", "allocated_ips", "total_ips"),
        compute_top_subnets,
    ),
    "top_owners_by_ip_count": ReportKind(
        "Top owners by IP count",
        ("read", "customer"),
        ("customer_name", "ip_count"),
        compute_top_owners,
    ),
    "top_modified_resources": ReportKind(
        "Most-modified resources (last 7 days)",
        ("read", "audit_log"),
        ("resource_type", "resource_display", "change_count"),
        compute_top_modified_resources,
    ),
    "top_dns_clients": ReportKind(
        "Noisiest DNS clients",
        ("read", "server"),
        ("client_ip", "query_count"),
        compute_top_dns_clients,
    ),
}


# ── Cadence ─────────────────────────────────────────────────────────────


def next_run_after(
    cadence: str,
    day_of_week: int | None,
    day_of_month: int | None,
    hour_utc: int,
    after: datetime,
) -> datetime:
    """First scheduled instant strictly after ``after`` (UTC)."""
    after = after.astimezone(UTC)
    if cadence == "weekly":
        base = after.replace(hour=hour_utc, minute=0, second=0, microsecond=0)
        ahead = ((day_of_week or 0) - base.weekday()) % 7
        cand = base + timedelta(days=ahead)
        return cand if cand > after else cand + timedelta(days=7)
    dom = day_of_month or 1
    cand = after.replace(day=dom, hour=hour_utc, minute=0, second=0, microsecond=0)
    if cand > after:
        return cand
    year, month = (after.year + 1, 1) if after.month == 12 else (after.year, after.month + 1)
    return cand.replace(year=year, month=month)


def schedule_next_run(sched: ReportSchedule, after: datetime) -> datetime:
    return next_run_after(
        sched.cadence, sched.day_of_week, sched.day_of_month, sched.hour_utc, after
    )


# ── Rendering ───────────────────────────────────────────────────────────


def _csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    # Spreadsheet formula injection: a resource name is operator-typed.
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def render_csv(columns: tuple[str, ...], rows: list[dict[str, Any]]) -> str:
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_cell(row.get(c)) for c in columns])
    return out.getvalue()


def render_text(
    title: str, columns: tuple[str, ...], rows: list[dict[str, Any]], generated_at: datetime
) -> str:
    cells = [[_csv_cell(r.get(c)).replace("\n", " ") for c in columns] for r in rows]
    widths = [max([len(c)] + [len(r[i]) for r in cells]) for i, c in enumerate(columns)]
    lines = [
        title,
        f"Generated {generated_at.strftime('%Y-%m-%d %H:%M')} UTC",
        "",
        "  ".join(c.ljust(widths[i]) for i, c in enumerate(columns)),
        "  ".join("-" * w for w in widths),
    ]
    lines += ["  ".join(v.ljust(widths[i]) for i, v in enumerate(r)) for r in cells]
    if not cells:
        lines.append("(no rows)")
    return "\n".join(lines) + "\n"


# ── Delivery ────────────────────────────────────────────────────────────


async def _load_owner(db: AsyncSession, user_id: uuid.UUID | None) -> User | None:
    if user_id is None:
        return None
    owner = (
        await db.execute(
            select(User)
            .options(selectinload(User.groups).selectinload(Group.roles))
            .where(User.id == user_id)
        )
    ).scalar_one_or_none()
    if owner is not None:
        # Same grant set an interactive request sees (#65): an expired
        # time-bound grant stops counting, a live one still does.
        from app.api.deps import _load_time_bound_grants  # noqa: PLC0415

        await _load_time_bound_grants(db, owner)
    return owner


async def execute_schedule(db: AsyncSession, sched: ReportSchedule) -> tuple[str, str | None]:
    """Render and mail one schedule. Returns ``(status, error)`` with status
    ``ok`` / ``failed`` / ``denied``; never raises on a delivery problem.
    Stamps ``last_run_at`` / ``last_status`` / ``last_error`` (the caller
    commits)."""
    now = datetime.now(UTC)
    status, error = "ok", None
    try:
        kind = REPORT_KINDS.get(sched.report_kind)
        owner = await _load_owner(db, sched.owner_user_id)
        if kind is None:
            status, error = "failed", f"unknown report kind {sched.report_kind!r}"
        elif owner is None or not owner.is_active:
            # A deleted or deactivated owner stops the schedule for good:
            # it is disabled, not retried at every occurrence.
            status = "denied"
            error = (
                "the schedule owner is deactivated; schedule disabled"
                if owner is not None
                else "the schedule has no owner (the owning user was deleted); schedule disabled"
            )
            sched.enabled = False
            sched.next_run_at = None
        elif not user_has_permission(owner, *kind.permission):
            status = "denied"
            error = (
                f"the schedule owner no longer has '{kind.permission[0]}' on "
                f"'{kind.permission[1]}'"
            )
        else:
            error = await _render_and_send(db, sched, kind, now)
            if error is not None:
                status = "failed"
    except Exception as exc:  # noqa: BLE001 — a delivery crash is a run outcome
        logger.warning("report_schedule_run_failed", schedule=str(sched.id), error=str(exc))
        status, error = "failed", f"{type(exc).__name__}: {exc}"[:500]
    sched.last_run_at = now
    sched.last_status = status
    sched.last_error = error
    return status, error


async def _render_and_send(
    db: AsyncSession, sched: ReportSchedule, kind: ReportKind, now: datetime
) -> str | None:
    """Returns an error string, or None when the mail was handed to the relay."""
    targets = await audit_forward._load_targets()  # noqa: SLF001
    target = next(
        (
            t
            for t in targets
            if t.get("kind") == "smtp"
            and sched.smtp_target_id
            and t.get("id") == str(sched.smtp_target_id)
        ),
        None,
    )
    if target is None:
        return "the SMTP target is missing or disabled"
    recipients = [r for r in (sched.recipients or []) if isinstance(r, str) and is_valid_email(r)]
    if not recipients:
        return "the schedule has no valid recipients"

    rows = [r.model_dump() for r in await kind.compute(db)]
    text = render_text(kind.label, kind.columns, rows, now)
    attachments: list[tuple[str, str, bytes]] = []
    if sched.format == "csv":
        stamp = now.strftime("%Y%m%d")
        attachments.append(
            (f"{sched.report_kind}-{stamp}.csv", "csv", render_csv(kind.columns, rows).encode())
        )
    return await audit_forward.deliver_report_mail(
        target,
        recipients,
        f"SpatiumDDI report: {sched.name}",
        text,
        attachments,
    )
