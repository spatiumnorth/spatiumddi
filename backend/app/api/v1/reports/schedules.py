"""Scheduled report delivery by email (issue #4494).

CRUD for ``report_schedule`` rows plus "send now". Gated by the
``report_schedule`` permission (admin-level), and a caller can only
schedule a report they could open themselves: the report also needs the
read grant the on-demand endpoint takes, checked here at write time and
again for the owner on every run.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator
from sqlalchemy import func, select

from app.api.deps import DB
from app.core.permissions import require_permission, user_has_permission
from app.models.audit import AuditLog
from app.models.audit_forward import AuditForwardTarget
from app.models.auth import User
from app.models.report_schedule import ReportSchedule
from app.services.api_token_scopes import token_write
from app.services.report_schedules import (
    MAX_RECIPIENTS,
    REPORT_KINDS,
    execute_schedule,
    is_valid_email,
    schedule_next_run,
)

router = APIRouter()

SEND_NOW_COOLDOWN_S = 60

_READ = Depends(require_permission("read", "report_schedule"))
Writer = Annotated[User, Depends(require_permission("write", "report_schedule"))]
Deleter = Annotated[User, Depends(require_permission("delete", "report_schedule"))]

ReportKindName = Literal[
    "top_subnets_by_utilization",
    "top_owners_by_ip_count",
    "top_modified_resources",
    "top_dns_clients",
]


class ReportScheduleBody(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    report_kind: ReportKindName
    format: Literal["csv", "inline"] = "csv"
    cadence: Literal["weekly", "monthly"]
    day_of_week: int | None = Field(default=None, ge=0, le=6, description="0 = Monday")
    day_of_month: int | None = Field(default=None, ge=1, le=28)
    hour_utc: int = Field(default=8, ge=0, le=23)
    recipients: list[str] = Field(min_length=1, max_length=MAX_RECIPIENTS)
    smtp_target_id: uuid.UUID
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _strip_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        # The name is the mail Subject: no control characters (header injection).
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("name must not contain control characters")
        return v

    @field_validator("recipients")
    @classmethod
    def _recipients(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for addr in v:
            addr = addr.strip()
            if not is_valid_email(addr):
                raise ValueError(f"{addr!r} is not a valid email address")
            if addr.lower() not in {a.lower() for a in out}:
                out.append(addr)
        return out

    @model_validator(mode="after")
    def _cadence_fields(self) -> ReportScheduleBody:
        if self.cadence == "weekly":
            if self.day_of_week is None:
                raise ValueError("day_of_week is required for a weekly schedule")
            self.day_of_month = None
        else:
            if self.day_of_month is None:
                raise ValueError("day_of_month (1-28) is required for a monthly schedule")
            self.day_of_week = None
        return self


class ReportScheduleUpdate(BaseModel):
    """PATCH body: any subset of the writable fields. Merged onto the stored
    row and validated as a whole, so a cadence switch still needs its day."""

    model_config = {"extra": "forbid"}

    name: str | None = None
    report_kind: ReportKindName | None = None
    format: Literal["csv", "inline"] | None = None
    cadence: Literal["weekly", "monthly"] | None = None
    day_of_week: int | None = None
    day_of_month: int | None = None
    hour_utc: int | None = None
    recipients: list[str] | None = None
    smtp_target_id: uuid.UUID | None = None
    enabled: bool | None = None


class ReportScheduleRead(BaseModel):
    id: uuid.UUID
    name: str
    report_kind: str
    format: str
    cadence: str
    day_of_week: int | None
    day_of_month: int | None
    hour_utc: int
    recipients: list[str]
    smtp_target_id: uuid.UUID | None
    owner_user_id: uuid.UUID | None
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    last_status: str | None
    last_error: str | None
    created_at: datetime
    modified_at: datetime


class ReportScheduleList(BaseModel):
    total: int
    items: list[ReportScheduleRead]


class SendNowResult(BaseModel):
    status: str
    error: str | None


class ReportKindInfo(BaseModel):
    kind: str
    label: str
    permission: str


def _read(row: ReportSchedule) -> ReportScheduleRead:
    return ReportScheduleRead(
        id=row.id,
        name=row.name,
        report_kind=row.report_kind,
        format=row.format,
        cadence=row.cadence,
        day_of_week=row.day_of_week,
        day_of_month=row.day_of_month,
        hour_utc=row.hour_utc,
        recipients=list(row.recipients or []),
        smtp_target_id=row.smtp_target_id,
        owner_user_id=row.owner_user_id,
        enabled=row.enabled,
        next_run_at=row.next_run_at,
        last_run_at=row.last_run_at,
        last_status=row.last_status,
        last_error=row.last_error,
        created_at=row.created_at,
        modified_at=row.modified_at,
    )


def _snapshot(row: ReportSchedule) -> dict[str, Any]:
    return {
        "name": row.name,
        "report_kind": row.report_kind,
        "format": row.format,
        "cadence": row.cadence,
        "day_of_week": row.day_of_week,
        "day_of_month": row.day_of_month,
        "hour_utc": row.hour_utc,
        "recipients": list(row.recipients or []),
        "smtp_target_id": str(row.smtp_target_id) if row.smtp_target_id else None,
        "enabled": row.enabled,
    }


def _audit(
    db: DB,
    user: User,
    action: str,
    row: ReportSchedule,
    old: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action=action,
            resource_type="report_schedule",
            resource_id=str(row.id),
            resource_display=row.name,
            old_value=old,
            new_value=new,
        )
    )


async def _check_body(
    db: DB, user: User, body: ReportScheduleBody, *, self_id: uuid.UUID | None
) -> None:
    kind = REPORT_KINDS[body.report_kind]
    if not user_has_permission(user, *kind.permission):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Permission denied: need '{kind.permission[0]}' on '{kind.permission[1]}' "
            "to schedule this report",
        )
    target = await db.get(AuditForwardTarget, body.smtp_target_id)
    if target is None or target.kind != "smtp":
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "smtp_target_id must name an SMTP target"
        )
    clash_q = select(ReportSchedule.id).where(func.lower(ReportSchedule.name) == body.name.lower())
    if self_id is not None:
        clash_q = clash_q.where(ReportSchedule.id != self_id)
    clash = (await db.execute(clash_q)).first()
    if clash is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A schedule with that name already exists")


def _apply(row: ReportSchedule, body: ReportScheduleBody) -> None:
    row.name = body.name
    row.report_kind = body.report_kind
    row.format = body.format
    row.cadence = body.cadence
    row.day_of_week = body.day_of_week
    row.day_of_month = body.day_of_month
    row.hour_utc = body.hour_utc
    row.recipients = list(body.recipients)
    row.smtp_target_id = body.smtp_target_id
    row.enabled = body.enabled
    row.next_run_at = schedule_next_run(row, datetime.now(UTC)) if body.enabled else None


async def _get(db: DB, schedule_id: uuid.UUID) -> ReportSchedule:
    row = await db.get(ReportSchedule, schedule_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report schedule not found")
    return row


class SmtpTargetInfo(BaseModel):
    id: uuid.UUID
    name: str
    enabled: bool


@router.get("/schedules/smtp-targets", response_model=list[SmtpTargetInfo], dependencies=[_READ])
async def list_smtp_targets(db: DB) -> list[SmtpTargetInfo]:
    """The SMTP targets a schedule can send through (id + name only: the
    picker needs no host or credential, and Settings access is not implied)."""
    rows = (
        (
            await db.execute(
                select(AuditForwardTarget)
                .where(AuditForwardTarget.kind == "smtp")
                .order_by(AuditForwardTarget.name)
            )
        )
        .scalars()
        .all()
    )
    return [SmtpTargetInfo(id=r.id, name=r.name, enabled=r.enabled) for r in rows]


@router.get("/schedules/kinds", response_model=list[ReportKindInfo], dependencies=[_READ])
async def list_report_kinds() -> list[ReportKindInfo]:
    """Report kinds a schedule can name."""
    return [
        ReportKindInfo(kind=k, label=v.label, permission=f"{v.permission[0]}:{v.permission[1]}")
        for k, v in REPORT_KINDS.items()
    ]


@router.get("/schedules", response_model=ReportScheduleList, dependencies=[_READ])
async def list_report_schedules(
    db: DB,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> ReportScheduleList:
    total = (await db.execute(select(func.count()).select_from(ReportSchedule))).scalar_one()
    rows = (
        (
            await db.execute(
                select(ReportSchedule)
                .order_by(ReportSchedule.name, ReportSchedule.id)
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return ReportScheduleList(total=int(total), items=[_read(r) for r in rows])


@router.get("/schedules/{schedule_id}", response_model=ReportScheduleRead, dependencies=[_READ])
async def get_report_schedule(schedule_id: uuid.UUID, db: DB) -> ReportScheduleRead:
    return _read(await _get(db, schedule_id))


@router.post("/schedules", response_model=ReportScheduleRead, status_code=status.HTTP_201_CREATED)
@token_write("Creates a report schedule that emails reports on a timer")
async def create_report_schedule(
    body: ReportScheduleBody, db: DB, user: Writer
) -> ReportScheduleRead:
    await _check_body(db, user, body, self_id=None)
    row = ReportSchedule(owner_user_id=user.id)
    _apply(row, body)
    db.add(row)
    await db.flush()
    _audit(db, user, "create", row, new=_snapshot(row))
    await db.commit()
    await db.refresh(row)
    return _read(row)


@router.put("/schedules/{schedule_id}", response_model=ReportScheduleRead)
async def update_report_schedule(
    schedule_id: uuid.UUID, body: ReportScheduleBody, db: DB, user: Writer
) -> ReportScheduleRead:
    row = await _get(db, schedule_id)
    await _check_body(db, user, body, self_id=row.id)
    old = _snapshot(row)
    # Whoever edits a schedule takes it over: reports render with the
    # current owner's permissions, so a saved edit is the owner's assertion.
    row.owner_user_id = user.id
    _apply(row, body)
    _audit(db, user, "update", row, old=old, new=_snapshot(row))
    await db.commit()
    await db.refresh(row)
    return _read(row)


@router.patch("/schedules/{schedule_id}", response_model=ReportScheduleRead)
async def patch_report_schedule(
    schedule_id: uuid.UUID, patch: ReportScheduleUpdate, db: DB, user: Writer
) -> ReportScheduleRead:
    """Update only the fields sent, so an edit made from a stale copy of the
    row cannot put back what another client saved since."""
    row = await _get(db, schedule_id)
    sent = patch.model_dump(exclude_unset=True)
    merged: dict[str, Any] = {
        "name": row.name,
        "report_kind": row.report_kind,
        "format": row.format,
        "cadence": row.cadence,
        "day_of_week": row.day_of_week,
        "day_of_month": row.day_of_month,
        "hour_utc": row.hour_utc,
        "recipients": list(row.recipients),
        "smtp_target_id": row.smtp_target_id,
        "enabled": row.enabled,
    }
    for key, val in sent.items():
        # Only the two day fields are nullable; null elsewhere is a bad body.
        if val is None and key not in ("day_of_week", "day_of_month"):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"{key} must not be null")
        merged[key] = val
    try:
        body = ReportScheduleBody.model_validate(merged)
    except ValidationError as e:
        raise RequestValidationError(e.errors()) from e
    await _check_body(db, user, body, self_id=row.id)
    old = _snapshot(row)
    row.owner_user_id = user.id
    _apply(row, body)
    _audit(db, user, "update", row, old=old, new=_snapshot(row))
    await db.commit()
    await db.refresh(row)
    return _read(row)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_report_schedule(schedule_id: uuid.UUID, db: DB, user: Deleter) -> None:
    row = await _get(db, schedule_id)
    _audit(db, user, "delete", row, old=_snapshot(row))
    await db.delete(row)
    await db.commit()


@router.post("/schedules/{schedule_id}/send-now", response_model=SendNowResult)
@token_write("Sends a report by email to the schedule's recipients (outbound)")
async def send_report_schedule_now(schedule_id: uuid.UUID, db: DB, user: Writer) -> SendNowResult:
    """Send the report now, to the schedule's recipients, rendered with the
    owner's permissions. Does not move the next scheduled run."""
    row = await _get(db, schedule_id)
    # Cooldown: Send now mails real recipients, so it is not a spam relay.
    if row.last_run_at is not None:
        wait = SEND_NOW_COOLDOWN_S - (datetime.now(UTC) - row.last_run_at).total_seconds()
        if wait > 0:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                f"This schedule ran moments ago; try again in {int(wait) + 1} s",
                headers={"Retry-After": str(int(wait) + 1)},
            )
    result, error = await execute_schedule(db, row)
    _audit(
        db,
        user,
        "report_schedule_run",
        row,
        new={"trigger": "manual", "status": result, "error": error},
    )
    await db.commit()
    return SendNowResult(status=result, error=error)
