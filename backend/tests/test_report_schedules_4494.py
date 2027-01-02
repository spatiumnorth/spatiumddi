"""Scheduled report email (#4494): API, rendering, permissions, atomic claim."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.audit_forward import AuditForwardTarget
from app.models.auth import Group, Role, User
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.report_schedule import ReportSchedule
from app.services import audit_forward, feature_modules
from app.services.ai.tools.reports import FindReportSchedulesArgs, find_report_schedules
from app.services.report_schedules import next_run_after, render_csv
from app.tasks import report_schedules as task

BASE = "/api/v1/reports/schedules"


@pytest_asyncio.fixture(autouse=True)
async def _reset_module_cache():
    feature_modules.invalidate_cache()
    yield
    feature_modules.invalidate_cache()


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    async def fake_send(host, port, security, user, pw, frm, to, subject, body, **kw):
        sent.append({"to": to, "subject": subject, "body": body, **kw})

    monkeypatch.setattr(audit_forward, "_send_smtp", fake_send)
    return sent


async def _user(db: AsyncSession, perms: list[dict[str, str]] | None, *, admin: bool = False):
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=admin,
    )
    if perms is not None:
        role = Role(name=f"r-{uuid.uuid4().hex[:8]}", permissions=perms)
        group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
        group.roles = [role]
        u.groups = [group]
        db.add_all([role, group])
    db.add(u)
    await db.flush()
    return u, {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _smtp_target(db: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> AuditForwardTarget:
    t = AuditForwardTarget(
        name=f"smtp-{uuid.uuid4().hex[:6]}",
        kind="smtp",
        smtp_host="mail.example.net",
        smtp_from_address="ddi@example.net",
        smtp_to_addresses=["x@example.net"],
    )
    db.add(t)
    await db.flush()
    await db.commit()

    async def fake_targets():
        return [
            {
                "id": str(t.id),
                "name": t.name,
                "kind": "smtp",
                "smtp_host": "mail.example.net",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_username": "",
                "smtp_password": "",
                "smtp_from_address": "ddi@example.net",
                "smtp_reply_to": None,
            }
        ]

    monkeypatch.setattr(audit_forward, "_load_targets", fake_targets)
    return t


def _body(target: AuditForwardTarget, **over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": "Weekly subnets",
        "report_kind": "top_subnets_by_utilization",
        "cadence": "weekly",
        "day_of_week": 0,
        "hour_utc": 6,
        "recipients": ["ops@example.com"],
        "smtp_target_id": str(target.id),
    }
    body.update(over)
    return body


# ── cadence ─────────────────────────────────────────────────────────────


def test_next_run_weekly_and_monthly():
    wed = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)  # a Wednesday
    assert next_run_after("weekly", 0, None, 6, wed) == datetime(2026, 12, 14, 6, tzinfo=UTC)
    assert next_run_after("weekly", 2, None, 12, wed) == datetime(2026, 12, 9, 12, tzinfo=UTC)
    # Same weekday and hour already passed -> next week, never "now".
    assert next_run_after("weekly", 2, None, 10, wed) == datetime(2026, 12, 16, 10, tzinfo=UTC)
    assert next_run_after("monthly", None, 15, 8, wed) == datetime(2026, 12, 15, 8, tzinfo=UTC)
    assert next_run_after("monthly", None, 1, 8, wed) == datetime(2027, 1, 1, 8, tzinfo=UTC)


def test_csv_escapes_formula_cells():
    out = render_csv(("a",), [{"a": "=HYPERLINK(1)"}, {"a": "ok"}])
    assert "'=HYPERLINK(1)" in out and "\r\nok\r\n" in out


def test_emailed_csv_neutralises_every_formula_leader():
    # render_csv is what the scheduled email attaches (_render_attachments).
    leaders = ["=1+1", "+1", "-1+2", "@SUM(A1)", "\tx", "\rx"]
    out = render_csv(("a",), [{"a": v} for v in leaders])
    for v in leaders:
        assert "'" + v in out
    assert "\r\n=" not in out and "\r\n+" not in out and "\r\n@" not in out


# ── API ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_crud_audit_and_validation(client: AsyncClient, db_session, monkeypatch):
    _, h = await _user(db_session, None, admin=True)
    t = await _smtp_target(db_session, monkeypatch)

    r = await client.post(BASE, json=_body(t), headers=h)
    assert r.status_code == 201, r.text
    row = r.json()
    assert row["next_run_at"] and row["last_status"] is None and row["enabled"] is True
    sid = row["id"]

    # Same name (any case) -> 409.
    assert (
        await client.post(BASE, json=_body(t, name="WEEKLY SUBNETS"), headers=h)
    ).status_code == 409
    for bad in (
        {"recipients": ["not-an-email"]},
        {"recipients": ["a@b.com\r\nBcc: x@y.com"]},
        {"recipients": []},
        {"cadence": "monthly"},  # needs day_of_month
        {"cadence": "weekly", "day_of_week": None},
        {"hour_utc": 24},
        {"report_kind": "nope"},
        {"smtp_target_id": str(uuid.uuid4())},
    ):
        assert (
            await client.post(BASE, json=_body(t, name="x", **bad), headers=h)
        ).status_code == 422

    r = await client.put(
        f"{BASE}/{sid}",
        json=_body(t, cadence="monthly", day_of_month=3, day_of_week=None, enabled=False),
        headers=h,
    )
    assert r.status_code == 200 and r.json()["next_run_at"] is None
    r = await client.get(BASE, headers=h)
    assert r.json()["total"] == 1
    assert (await client.get(BASE, params={"limit": 0}, headers=h)).status_code == 422
    assert (await client.get(BASE, params={"limit": 201}, headers=h)).status_code == 422
    assert (await client.delete(f"{BASE}/{sid}", headers=h)).status_code == 204
    assert (await client.get(f"{BASE}/{sid}", headers=h)).status_code == 404

    actions = (
        (
            await db_session.execute(
                select(AuditLog.action).where(AuditLog.resource_type == "report_schedule")
            )
        )
        .scalars()
        .all()
    )
    assert sorted(actions) == ["create", "delete", "update"]


@pytest.mark.asyncio
async def test_patch_updates_only_sent_fields(client: AsyncClient, db_session, monkeypatch):
    _, h = await _user(db_session, None, admin=True)
    t = await _smtp_target(db_session, monkeypatch)
    sid = (await client.post(BASE, json=_body(t), headers=h)).json()["id"]
    before = (await client.get(f"{BASE}/{sid}", headers=h)).json()

    r = await client.patch(f"{BASE}/{sid}", json={"hour_utc": 5}, headers=h)
    assert r.status_code == 200, r.text
    after = r.json()
    assert after["hour_utc"] == 5
    for k in ("name", "recipients", "cadence", "day_of_week", "format", "report_kind"):
        assert after[k] == before[k]

    # Cadence switch needs its day; with it, the other day is cleared.
    assert (
        await client.patch(f"{BASE}/{sid}", json={"cadence": "monthly"}, headers=h)
    ).status_code == 422
    r = await client.patch(
        f"{BASE}/{sid}", json={"cadence": "monthly", "day_of_month": 4}, headers=h
    )
    assert r.status_code == 200 and r.json()["day_of_week"] is None
    for bad in ({"name": None}, {"hour_utc": 99}, {"bogus": 1}, {"recipients": ["x"]}):
        assert (await client.patch(f"{BASE}/{sid}", json=bad, headers=h)).status_code == 422
    assert (
        await client.patch(f"{BASE}/{uuid.uuid4()}", json={"hour_utc": 1}, headers=h)
    ).status_code == 404


@pytest.mark.asyncio
async def test_rbac(client: AsyncClient, db_session, monkeypatch):
    t = await _smtp_target(db_session, monkeypatch)
    _, none_h = await _user(db_session, [])
    _, read_h = await _user(db_session, [{"action": "read", "resource_type": "report_schedule"}])
    _, writer_h = await _user(
        db_session,
        [
            {"action": "read", "resource_type": "report_schedule"},
            {"action": "write", "resource_type": "report_schedule"},
        ],
    )
    assert (await client.get(BASE, headers=none_h)).status_code == 403
    assert (await client.get(BASE, headers=read_h)).status_code == 200
    assert (await client.post(BASE, json=_body(t), headers=read_h)).status_code == 403
    # Writer without read on the report's own resource cannot schedule it.
    assert (await client.post(BASE, json=_body(t), headers=writer_h)).status_code == 403


@pytest.mark.asyncio
async def test_send_now_renders_with_owner_permissions(
    client: AsyncClient, db_session, monkeypatch, mails
):
    t = await _smtp_target(db_session, monkeypatch)
    space = IPSpace(name="s")
    db_session.add(space)
    await db_session.flush()
    blk = IPBlock(space_id=space.id, network="10.0.0.0/8", name="blk")
    db_session.add(blk)
    await db_session.flush()
    db_session.add(
        Subnet(space_id=space.id, block_id=blk.id, network="10.9.0.0/24", name="Lab LAN")
    )
    await db_session.flush()
    await db_session.commit()
    owner, oh = await _user(
        db_session,
        [
            {"action": "write", "resource_type": "report_schedule"},
            {"action": "read", "resource_type": "subnet"},
        ],
    )
    r = await client.post(BASE, json=_body(t), headers=oh)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]

    r = await client.post(f"{BASE}/{sid}/send-now", headers=oh)
    assert r.json() == {"status": "ok", "error": None}
    assert len(mails) == 1
    m = mails[0]
    assert m["to"] == ["ops@example.com"] and "Lab LAN" in m["body"]
    fname, subtype, data = m["attachments"][0]
    assert fname.startswith("top_subnets_by_utilization-") and subtype == "csv"
    assert b"Lab LAN" in data

    # Owner loses the read grant: the run is refused, nothing is mailed.
    owner_row = (await db_session.execute(select(User).where(User.id == owner.id))).scalar_one()
    for g in owner_row.groups:
        for role in g.roles:
            role.permissions = [
                {"action": "write", "resource_type": "report_schedule"},
                {"action": "read", "resource_type": "report_schedule"},
            ]
    await _clear_cooldown(db_session, sid)
    r = await client.post(f"{BASE}/{sid}/send-now", headers=oh)
    assert r.json()["status"] == "denied"
    assert len(mails) == 1
    got = (await client.get(f"{BASE}/{sid}", headers=oh)).json()
    assert got["last_status"] == "denied" and "subnet" in got["last_error"]


@pytest.mark.asyncio
async def test_inline_format_has_no_attachment(client, db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    _, h = await _user(db_session, None, admin=True)
    sid = (await client.post(BASE, json=_body(t, format="inline"), headers=h)).json()["id"]
    await client.post(f"{BASE}/{sid}/send-now", headers=h)
    assert mails[0]["attachments"] == []


@pytest.mark.asyncio
async def test_deleted_smtp_target_fails_visibly(client, db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    _, h = await _user(db_session, None, admin=True)
    sid = (await client.post(BASE, json=_body(t), headers=h)).json()["id"]
    monkeypatch.setattr(audit_forward, "_load_targets", lambda: _empty())
    r = await client.post(f"{BASE}/{sid}/send-now", headers=h)
    assert r.json()["status"] == "failed" and "SMTP target" in r.json()["error"]
    assert mails == []


async def _empty():
    return []


async def _clear_cooldown(db: AsyncSession, sid: str) -> None:
    await db.commit()
    db.expire_all()
    row = await db.get(ReportSchedule, uuid.UUID(sid))
    row.last_run_at = None
    await db.commit()


@pytest.mark.asyncio
async def test_send_now_cooldown_and_subject_validation(client, db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    _, h = await _user(db_session, None, admin=True)
    bad = await client.post(BASE, json=_body(t, name="x\r\nBcc: evil@example.org"), headers=h)
    assert bad.status_code == 422
    sid = (await client.post(BASE, json=_body(t), headers=h)).json()["id"]
    assert (await client.post(f"{BASE}/{sid}/send-now", headers=h)).status_code == 200
    again = await client.post(f"{BASE}/{sid}/send-now", headers=h)
    assert again.status_code == 429 and "Retry-After" in again.headers
    assert len(mails) == 1


@pytest.mark.asyncio
async def test_inactive_or_deleted_owner_disables_schedule(db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    admin, _ = await _user(db_session, None, admin=True)
    admin_id = admin.id
    await db_session.commit()
    sid = await _due_schedule(db_session, t, admin)
    admin.is_active = False
    await db_session.commit()
    assert (await task._sweep())["failed"] == 1
    db_session.expire_all()
    row = await db_session.get(ReportSchedule, sid)
    assert row.last_status == "denied" and row.enabled is False and row.next_run_at is None
    assert mails == []

    # Owner row deleted (owner_user_id SET NULL): same outcome.
    admin = await db_session.get(User, admin_id)
    await db_session.refresh(admin)
    await db_session.refresh(t)
    sid2 = await _due_schedule(db_session, t, admin, "orphan")
    row2 = await db_session.get(ReportSchedule, sid2)
    row2.owner_user_id = None
    await db_session.commit()
    await task._sweep()
    db_session.expire_all()
    row2 = await db_session.get(ReportSchedule, sid2)
    assert row2.enabled is False and mails == []


@pytest.mark.asyncio
async def test_sweep_skips_in_maintenance_mode(db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    admin, _ = await _user(db_session, None, admin=True)
    await db_session.commit()
    await _due_schedule(db_session, t, admin)

    async def on(_db):
        return True

    monkeypatch.setattr(task, "is_maintenance_mode", on)
    assert (await task._sweep())["due"] == 0 and mails == []


# ── sweep: claim is atomic ──────────────────────────────────────────────


async def _due_schedule(
    db: AsyncSession, t: AuditForwardTarget, admin: User, name: str = "due"
) -> uuid.UUID:
    row = ReportSchedule(
        name=name,
        report_kind="top_dns_clients",
        format="csv",
        cadence="weekly",
        day_of_week=1,
        hour_utc=3,
        recipients=["a@example.com"],
        smtp_target_id=t.id,
        owner_user_id=admin.id,
        enabled=True,
        next_run_at=datetime.now(UTC) - timedelta(minutes=5),
    )
    db.add(row)
    await db.flush()
    rid = row.id
    await db.commit()
    return rid


@pytest.mark.asyncio
async def test_sweep_sends_once_even_when_run_twice_concurrently(db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    admin, _ = await _user(db_session, None, admin=True)
    await db_session.commit()
    sid = await _due_schedule(db_session, t, admin)

    results = await asyncio.gather(task._sweep(), task._sweep())
    assert len(mails) == 1
    assert sum(r["sent"] for r in results) == 1

    db_session.expire_all()
    row = await db_session.get(ReportSchedule, sid)
    assert row.last_status == "ok" and row.next_run_at > datetime.now(UTC)
    # A third pass finds nothing due.
    assert (await task._sweep())["due"] == 0 and len(mails) == 1
    audit = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == "report_schedule_run")))
        .scalars()
        .all()
    )
    assert len(audit) == 1


@pytest.mark.asyncio
async def test_sweep_skips_disabled_and_future(db_session, monkeypatch, mails):
    t = await _smtp_target(db_session, monkeypatch)
    admin, _ = await _user(db_session, None, admin=True)
    await db_session.commit()
    sid = await _due_schedule(db_session, t, admin)
    row = await db_session.get(ReportSchedule, sid)
    row.enabled = False
    await db_session.commit()
    assert (await task._sweep())["due"] == 0
    row.enabled = True
    row.next_run_at = datetime.now(UTC) + timedelta(hours=1)
    await db_session.commit()
    assert (await task._sweep())["due"] == 0 and mails == []


# ── MCP ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_find_report_schedules_tool(db_session, monkeypatch):
    t = await _smtp_target(db_session, monkeypatch)
    admin, _ = await _user(db_session, None, admin=True)
    await db_session.commit()
    await _due_schedule(db_session, t, admin)
    out = await find_report_schedules(db_session, admin, FindReportSchedulesArgs())
    assert [r["name"] for r in out] == ["due"] and out[0]["recipients"] == ["a@example.com"]
