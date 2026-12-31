"""A calendar's address can carry its token: audit rows hold scheme and host
only, and rows written whole before are masked when read or forwarded."""

from __future__ import annotations

import json

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.services.audit_redact import redact_audit_payload
from app.services.event_publisher import _serialize_audit
from tests.test_audit_details_2009 import _admin

_FIRST = "https://cal.example/ical/PLANT-path1/basic.ics?token=PLANT-q1"
_SECOND = "https://cal.example/ical/PLANT-path2/basic.ics?token=PLANT-q2"


async def test_calendar_rows_are_written_without_the_token(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/wake-scheduler/calendars",
        headers=h,
        json={"name": "cal", "kind": "ical_url", "url": _FIRST, "enabled": False},
    )
    assert r.status_code == 201, r.text
    r = await client.patch(
        f"/api/v1/wake-scheduler/calendars/{r.json()['id']}", headers=h, json={"url": _SECOND}
    )
    assert r.status_code == 200, r.text

    rows = (
        (await db_session.execute(select(AuditLog).where(AuditLog.resource_type == "wol_calendar")))
        .scalars()
        .all()
    )
    assert len(rows) == 2
    stored = {row.action: row.new_value for row in rows}
    assert "PLANT-" not in json.dumps(stored)
    assert stored["create"]["url"] == "https://cal.example/…"
    assert stored["update"] == {"url": "https://cal.example/…", "url_changed": True}


async def test_rows_already_written_are_masked_when_read_and_forwarded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    row = AuditLog(
        action="create",
        resource_type="wol_calendar",
        resource_id="1",
        resource_display="cal",
        user_display_name="a",
        auth_source="local",
        result="success",
        new_value={"url": _FIRST},
    )
    other = AuditLog(
        action="create",
        resource_type="thing",
        resource_id="2",
        resource_display="t",
        user_display_name="a",
        auth_source="local",
        result="success",
        new_value={"url": "https://docs.example/a/page"},
    )
    db_session.add_all([row, other])
    await db_session.commit()

    r = await client.get(f"/api/v1/audit/{row.id}", headers=h)
    assert r.json()["new_value"]["url"] == "https://cal.example/…"
    r = await client.get(f"/api/v1/audit/{other.id}", headers=h)
    assert r.json()["new_value"]["url"] == "https://docs.example/a/page"

    flat = redact_audit_payload({"resource_type": "wol_calendar", "new_value": {"url": _FIRST}})
    nested = redact_audit_payload(
        {"resource": {"type": "wol_calendar"}, "new_value": {"url": _FIRST}}
    )
    event = _serialize_audit(row, "x.created")
    for payload in (flat, nested, event):
        assert payload["new_value"]["url"] == "https://cal.example/…"
    await db_session.refresh(row)
    assert row.new_value == {"url": _FIRST}, "the stored row is never rewritten"
