"""Sync now answers itself when the calendar's server does not (#6946).

The web server ends a request after 60 s, so the request may not wait that
long for the feed.
"""

from __future__ import annotations

import asyncio
import importlib

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.wol_schedule import WolCalendar
from app.services.wol_scheduler import calendar_sync
from tests.test_wol_scheduler_api import _superadmin

# The package binds ``router`` to the APIRouter, so the module is asked for by name.
wol_router = importlib.import_module("app.api.v1.wol_schedules.router")


async def test_sync_now_gives_up_and_says_so(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, token = await _superadmin(db_session)
    row = WolCalendar(name="holidays", kind="ical_url", url="https://calendar.example.com/a.ics")
    db_session.add(row)
    await db_session.commit()

    async def _slow(_url: str, **_kw: object) -> str:
        await asyncio.sleep(3)
        return "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"

    monkeypatch.setattr(calendar_sync, "fetch_ical_url", _slow)
    monkeypatch.setattr(wol_router, "SYNC_NOW_FETCH_SECONDS", 0.2, raising=False)

    r = await client.post(
        f"/api/v1/wake-scheduler/calendars/{row.id}/sync-now",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 502, r.text
    await db_session.refresh(row)
    assert row.last_sync_status == "error"


def test_the_deadline_is_under_the_web_servers_limit() -> None:
    assert wol_router.SYNC_NOW_FETCH_SECONDS < 60
