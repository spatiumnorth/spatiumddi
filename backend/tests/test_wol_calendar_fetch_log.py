"""A calendar address can carry its credential in the path or query, so a
failed fetch leaves neither in the log, the raised error or the audit row."""

from __future__ import annotations

import logging
import uuid

import httpx
import pytest
import requests
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.core import safe_fetch
from app.models.wol_schedule import WolCalendar
from app.services.wol_scheduler import calendar_sync

pytestmark = pytest.mark.asyncio

_URL = "https://cal.example.test/ical/MARKPATH/basic.ics?token=MARKQUERY"
_HOP = "https://other.example.test/MARKHOP/x.ics?t=MARKHOPQ"


async def _calendar(db: AsyncSession, kind: str = "ical_url") -> WolCalendar:
    cal = WolCalendar(name=f"c-{uuid.uuid4().hex[:6]}", kind=kind, url=_URL)
    db.add(cal)
    await db.commit()
    return cal


def _assert_clean(*texts: str) -> None:
    for text in texts:
        assert "MARK" not in text, text


@pytest.mark.parametrize("answer", ["status", "redirect", "timeout", "parse"])
async def test_a_failed_ical_fetch_logs_no_address(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    answer: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if answer == "timeout":
            raise httpx.ConnectTimeout(f"timed out for {request.url}", request=request)
        if answer == "redirect" and request.url.host == "cal.example.test":
            return httpx.Response(302, headers={"location": _HOP})
        if answer == "parse":
            return httpx.Response(200, text=f"not a calendar {_URL}")
        return httpx.Response(404)

    monkeypatch.setattr(safe_fetch, "guard_url", lambda *a, **k: None)
    monkeypatch.setattr(safe_fetch, "GuardedTransport", lambda **k: httpx.MockTransport(handler))
    cal = await _calendar(db_session)
    caplog.set_level(logging.INFO, logger="httpx")

    raised = ""
    with capture_logs() as logs:
        try:
            await calendar_sync.sync_calendar(db_session, cal)
        except httpx.HTTPError as exc:
            raised = f"{exc!r} {exc.__cause__!r}"

    assert bool(raised) == (answer != "parse")
    assert any(e["event"].startswith("wol_calendar_") for e in logs)
    _assert_clean(str(logs), caplog.text, raised)


@pytest.mark.parametrize(
    "error",
    [
        requests.ConnectionError(f"Max retries exceeded with url: {_URL}"),
        RuntimeError(f"AuthorizationError at '{_HOP}', reason Unauthorized"),
    ],
)
async def test_a_failed_caldav_fetch_logs_no_address(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    async def _fail(*a: object, **k: object) -> None:
        raise error

    monkeypatch.setattr(calendar_sync, "_load_events_for_calendar", _fail)
    cal = await _calendar(db_session, "caldav")

    raised = ""
    with capture_logs() as logs:
        try:
            await calendar_sync.sync_calendar(db_session, cal)
        except httpx.HTTPError as exc:
            raised = repr(exc)

    assert any(e["event"].startswith("wol_calendar_") for e in logs)
    _assert_clean(str(logs), raised)
