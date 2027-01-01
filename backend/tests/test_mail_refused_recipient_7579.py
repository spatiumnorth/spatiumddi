"""#7579 — a mail server that refuses one of several recipients is reported."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import audit_forward, forward_status

from .test_forward_target_secrets_at_rest import _TARGETS, _admin

_REFUSED = {"oncall@pager.example.net": (550, b"5.7.54 SMTP; Unable to relay recipient")}


class _Smtp:
    sent = 0

    def __init__(self, host: str, port: int, timeout: int) -> None:
        pass

    def __enter__(self) -> _Smtp:
        return self

    def __exit__(self, *_exc: object) -> None:
        pass

    def ehlo(self) -> None:
        pass

    def send_message(self, msg: EmailMessage) -> dict[str, tuple[int, bytes]]:
        type(self).sent += 1
        return _REFUSED


@pytest.mark.asyncio
async def test_part_delivery_names_the_refused_and_is_not_sent_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(smtplib, "SMTP", _Smtp)
    monkeypatch.setattr(_Smtp, "sent", 0)
    reported: list[dict[str, Any]] = []
    monkeypatch.setattr(
        forward_status, "report", lambda target, **kw: reported.append(kw), raising=True
    )
    target = {
        "name": "mail",
        "kind": "smtp",
        "smtp_host": "relay",
        "smtp_port": 25,
        "smtp_security": "none",
        "smtp_from_address": "ddi@example.test",
        "smtp_to_addresses": ["ops@example.test", "oncall@pager.example.net"],
    }
    reasons: list[str] = []

    outcome = await audit_forward._deliver_to_target(target, {"action": "x"}, reasons)

    # DELIVERED: no caller sends it a second time to those who have it.
    assert outcome == audit_forward.DELIVERED
    assert _Smtp.sent == 1
    assert reported == [{"ok": False, "error": reasons[0]}]
    assert "oncall@pager.example.net (550 5.7.54" in reasons[0]
    assert "ops@example.test" not in reasons[0]


@pytest.mark.asyncio
async def test_test_button_and_row_say_who_was_refused(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(smtplib, "SMTP", _Smtp)
    h = await _admin(db_session)
    created = (
        await client.post(
            _TARGETS,
            headers=h,
            json={
                "name": "mail",
                "enabled": False,
                "kind": "smtp",
                "smtp_host": "relay.example.test",
                "smtp_security": "none",
                "smtp_from_address": "ddi@example.test",
                "smtp_to_addresses": ["ops@example.test", "oncall@pager.example.net"],
            },
        )
    ).json()

    resp = await client.post(f"{_TARGETS}/{created['id']}/test", headers=h)

    assert resp.status_code == 502, resp.text
    assert "oncall@pager.example.net" in resp.json()["detail"]
    row = next(
        t for t in (await client.get(_TARGETS, headers=h)).json() if t["id"] == created["id"]
    )
    assert row["delivery_state"] == "failing"
    assert "oncall@pager.example.net" in row["last_error"]
