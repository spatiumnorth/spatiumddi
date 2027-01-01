"""#6681: every mail carries ``Date`` and ``Message-ID``."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Any

import pytest

from app.services.audit_forward import _send_smtp


class _Smtp:
    sent: list[EmailMessage] = []

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        pass

    def __enter__(self) -> _Smtp:
        return self

    def __exit__(self, *_exc: object) -> None:
        pass

    def ehlo(self) -> None:
        pass

    def send_message(self, msg: EmailMessage) -> None:
        self.sent.append(msg)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sender", "domain"),
    [
        pytest.param("ddi@example.com", "example.com", id="bare"),
        pytest.param("SpatiumDDI <ddi@example.org>", "example.org", id="display-name"),
        pytest.param("ddi@bücher.example", "xn--bcher-kva.example", id="idn"),
        pytest.param("ddi", "spatiumddi.invalid", id="no-domain"),
    ],
)
async def test_mail_has_date_and_message_id(
    monkeypatch: pytest.MonkeyPatch, sender: str, domain: str
) -> None:
    monkeypatch.setattr(smtplib, "SMTP", _Smtp)
    monkeypatch.setattr(_Smtp, "sent", [])

    for _ in range(2):
        await _send_smtp(
            "relay", 25, "none", "", "", sender, ["ops@example.com"], "subject", "body"
        )

    first, second = _Smtp.sent
    assert parsedate_to_datetime(first["Date"]).tzinfo is not None
    assert first["Message-ID"].startswith("<")
    assert first["Message-ID"].endswith(f"@{domain}>")
    assert first["Message-ID"] != second["Message-ID"]
