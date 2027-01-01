"""#6069 — an event sent to a forward target carries the row's source address.

The end-to-end tests sign in with a wrong password and read what arrives on a
real local listener; the rest cover the per-format address keys.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.audit import AuditLog
from app.models.audit_forward import AuditForwardTarget
from app.services import audit_forward as svc

from .test_forward_target_secrets_at_rest import _TARGETS, _admin

_FORMATS = ["rfc5424_json", "rfc5424_cef", "rfc5424_leef", "rfc3164", "json_lines"]

# The address the ASGI test client connects from.
_CLIENT = "127.0.0.1"


@asynccontextmanager
async def _listener(http: bool) -> AsyncIterator[tuple[int, asyncio.Queue[str]]]:
    """A TCP listener on loopback. Queues each syslog line, or each HTTP body."""
    received: asyncio.Queue[str] = asyncio.Queue()

    async def _serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if http:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").lower()
            length = int(head.split("content-length:")[1].split("\r\n")[0])
            received.put_nowait((await reader.readexactly(length)).decode())
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        else:
            while line := await reader.readline():
                received.put_nowait(line.decode().rstrip("\n"))
        writer.close()

    server = await asyncio.start_server(_serve, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1], received


async def _failed_signin(client: AsyncClient, db: AsyncSession) -> None:
    """Sign in with an unknown name and deliver what the commit handed to
    audit forwarding, through the stored targets."""
    captured: list = []

    @asynccontextmanager
    async def _same_session() -> AsyncIterator[AsyncSession]:
        yield db

    with patch.object(svc, "dispatch", new=lambda _n, factory, **_kw: captured.append(factory)):
        resp = await client.post(
            "/api/v1/auth/login",
            json={"username": f"nobody-{uuid.uuid4().hex[:8]}", "password": "wrong-password"},
        )
    assert resp.status_code == 401, resp.text
    assert captured
    svc.targets_cache.invalidate()
    with patch.object(svc, "_ephemeral_session", _same_session):
        for factory in captured:
            await factory()


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", _FORMATS)
async def test_syslog_event_carries_the_source_address(
    client: AsyncClient, db_session: AsyncSession, fmt: str
) -> None:
    async with _listener(http=False) as (port, received):
        db_session.add(
            AuditForwardTarget(
                name="siem",
                enabled=True,
                kind="syslog",
                format=fmt,
                host="127.0.0.1",
                port=port,
                protocol="tcp",
                facility=16,
            )
        )
        await db_session.commit()
        await _failed_signin(client, db_session)
        line = await asyncio.wait_for(received.get(), 5)

    if fmt == "rfc5424_cef":
        assert f" src={_CLIENT} " in line
    elif fmt == "rfc5424_leef":
        assert f"^src={_CLIENT}^" in line
    else:
        assert json.loads(line[line.index("{") :])["source_ip"] == _CLIENT


@pytest.mark.asyncio
@pytest.mark.parametrize("flavor", ["generic", "slack", "teams", "discord"])
async def test_webhook_event_carries_the_source_address(
    client: AsyncClient, db_session: AsyncSession, flavor: str
) -> None:
    async with _listener(http=True) as (port, received):
        db_session.add(
            AuditForwardTarget(
                name="hook",
                enabled=True,
                kind="webhook",
                webhook_flavor=flavor,
                url_encrypted=encrypt_str(f"http://127.0.0.1:{port}/in"),
            )
        )
        await db_session.commit()
        await _failed_signin(client, db_session)
        body = await asyncio.wait_for(received.get(), 5)

    if flavor == "generic":
        assert json.loads(body)["source_ip"] == _CLIENT
    else:
        assert f"from {_CLIENT}" in body


@pytest.mark.asyncio
async def test_test_button_event_carries_the_callers_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    async with _listener(http=False) as (port, received):
        created = await client.post(
            _TARGETS,
            headers=headers,
            json={
                "name": "probe",
                "enabled": False,
                "kind": "syslog",
                "format": "json_lines",
                "host": "127.0.0.1",
                "port": port,
                "protocol": "tcp",
            },
        )
        resp = await client.post(f"{_TARGETS}/{created.json()['id']}/test", headers=headers)
        assert resp.status_code == 200, resp.text
        line = await asyncio.wait_for(received.get(), 5)
    assert json.loads(line)["source_ip"] == _CLIENT


def _row(source_ip: str | None) -> dict:
    return svc._serialize(  # noqa: SLF001
        AuditLog(
            id=uuid.uuid4(),
            action="login",
            resource_type="user",
            resource_id="",
            resource_display="nobody",
            result="failure",
            user_display_name="nobody",
            auth_source="local",
            source_ip=source_ip,
        )
    )


def test_ipv6_address_uses_cef_custom_field_and_leef_src() -> None:
    payload = _row("2001:db8::7")
    cef = svc.render_for_target("rfc5424_cef", 16, payload)
    assert " c6a2Label=Source IPv6 Address c6a2=2001:db8::7 " in cef
    assert " src=" not in cef
    assert "^src=2001:db8::7^" in svc.render_for_target("rfc5424_leef", 16, payload)


def test_ipv6_zone_id_is_dropped_from_the_address_keys() -> None:
    payload = _row("fe80::1%eth0")
    assert " c6a2=fe80::1 " in svc.render_for_target("rfc5424_cef", 16, payload)
    assert "^src=fe80::1^" in svc.render_for_target("rfc5424_leef", 16, payload)


@pytest.mark.parametrize("source_ip", [None, "", "unknown"])
def test_no_usable_address_leaves_the_address_keys_out(source_ip: str | None) -> None:
    payload = _row(source_ip)
    for fmt in ("rfc5424_cef", "rfc5424_leef"):
        out = svc.render_for_target(fmt, 16, payload)
        assert "src=" not in out
        # The key, not the bare letters: the row's random id can hold "c6a2".
        assert "c6a2=" not in out
        assert "c6a2Label=" not in out


def test_row_without_a_request_says_nothing_about_an_address() -> None:
    payload = _row(None)
    assert payload["source_ip"] is None
    _subject, body = svc._smtp_subject_body(payload)  # noqa: SLF001
    assert "Source IP" not in body and " from " not in body
    assert " from " not in json.dumps(svc._slack_payload(payload))  # noqa: SLF001


def test_email_names_the_source_address() -> None:
    _subject, body = svc._smtp_subject_body(_row("192.0.2.9"))  # noqa: SLF001
    assert "\nSource IP: 192.0.2.9\n" in body
    assert "by nobody from 192.0.2.9" in body


def test_alert_event_has_no_source_address() -> None:
    alert = {"kind": "alert", "severity": "warning", "rule_name": "r", "message": "m"}
    for fmt in _FORMATS:
        out = svc.render_for_target(fmt, 16, alert)
        assert "src=" not in out and "source_ip" not in out
