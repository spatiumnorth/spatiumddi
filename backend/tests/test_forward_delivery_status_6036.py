"""#6036 — a forwarding target shows that it is failing, since when and why.

Real transports against local listeners (and a closed port), through the same
loaders and sender every alert and audit event uses, then read back over the
API.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.audit_forward import AuditForwardTarget
from app.models.auth import User
from app.services import after_commit_dispatch, forward_status, log_stream_forward
from app.services import audit_forward as svc

pytestmark = pytest.mark.asyncio

_TARGETS = "/api/v1/settings/audit-forward-targets"
_EVENT = {"kind": "alert", "rule_name": "r", "severity": "critical", "message": "m"}


@pytest.fixture(autouse=True)
def _no_write_gap(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    forward_status.reset()
    monkeypatch.setattr(forward_status, "MIN_WRITE_GAP_S", 0.0)
    svc.targets_cache.invalidate()
    yield
    forward_status.reset()


async def _settle() -> None:
    """Let the deliveries and the status writes they start finish."""
    loop = asyncio.get_running_loop()
    for _ in range(10):
        pending = [
            t for t in list(after_commit_dispatch._tasks) if not t.done() and t.get_loop() is loop
        ]
        if not pending:
            return
        await asyncio.wait(pending, timeout=20)


class _Listener:
    """A TCP server that answers HTTP with ``status`` (syslog just reads)."""

    def __init__(self) -> None:
        self.status = 200
        self.port = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(65536)
        if data.startswith(b"POST"):
            writer.write(
                f"HTTP/1.1 {self.status} X\r\nContent-Length: 0\r\n"
                "Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
        writer.close()


@pytest_asyncio.fixture
async def listener() -> AsyncIterator[_Listener]:
    srv = _Listener()
    server = await asyncio.start_server(srv.handle, "127.0.0.1", 0)
    srv.port = server.sockets[0].getsockname()[1]
    yield srv
    server.close()


async def _closed_port() -> int:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    return port


async def _admin(db: AsyncSession, *, superadmin: bool = True) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _target(db: AsyncSession, **fields: object) -> uuid.UUID:
    values: dict[str, object] = {
        "name": f"t-{uuid.uuid4().hex[:8]}",
        "kind": "syslog",
        "protocol": "tcp",
        "host": "127.0.0.1",
        "port": 1,
    }
    values.update(fields)
    row = AuditForwardTarget(**values)
    db.add(row)
    await db.commit()
    return row.id


async def _row(db: AsyncSession, target_id: uuid.UUID) -> AuditForwardTarget:
    row = await db.get(AuditForwardTarget, target_id, populate_existing=True)
    assert row is not None
    return row


async def _send(target_id: uuid.UUID, times: int = 1) -> list[str]:
    """Deliver an alert to the one target, as ``alerts._deliver`` does."""
    targets = [t for t in await svc._load_targets() if t.get("id") == str(target_id)]
    assert targets, "target not loaded"
    out = [await svc._deliver_to_target(targets[0], dict(_EVENT)) for _ in range(times)]
    await _settle()
    return out


async def _set(db: AsyncSession, target_id: uuid.UUID, **values: object) -> None:
    await db.execute(
        update(AuditForwardTarget)
        .where(AuditForwardTarget.id == target_id)
        .values(modified_at=AuditForwardTarget.modified_at, **values)
    )
    await db.commit()


async def _listed(client: AsyncClient, headers: dict[str, str], target_id: uuid.UUID) -> dict:
    rows = (await client.get(_TARGETS, headers=headers)).json()
    return next(r for r in rows if r["id"] == str(target_id))


async def test_failure_then_success_is_stored_and_shown(
    client: AsyncClient, db_session: AsyncSession, listener: _Listener
) -> None:
    h = await _admin(db_session)
    target_id = await _target(db_session, port=await _closed_port())
    fresh = await _listed(client, h, target_id)
    assert fresh["delivery_state"] == "not_tried"
    before = (await _row(db_session, target_id)).modified_at
    audit_rows = await db_session.scalar(select(func.count()).select_from(AuditLog))

    assert await _send(target_id) == ["failed"]
    failed = await _listed(client, h, target_id)
    assert failed["delivery_state"] == "failing"
    assert failed["failing_since"] and failed["last_failure_at"]
    assert "ConnectionRefusedError" in failed["last_error"]
    assert failed["last_success_at"] is None

    await _set(db_session, target_id, port=listener.port)
    assert await _send(target_id) == ["delivered"]
    ok = await _listed(client, h, target_id)
    assert ok["delivery_state"] == "ok"
    assert ok["failing_since"] is None and ok["last_success_at"]
    # What failed stays readable.
    assert ok["last_error"] == failed["last_error"]
    # Not an operator edit, and nothing to forward.
    assert (await _row(db_session, target_id)).modified_at == before
    assert await db_session.scalar(select(func.count()).select_from(AuditLog)) == audit_rows


async def test_repeated_results_do_not_rewrite_the_row(
    db_session: AsyncSession, listener: _Listener
) -> None:
    target_id = await _target(db_session, port=listener.port)
    await _send(target_id)
    first = (await _row(db_session, target_id)).last_success_at
    await _send(target_id, times=5)
    assert (await _row(db_session, target_id)).last_success_at == first
    # Refreshed once it is older than a minute.
    await _set(db_session, target_id, last_success_at=first - timedelta(seconds=120))
    await _send(target_id)
    assert (await _row(db_session, target_id)).last_success_at > first

    await _set(db_session, target_id, port=await _closed_port())
    await _send(target_id)
    row = await _row(db_session, target_id)
    since, last = row.failing_since, row.last_failure_at
    await _send(target_id, times=3)
    row = await _row(db_session, target_id)
    assert (row.failing_since, row.last_failure_at) == (since, last)


async def test_an_audit_event_records_the_result(db_session: AsyncSession) -> None:
    """The after-commit path: nobody awaits this delivery."""
    target_id = await _target(db_session, port=await _closed_port())
    db_session.add(
        AuditLog(
            user_display_name="x",
            auth_source="local",
            action="create",
            resource_type="subnet",
            resource_id="1",
            resource_display="s",
            result="success",
        )
    )
    await db_session.commit()
    await _settle()
    assert (await _row(db_session, target_id)).failing_since is not None


async def test_rejected_webhook_keeps_no_secret(
    db_session: AsyncSession, listener: _Listener
) -> None:
    listener.status = 403
    url = f"http://127.0.0.1:{listener.port}/hooks/s3cretPathToken"
    target_id = await _target(
        db_session,
        kind="webhook",
        url_encrypted=encrypt_str(url),
        auth_header_encrypted=encrypt_str("Bearer hdr-fixture-77aa"),
    )
    await _send(target_id)
    error = (await _row(db_session, target_id)).last_error
    assert error and "403" in error
    assert "s3cretPathToken" not in error and "hdr-fixture-77aa" not in error


async def test_secret_that_will_not_decrypt_is_a_failure(db_session: AsyncSession) -> None:
    target_id = await _target(db_session, kind="webhook", url_encrypted=b"not-a-token")
    await svc._load_targets()
    await _settle()
    assert "cannot be decrypted" in ((await _row(db_session, target_id)).last_error or "")


async def test_udp_never_reads_as_working(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _admin(db_session)
    target_id = await _target(db_session, protocol="udp", port=514)
    assert (await _listed(client, h, target_id))["delivery_state"] == "unconfirmed"
    await _send(target_id)
    sent = await _listed(client, h, target_id)
    assert sent["delivery_state"] == "unconfirmed" and sent["last_success_at"] is None
    # What UDP can know, a name that cannot be looked up, is a failure.
    await _set(db_session, target_id, host="x" * 64 + ".invalid")
    await _send(target_id)
    assert (await _listed(client, h, target_id))["delivery_state"] == "failing"
    await _set(db_session, target_id, host="127.0.0.1")
    await _send(target_id)
    assert (await _listed(client, h, target_id))["delivery_state"] == "unconfirmed"


async def test_notice_list(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _admin(db_session)
    target_id = await _target(db_session, port=await _closed_port(), min_severity="denied")
    await _send(target_id)
    failing = f"{_TARGETS}/failing"
    # A failure seconds old is not announced yet.
    assert (await client.get(failing, headers=h)).json() == []
    since = (await _row(db_session, target_id)).failing_since - timedelta(seconds=90)
    await _set(db_session, target_id, failing_since=since)
    [named] = (await client.get(failing, headers=h)).json()
    assert named["id"] == str(target_id) and "ConnectionRefusedError" in named["last_error"]
    plain = await _admin(db_session, superadmin=False)
    assert (await client.get(failing, headers=plain)).status_code == 403
    # Disabled: gone. Enabled again: not tried, not the old failure.
    url = f"{_TARGETS}/{target_id}"
    assert (await client.put(url, headers=h, json={"enabled": False})).status_code == 200
    assert (await client.get(failing, headers=h)).json() == []
    again = (await client.put(url, headers=h, json={"enabled": True})).json()
    assert again["delivery_state"] == "not_tried" and again["failing_since"] is None


async def test_changing_the_connection_resets_but_renaming_does_not(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    # ``denied`` leaves the edit's own audit event out, so only _send sends.
    target_id = await _target(db_session, port=await _closed_port(), min_severity="denied")
    await _send(target_id)
    stale = next(t for t in await svc._load_targets() if t.get("id") == str(target_id))
    url = f"{_TARGETS}/{target_id}"
    renamed = (await client.put(url, headers=h, json={"name": "renamed"})).json()
    assert renamed["delivery_state"] == "failing"
    moved = (await client.put(url, headers=h, json={"port": 2})).json()
    assert moved["delivery_state"] == "not_tried" and moved["last_error"] is None
    # A delivery that was in flight with the old settings says nothing now.
    forward_status.report(stale, ok=False, error="old")
    await _settle()
    assert (await _row(db_session, target_id)).failing_since is None


async def test_the_test_button_stores_its_result(
    client: AsyncClient, db_session: AsyncSession, listener: _Listener
) -> None:
    h = await _admin(db_session)
    target_id = await _target(db_session, port=await _closed_port())
    url = f"{_TARGETS}/{target_id}/test"
    refused = await client.post(url, headers=h)
    assert refused.status_code == 502
    shown = await _listed(client, h, target_id)
    assert shown["delivery_state"] == "failing"
    assert refused.json()["detail"] == f"delivery failed: {shown['last_error']}"
    await _set(db_session, target_id, port=listener.port)
    assert (await client.post(url, headers=h)).status_code == 200
    assert (await _listed(client, h, target_id))["delivery_state"] == "ok"


async def test_an_older_success_does_not_clear_a_newer_failure(
    db_session: AsyncSession, listener: _Listener
) -> None:
    """Another process already stored a failure that happened later."""
    target_id = await _target(db_session, port=listener.port)
    later = await db_session.scalar(select(func.now() + timedelta(seconds=30)))
    await _set(
        db_session, target_id, failing_since=later, last_failure_at=later, last_error="newer"
    )
    await _send(target_id)
    assert (await _row(db_session, target_id)).failing_since == later


async def test_log_stream_delivery_is_recorded(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(log_stream_forward, "RETRY_BACKOFF_S", 0)
    target_id = await _target(db_session, port=await _closed_port(), stream_dns_query_log=True)
    [loaded] = await log_stream_forward._load_stream_targets()
    queue = log_stream_forward._TargetQueue(loaded)
    event = {
        "stream": log_stream_forward.DNS_QUERY_LOG,
        "timestamp": "2026-12-21T00:00:00+00:00",
        "severity": "info",
    }
    log_stream_forward.reset()
    await log_stream_forward._deliver(queue, [event])
    await _settle()
    log_stream_forward.reset()
    assert "ConnectionRefusedError" in ((await _row(db_session, target_id)).last_error or "")


async def test_copilot_tool_reports_the_result(db_session: AsyncSession) -> None:
    from app.services.ai.tools.webhooks import (
        FindAuditForwardTargetsArgs,
        find_audit_forward_targets,
    )

    target_id = await _target(
        db_session,
        kind="webhook",
        url_encrypted=encrypt_str("http://127.0.0.1:1/hooks/s3cretPathToken"),
    )
    await _send(target_id)
    admin = User(username="a", is_superadmin=True, is_active=True)
    [row] = await find_audit_forward_targets(
        db_session, admin, FindAuditForwardTargetsArgs(failing_only=True)
    )
    assert row["delivery_state"] == "failing" and row["last_error"]
    assert "s3cretPathToken" not in str(row)


async def test_restore_forgets_the_archived_result(db_session: AsyncSession) -> None:
    target_id = await _target(db_session, port=await _closed_port())
    await _send(target_id)
    await forward_status.clear_all(settings.database_url)
    row = await _row(db_session, target_id)
    assert (row.failing_since, row.last_failure_at, row.last_error) == (None, None, None)


async def test_a_broken_status_write_never_fails_a_delivery(
    db_session: AsyncSession, listener: _Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("database gone")

    monkeypatch.setattr(forward_status, "_apply", _boom)
    target_id = await _target(db_session, port=listener.port)
    assert await _send(target_id, times=2) == ["delivered", "delivered"]


async def test_a_nul_in_the_answer_is_still_stored(db_session: AsyncSession) -> None:
    """The reason quotes the far end; PostgreSQL refuses a NUL in ``text``."""

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(65536)
        writer.write(
            b"HTTP/1.1 500 X\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad\x00request"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    target_id = await _target(
        db_session, kind="webhook", url_encrypted=encrypt_str(f"http://127.0.0.1:{port}/x")
    )
    assert await _send(target_id) == ["failed"]
    server.close()
    row = await _row(db_session, target_id)
    assert row.failing_since is not None
    assert row.last_error and "bad request" in row.last_error


async def test_a_test_of_settings_edited_meanwhile_is_dropped(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = await _admin(db_session)
    target_id = await _target(db_session, port=await _closed_port())
    real = svc._deliver_to_target

    async def edited_while_sending(target, payload, reasons=None):  # type: ignore[no-untyped-def]
        outcome = await real(target, payload, reasons)
        # Another operator saves a new port while this Test is on the wire.
        async with AsyncSession(db_session.bind) as other:
            await other.execute(
                update(AuditForwardTarget)
                .where(AuditForwardTarget.id == target_id)
                .values(port=9999, modified_at=func.clock_timestamp())
            )
            await other.commit()
        return outcome

    monkeypatch.setattr(svc, "_deliver_to_target", edited_while_sending)
    assert (await client.post(f"{_TARGETS}/{target_id}/test", headers=h)).status_code == 502
    row = await _row(db_session, target_id)
    assert row.port == 9999
    assert row.failing_since is None and row.last_error is None
