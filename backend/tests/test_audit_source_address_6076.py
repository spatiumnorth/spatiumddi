"""#6076 — every audit row a request writes records where the request came from.

The route tests drive ordinary create / update / delete calls; the rest cover
what must not leak into another row, and what must not be trusted.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.request_meta import (
    RequestOriginMiddleware,
    TrustedProxyMiddleware,
    current_request_origin,
)
from app.core.security import create_access_token, generate_api_token, hash_password
from app.main import app
from app.models.audit import AuditLog
from app.models.auth import APIToken, User
from app.services import event_publisher
from app.services.audit_chain import verify_chain

_UA = "audit-origin-test/1.0"
_PEER = "203.0.113.9"  # not in the default trusted-proxy ranges


async def _admin(db: AsyncSession) -> User:
    user = User(
        username=f"origin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Origin Admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return user


@asynccontextmanager
async def _from(client: AsyncClient, peer: str, headers: dict[str, str]) -> AsyncIterator[Any]:
    """A second client whose TCP peer is ``peer``; ``client`` supplies the
    database override."""
    async with AsyncClient(
        transport=ASGITransport(app=app, client=(peer, 4000)),
        base_url="http://test",
        headers=headers,
    ) as other:
        yield other


def _headers(user: User, **extra: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {create_access_token(str(user.id))}",
        "User-Agent": _UA,
        **extra,
    }


async def _rows(db: AsyncSession) -> list[AuditLog]:
    result = await db.execute(select(AuditLog).order_by(AuditLog.seq))
    return list(result.scalars().all())


async def _create_space(client: AsyncClient) -> str:
    resp = await client.post("/api/v1/ipam/spaces", json={"name": f"s-{uuid.uuid4().hex[:8]}"})
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


@pytest.mark.asyncio
async def test_ordinary_routes_record_address_and_user_agent(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _admin(db_session)
    async with _from(client, _PEER, _headers(admin)) as http:
        # IPAM create / update / delete
        space = await _create_space(http)
        resp = await http.put(f"/api/v1/ipam/spaces/{space}", json={"description": "x"})
        assert resp.status_code == 200, resp.text
        resp = await http.delete(f"/api/v1/ipam/spaces/{space}")
        assert resp.status_code == 204, resp.text
        # DNS
        resp = await http.post("/api/v1/dns/groups", json={"name": "g-origin"})
        assert resp.status_code == 201, resp.text
        group = resp.json()["id"]
        resp = await http.post(
            f"/api/v1/dns/groups/{group}/zones", json={"name": "origin.example.com"}
        )
        assert resp.status_code == 201, resp.text
        zone = resp.json()["id"]
        resp = await http.post(
            f"/api/v1/dns/groups/{group}/zones/{zone}/records",
            json={"name": "www", "record_type": "A", "value": "192.0.2.10"},
        )
        assert resp.status_code == 201, resp.text
        # DHCP
        resp = await http.post("/api/v1/dhcp/server-groups", json={"name": "d-origin"})
        assert resp.status_code == 201, resp.text
        resp = await http.delete(f"/api/v1/dhcp/server-groups/{resp.json()['id']}")
        assert resp.status_code == 204, resp.text
        # Users
        resp = await http.post(
            "/api/v1/users",
            json={
                "username": "origin-new",
                "email": "origin-new@example.com",
                "display_name": "New",
                "password": "Sup3r-Secret-Passw0rd!",
            },
        )
        assert resp.status_code == 201, resp.text

    rows = await _rows(db_session)
    kinds = {(r.action, r.resource_type) for r in rows}
    assert {("create", "ip_space"), ("update", "ip_space")} <= kinds
    assert len([k for k in kinds if k[1] == "ip_space"]) == 3, kinds  # and the delete
    assert {t for _a, t in kinds} >= {"dns_zone", "dns_record", "user"}
    assert len(rows) >= 9
    for row in rows:
        assert (row.source_ip, row.user_agent) == (_PEER, _UA), (row.action, row.resource_type)

    # What was stored is what was hashed.
    db_session.expire_all()
    assert (await verify_chain(db_session)).ok


@pytest.mark.asyncio
async def test_forged_headers_from_an_untrusted_peer_are_not_recorded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _admin(db_session)
    forged = _headers(admin, **{"X-Real-IP": "10.6.6.6", "X-Forwarded-For": "10.7.7.7"})
    async with _from(client, _PEER, forged) as http:
        await _create_space(http)
    assert (await _rows(db_session))[-1].source_ip == _PEER


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("peer", "headers", "expected"),
    [
        # trusted proxy
        ("10.0.0.2", {"X-Real-IP": "198.51.100.4"}, "198.51.100.4"),
        ("10.0.0.2", {"X-Real-IP": "garbage"}, "10.0.0.2"),
        ("10.0.0.2", {"X-Real-IP": "fe80::1%" + "z" * 80}, "fe80::1"),
        # a peer that is not an address at all
        ("not-an-address-" + "x" * 80, {}, None),
        # the api pod's TLS sidecar: loopback peer, X-Forwarded-For overwritten
        ("127.0.0.1", {"X-Forwarded-For": "198.51.100.8"}, "198.51.100.8"),
        ("127.0.0.1", {"X-Forwarded-For": "x" * 100}, "127.0.0.1"),
        # a proxy relaying a loopback address does not open X-Forwarded-For
        ("10.0.0.2", {"X-Real-IP": "127.0.0.1", "X-Forwarded-For": "10.7.7.7"}, "127.0.0.1"),
    ],
)
async def test_recorded_address(
    client: AsyncClient,
    db_session: AsyncSession,
    peer: str,
    headers: dict[str, str],
    expected: str | None,
) -> None:
    admin = await _admin(db_session)
    async with _from(client, peer, _headers(admin, **headers)) as http:
        await _create_space(http)
    db_session.expire_all()
    assert (await _rows(db_session))[-1].source_ip == expected
    assert (await verify_chain(db_session)).ok


@pytest.mark.asyncio
async def test_user_agent_is_truncated_and_cleaned(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _admin(db_session)
    headers = _headers(admin)
    headers["User-Agent"] = "a\tb" + "c" * 900
    async with _from(client, _PEER, headers) as http:
        await _create_space(http)
    agent = (await _rows(db_session))[-1].user_agent
    assert agent is not None and len(agent) == 500 and agent.startswith("abc")


@pytest.mark.asyncio
async def test_api_token_request_records_the_caller(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _admin(db_session)
    raw, prefix, token_hash = generate_api_token()
    db_session.add(
        APIToken(
            name="origin",
            token_hash=token_hash,
            prefix=prefix,
            scope="user",
            user_id=admin.id,
            created_by_user_id=admin.id,
            scopes=[],
            is_active=True,
        )
    )
    await db_session.commit()
    headers = {"Authorization": f"Bearer {raw}", "User-Agent": _UA}
    async with _from(client, _PEER, headers) as http:
        await _create_space(http)
    row = (await _rows(db_session))[-1]
    assert (row.source_ip, row.user_agent) == (_PEER, _UA)


def _row(**extra: Any) -> AuditLog:
    return AuditLog(
        user_display_name="t",
        action="create",
        resource_type="thing",
        resource_id="1",
        resource_display="thing",
        **extra,
    )


async def _serve(app_: Any, peer: str) -> None:
    """One request through ``app_`` from ``peer``."""

    async def _receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(_message: Any) -> None:
        return None

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/",
        "query_string": b"",
        "headers": [(b"user-agent", peer.encode())],
        "client": (peer, 1),
    }
    await app_(scope, _receive, _send)


@pytest.mark.asyncio
async def test_concurrent_requests_do_not_share_an_origin() -> None:
    seen: dict[str, str | None] = {}
    both_in = asyncio.Barrier(2)

    async def _inner(scope: Any, receive: Any, send: Any) -> None:
        peer = scope["client"][0]
        await both_in.wait()
        origin = current_request_origin()
        assert origin is not None
        seen[peer] = origin.source_ip

    wrapped = RequestOriginMiddleware(_inner)
    await asyncio.gather(_serve(wrapped, "198.51.100.1"), _serve(wrapped, "198.51.100.2"))
    assert seen == {"198.51.100.1": "198.51.100.1", "198.51.100.2": "198.51.100.2"}
    assert current_request_origin() is None


@pytest.mark.asyncio
async def test_a_task_that_outlives_its_request_and_a_thread_see_no_origin() -> None:
    finished = asyncio.Event()
    seen: dict[str, Any] = {}
    tasks: list[asyncio.Task[None]] = []

    async def _later() -> None:
        await finished.wait()
        seen["task"] = current_request_origin()

    async def _inner(scope: Any, receive: Any, send: Any) -> None:
        tasks.append(asyncio.create_task(_later()))
        thread = threading.Thread(target=lambda: seen.update(thread=current_request_origin()))
        thread.start()
        thread.join()

    await _serve(RequestOriginMiddleware(_inner), "198.51.100.1")
    finished.set()
    await tasks[0]
    assert seen == {"thread": None, "task": None}


@pytest.mark.asyncio
async def test_rows_outside_a_request_and_explicit_values(db_session: AsyncSession) -> None:
    # Worker, beat, startup: no request, so no address.
    db_session.add(_row())
    await db_session.commit()

    async def _inner(scope: Any, receive: Any, send: Any) -> None:
        db_session.add(_row(source_ip="192.0.2.77", user_agent="own"))
        db_session.add(_row(source_ip=None, user_agent=None))  # on purpose
        db_session.add(_row(source_ip="fe80::1%" + "z" * 60))  # too long for the column
        await db_session.commit()

    await _serve(RequestOriginMiddleware(_inner), "198.51.100.1")
    db_session.expire_all()
    got = [(r.source_ip, r.user_agent) for r in await _rows(db_session)]
    assert got == [
        (None, None),
        ("192.0.2.77", "own"),
        (None, None),
        ("fe80::1", "198.51.100.1"),
    ]
    # Rows without an address, as every row before #6076, verify beside new ones.
    assert (await verify_chain(db_session)).ok


@pytest.mark.asyncio
async def test_a_helper_called_without_the_request_gets_the_request_being_served(
    db_session: AsyncSession,
) -> None:
    """The Copilot's Apply calls the approval service with ``request=None``."""
    from app.models.change_request import ChangeRequest
    from app.services.approvals import service

    cr = ChangeRequest(id=uuid.uuid4(), resource_display="x")

    async def _inner(scope: Any, receive: Any, send: Any) -> None:
        service._audit(db_session, user=None, request=None, action="approve", cr=cr)
        await db_session.commit()

    await _serve(TrustedProxyMiddleware(RequestOriginMiddleware(_inner), ()), "198.51.100.3")
    service._audit(db_session, user=None, request=None, action="expire", cr=cr)  # the sweep
    await db_session.commit()
    assert [r.source_ip for r in await _rows(db_session)] == ["198.51.100.3", None]


@pytest.mark.asyncio
async def test_typed_event_body_carries_the_source_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _admin(db_session)
    captured: list[Any] = []
    with patch.object(
        event_publisher, "dispatch", new=lambda _n, factory, **_kw: captured.append(factory)
    ):
        async with _from(client, _PEER, _headers(admin)) as http:
            await _create_space(http)
    snapshots: list[dict[str, Any]] = []

    async def _keep(found: list[dict[str, Any]]) -> None:
        snapshots.extend(found)

    with patch.object(event_publisher, "_publish_outbox_rows", _keep):
        for factory in captured:
            await factory()
    bodies = [s["payload"] for s in snapshots if s["event_type"] == "space.created"]
    assert [b["source_ip"] for b in bodies] == [_PEER]
