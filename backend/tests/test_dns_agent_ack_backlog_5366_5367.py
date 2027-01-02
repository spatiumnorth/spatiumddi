"""#5366 / #5367 — the control plane ships no more than the agent can
acknowledge, a resent ack is a no-op, and one heartbeat resets a bounded
number of stale ops.

Every test reaches the code through names the base release already has
(``page_pending_ops``, ``reset_unacknowledged_ops``, the heartbeat route), so
on the base each one fails on an assertion, not on an import."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import AsyncClient
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

import app.api.v1.dns.agents as agents_mod
from app.config import settings
from app.core.agent_wake import dns_server_channel
from app.models.dns import DNSRecordOp, DNSServer
from app.services.dns import agent_token as dns_tokens
from app.services.dns import record_ops
from app.services.dns.agent_config import page_pending_ops
from app.services.dns.record_ops import (
    IN_FLIGHT_ACK_TIMEOUT,
    apply_acks,
    reset_unacknowledged_ops,
)
from tests.conftest import _TestSessionLocal
from tests.test_dns_record_op_retry import _op, _server


async def _count(db: AsyncSession, server_id, state: str) -> int:
    return int(
        (
            await db.execute(
                select(func.count()).where(
                    DNSRecordOp.server_id == server_id, DNSRecordOp.state == state
                )
            )
        ).scalar_one()
    )


def _cap(monkeypatch, n: int) -> None:
    """Set the in-flight cap. A release without the setting has no cap at all,
    which the assertions then show (pydantic refuses an unknown field)."""
    if "dns_agent_max_in_flight" in type(settings).model_fields:
        monkeypatch.setattr(settings, "dns_agent_max_in_flight", n)


def _token(server: DNSServer) -> str:
    server.agent_fingerprint = "fp"
    token, _exp = dns_tokens.mint_agent_token(str(server.id), str(server.agent_id), "fp")
    server.agent_jwt_hash = dns_tokens.hash_token(token)
    return token


async def test_hand_out_stops_at_the_in_flight_cap_and_resumes_on_acks(
    db_session: AsyncSession, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    _cap(monkeypatch, 10)
    server, zone = await _server(db_session)
    t0 = datetime.now(UTC) - timedelta(hours=1)
    ops = [_op(server, zone, name=f"h{i}", created_at=t0 + timedelta(seconds=i)) for i in range(30)]
    db_session.add_all(ops)
    await db_session.flush()

    first, _ = await page_pending_ops(db_session, server)
    second, _ = await page_pending_ops(db_session, server)
    third, _ = await page_pending_ops(db_session, server)
    assert (len(first), len(second)) == (5, 5)
    assert third == [], "ten ops unacknowledged: nothing more ships"
    assert await _count(db_session, server.id, "in_flight") == 10

    acks = [{"op_id": p["op_id"], "result": "ok", "dispatch": p["dispatch"]} for p in first]
    await apply_acks(db_session, server.id, acks)
    fourth, _ = await page_pending_ops(db_session, server)
    assert len(fourth) == 5, "acks free room under the cap"
    assert await _count(db_session, server.id, "in_flight") == 10


async def test_a_page_fills_only_the_room_left(db_session: AsyncSession, monkeypatch) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    _cap(monkeypatch, 7)
    server, zone = await _server(db_session)
    t0 = datetime.now(UTC) - timedelta(hours=1)
    db_session.add_all(
        [_op(server, zone, name=f"r{i}", created_at=t0 + timedelta(seconds=i)) for i in range(20)]
    )
    await db_session.flush()
    first, _ = await page_pending_ops(db_session, server)
    second, _ = await page_pending_ops(db_session, server)
    assert (len(first), len(second)) == (5, 2)


async def test_the_cap_does_not_count_applied_ops(db_session: AsyncSession, monkeypatch) -> None:
    _cap(monkeypatch, 3)
    server, zone = await _server(db_session)
    db_session.add_all(
        [_op(server, zone, name=f"a{i}", state="applied") for i in range(10)]
        + [_op(server, zone, name="p")]
    )
    await db_session.flush()
    page, _ = await page_pending_ops(db_session, server)
    assert len(page) == 1


async def test_a_resent_ok_ack_changes_nothing(db_session: AsyncSession) -> None:
    server, zone = await _server(db_session)
    op = _op(server, zone, state="in_flight")
    db_session.add(op)
    await db_session.flush()
    ack = [{"op_id": str(op.id), "result": "ok", "dispatch": 0}]

    await apply_acks(db_session, server.id, ack)
    applied_at, attempts = op.applied_at, op.attempts
    assert op.state == "applied"
    await apply_acks(db_session, server.id, ack)
    assert (op.state, op.applied_at, op.attempts) == ("applied", applied_at, attempts)


async def test_a_resent_error_ack_is_charged_once(db_session: AsyncSession) -> None:
    server, zone = await _server(db_session)
    op = _op(server, zone, state="in_flight")
    db_session.add(op)
    await db_session.flush()
    ack = [{"op_id": str(op.id), "result": "error", "message": "x", "dispatch": 0}]

    await apply_acks(db_session, server.id, ack)
    await apply_acks(db_session, server.id, ack)
    assert (op.state, op.attempts) == ("pending", 1)


async def test_one_heartbeat_resets_a_bounded_set_and_the_next_takes_the_rest(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
) -> None:
    monkeypatch.setattr(record_ops, "RESET_BATCH", 3, raising=False)
    server, zone = await _server(db_session)
    token = _token(server)
    shipped = datetime.now(UTC) - IN_FLIGHT_ACK_TIMEOUT - timedelta(minutes=1)
    db_session.add_all(
        [_op(server, zone, name=f"s{i}", state="in_flight", created_at=shipped) for i in range(8)]
    )
    await db_session.commit()

    async def heartbeat() -> None:
        resp = await client.post(
            "/api/v1/dns/agents/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={},
        )
        assert resp.status_code == 200, resp.text

    await heartbeat()
    assert await _count(db_session, server.id, "in_flight") == 5
    await heartbeat()
    assert await _count(db_session, server.id, "in_flight") == 2
    # Called directly (no heartbeat), the reset is bounded the same way.
    assert await reset_unacknowledged_ops(db_session, server.id) == 2


async def test_an_op_redispatched_after_the_stale_read_is_not_reset(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
) -> None:
    """The stale set is read before the lock: an op another transaction reset
    and shipped again in between (fresh ``updated_at``) is in flight for its
    new dispatch and must not be charged for the old one."""
    server, zone = await _server(db_session)
    token = _token(server)
    shipped = datetime.now(UTC) - IN_FLIGHT_ACK_TIMEOUT - timedelta(minutes=1)
    op = _op(server, zone, state="in_flight", created_at=shipped)
    db_session.add(op)
    await db_session.commit()
    op_id = op.id

    real_lock = agents_mod.lock_heartbeat_ops

    async def lock_after_redispatch(*args: Any, **kwargs: Any) -> None:
        async with _TestSessionLocal() as other:
            await other.execute(
                update(DNSRecordOp)
                .where(DNSRecordOp.id == op_id)
                .values(attempts=1, updated_at=datetime.now(UTC))
            )
            await other.commit()
        await real_lock(*args, **kwargs)

    monkeypatch.setattr(agents_mod, "lock_heartbeat_ops", lock_after_redispatch)
    resp = await client.post(
        "/api/v1/dns/agents/heartbeat",
        headers={"Authorization": f"Bearer {token}"},
        json={},
    )
    assert resp.status_code == 200, resp.text
    db_session.expire_all()
    row = (
        await db_session.execute(
            select(DNSRecordOp.state, DNSRecordOp.attempts).where(DNSRecordOp.id == op_id)
        )
    ).one()
    assert tuple(row) == ("in_flight", 1)


async def test_a_heartbeat_with_acks_wakes_the_servers_poll(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
) -> None:
    server, zone = await _server(db_session)
    token = _token(server)
    op = _op(server, zone, state="in_flight")
    db_session.add(op)
    await db_session.commit()
    woken: list[str] = []

    async def fake_publish(*channels: str) -> None:
        woken.extend(channels)

    monkeypatch.setattr(agents_mod, "publish_wake", fake_publish, raising=False)

    async def heartbeat(acks: list[dict[str, Any]]) -> None:
        resp = await client.post(
            "/api/v1/dns/agents/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={"ops_ack": acks},
        )
        assert resp.status_code == 200, resp.text

    await heartbeat([])
    assert dns_server_channel(server.id) not in woken, "a bare ping frees no room"
    await heartbeat([{"op_id": str(op.id), "result": "ok", "dispatch": 0}])
    assert dns_server_channel(server.id) in woken
