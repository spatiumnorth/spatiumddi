"""#5366 / #5367 — the control plane ships no more than the agent can
acknowledge, a resent ack is a no-op, and one heartbeat resets a bounded
number of stale ops."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.dns import DNSRecordOp
from app.services.dns import record_ops
from app.services.dns.agent_config import page_pending_ops
from app.services.dns.record_ops import (
    IN_FLIGHT_ACK_TIMEOUT,
    apply_acks,
    lock_heartbeat_ops,
    reset_unacknowledged_ops,
    stale_in_flight_ids,
)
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


async def test_hand_out_stops_at_the_in_flight_cap_and_resumes_on_acks(
    db_session: AsyncSession, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    monkeypatch.setattr(settings, "dns_agent_max_in_flight", 10)
    server, zone = await _server(db_session)
    t0 = datetime.now(UTC) - timedelta(hours=1)
    ops = [_op(server, zone, name=f"h{i}", created_at=t0 + timedelta(seconds=i)) for i in range(30)]
    db_session.add_all(ops)
    await db_session.flush()

    first, _ = await page_pending_ops(db_session, server)
    second, _ = await page_pending_ops(db_session, server)
    third, remaining = await page_pending_ops(db_session, server)
    assert (len(first), len(second)) == (5, 5)
    assert third == [], "ten ops unacknowledged: nothing more ships"
    assert await _count(db_session, server.id, "in_flight") == 10

    acks = [{"op_id": p["op_id"], "result": "ok", "dispatch": p["dispatch"]} for p in first]
    await apply_acks(db_session, server.id, acks)
    fourth, _ = await page_pending_ops(db_session, server)
    assert len(fourth) == 5, "acks free room under the cap"
    assert await _count(db_session, server.id, "in_flight") == 10


async def test_the_cap_does_not_count_applied_ops(db_session: AsyncSession, monkeypatch) -> None:
    monkeypatch.setattr(settings, "dns_agent_max_in_flight", 3)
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


async def test_one_reset_is_bounded_and_the_rest_wait_for_the_next(
    db_session: AsyncSession, monkeypatch
) -> None:
    monkeypatch.setattr(record_ops, "RESET_BATCH", 3)
    server, zone = await _server(db_session)
    shipped = datetime.now(UTC) - IN_FLIGHT_ACK_TIMEOUT - timedelta(minutes=1)
    ops = [_op(server, zone, name=f"s{i}", state="in_flight", created_at=shipped) for i in range(8)]
    db_session.add_all(ops)
    await db_session.flush()

    now = datetime.now(UTC)
    ids = await stale_in_flight_ids(db_session, server.id, now=now)
    assert len(ids) == 3
    await lock_heartbeat_ops(db_session, server.id, [], now, ids)
    assert await reset_unacknowledged_ops(db_session, server.id, now=now, only_ids=ids) == 3
    assert await _count(db_session, server.id, "in_flight") == 5
    # The next heartbeat takes the next bounded set.
    assert await reset_unacknowledged_ops(db_session, server.id) == 3
    assert await _count(db_session, server.id, "in_flight") == 2
