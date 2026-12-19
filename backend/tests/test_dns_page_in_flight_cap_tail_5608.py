"""The in-flight cap holds when a full page is extended by the cut change's tail (#5608).

#5366 caps a server's unacknowledged ops at ``dns_agent_max_in_flight``; #5251
extends a full page with the rest of the change it cut. The extension used to
be added after the cap had sized the page, so in-flight passed the cap by up to
one page.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.dns import DNSRecordOp
from app.services.dns.agent_config import page_pending_ops
from app.services.dns.record_ops import enqueue_record_ops_batch
from tests.test_dns_record_op_order_1489 import _group, _record


def _ops(idx, serial: int) -> list[dict]:
    return [{"op": "create", "record": _record(i), "target_serial": serial} for i in idx]


async def _two_changes(db: AsyncSession, zone, first: int, second: int) -> None:
    await enqueue_record_ops_batch(db, zone, _ops(range(first), 2026120302))
    later = await enqueue_record_ops_batch(db, zone, _ops(range(first, first + second), 2026120303))
    for row in later:
        assert row is not None
        row.created_at = row.created_at + timedelta(seconds=1)
    await db.flush()


async def test_the_tail_does_not_carry_the_page_past_the_cap(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    monkeypatch.setattr(settings, "dns_agent_max_in_flight", 5)
    servers, zone = await _group(db_session, servers=1)
    await _two_changes(db_session, zone, 4, 4)

    page, remaining = await page_pending_ops(db_session, servers[0])

    # Change two (4 ops) would not fit: it waits whole for acks.
    assert [p["record"]["name"] for p in page] == [f"host{i}" for i in range(4)]
    assert remaining == 4

    # Acks free room: the held change then ships whole.
    for op_id in [p["op_id"] for p in page]:
        row = await db_session.get(DNSRecordOp, op_id)
        assert row is not None
        row.state = "acked"
    await db_session.flush()
    page, remaining = await page_pending_ops(db_session, servers[0])
    assert [p["record"]["name"] for p in page] == [f"host{i}" for i in range(4, 8)]
    assert remaining == 0


async def test_a_lone_change_larger_than_the_room_still_ships(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    monkeypatch.setattr(settings, "dns_agent_max_in_flight", 5)
    servers, zone = await _group(db_session, servers=1)
    await enqueue_record_ops_batch(db_session, zone, _ops(range(8), 2026120302))

    page, remaining = await page_pending_ops(db_session, servers[0])

    assert len(page) == 8
    assert remaining == 0


async def test_a_tail_that_fits_the_room_still_rides_with_the_page(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    monkeypatch.setattr(settings, "dns_agent_max_in_flight", 8)
    servers, zone = await _group(db_session, servers=1)
    await _two_changes(db_session, zone, 4, 4)

    page, _ = await page_pending_ops(db_session, servers[0])

    # Page of 5 cuts change two; its 3-op tail fits the 8 of room.
    assert len(page) == 8
