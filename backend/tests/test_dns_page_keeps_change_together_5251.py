"""A page of record ops never ends inside one zone's change (#5251).

The agent puts a change's ``target_serial`` into an RFC 2136 update only while
it is later than the serial named serves. A change that reaches named in two
updates therefore leaves the zone one serial past the control plane's, and a
plain ``LIMIT`` page can cut a change in two polls.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services.dns.agent_config import page_pending_ops
from app.services.dns.record_ops import enqueue_record_ops_batch
from tests.test_dns_record_op_order_1489 import _group, _record


def _ops(idx, serial: int) -> list[dict]:
    return [{"op": "create", "record": _record(i), "target_serial": serial} for i in idx]


async def test_a_full_page_carries_the_rest_of_the_change_it_ends_in(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    servers, zone = await _group(db_session, servers=1)
    await enqueue_record_ops_batch(db_session, zone, _ops(range(8), 2026120302))

    page, remaining = await page_pending_ops(db_session, servers[0])

    assert [p["record"]["name"] for p in page] == [f"host{i}" for i in range(8)]
    assert len({p["target_serial"] for p in page}) == 1
    assert remaining == 0


async def test_the_tail_stops_at_the_next_change(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full page whose last op ends its change ships exactly as before."""
    monkeypatch.setattr(settings, "dns_agent_ops_batch", 5)
    servers, zone = await _group(db_session, servers=1)
    await enqueue_record_ops_batch(db_session, zone, _ops(range(5), 2026120302))
    await enqueue_record_ops_batch(db_session, zone, _ops(range(5, 8), 2026120303))

    page, remaining = await page_pending_ops(db_session, servers[0])

    assert [p["record"]["name"] for p in page] == [f"host{i}" for i in range(5)]
    assert remaining == 3
