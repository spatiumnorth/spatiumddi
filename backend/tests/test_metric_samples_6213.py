"""The row a heartbeat writes before the counter report is not a minute without
traffic (#6213)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.metrics import DHCPMetricSample, DNSMetricSample
from app.services.ai.tools.observability import (
    GetDHCPLeaseRateArgs,
    GetDNSQueryRateArgs,
    get_dhcp_lease_rate,
    get_dns_query_rate,
)
from app.services.influxdb.collect import collect_dhcp_points, collect_dns_points
from tests.test_metrics import _make_dhcp_server, _make_dns_server, _make_user


def _minute(ago: int) -> datetime:
    """The start of the minute ``ago`` minutes back."""
    return datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=ago)


def _heartbeat(model: type, server_id: uuid.UUID, ago: int = 0):
    """What ``apply_reported_memory`` leaves: memory, every counter at 0."""
    return model(server_id=server_id, bucket_at=_minute(ago), mem_used_bytes=1024)


async def _series(client: AsyncClient, token: str, path: str) -> list[dict]:
    resp = await client.get(path, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    return body["points"] if "points" in body else body["rate_buckets"]


@pytest.mark.asyncio
async def test_dns_readers_leave_out_the_unreported_minute(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, token = await _make_user(db_session)
    server = await _make_dns_server(db_session)
    reported = _minute(3)  # once: the clock can turn a minute before the last line
    db_session.add(DNSMetricSample(server_id=server.id, bucket_at=reported, queries_total=300))
    db_session.add(_heartbeat(DNSMetricSample, server.id))
    await db_session.commit()

    points = await _series(client, token, "/api/v1/metrics/dns/timeseries?window=1h")
    assert [(p["queries_total"], p["covered_seconds"]) for p in points] == [(300, 60)]

    rows = await get_dns_query_rate(db_session, user, GetDNSQueryRateArgs())
    assert [r["queries_total"] for r in rows] == [300]

    exported, newest = await collect_dns_points(db_session, None)
    assert [p.fields["queries_total"] for p in exported] == [300]
    assert newest == reported


@pytest.mark.asyncio
async def test_dns_server_without_queries_reads_zero(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Once the report is overdue the empty minute counts."""
    user, token = await _make_user(db_session)
    server = await _make_dns_server(db_session)
    db_session.add(DNSMetricSample(server_id=server.id, bucket_at=_minute(3)))
    db_session.add(_heartbeat(DNSMetricSample, server.id))
    await db_session.commit()

    points = await _series(client, token, "/api/v1/metrics/dns/timeseries?window=1h")
    assert [(p["queries_total"], p["covered_seconds"]) for p in points] == [(0, 60)]
    rows = await get_dns_query_rate(db_session, user, GetDNSQueryRateArgs())
    assert [r["queries_total"] for r in rows] == [0]


@pytest.mark.asyncio
async def test_dhcp_readers_leave_out_the_unreported_minute(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, token = await _make_user(db_session)
    server = await _make_dhcp_server(db_session)
    db_session.add(DHCPMetricSample(server_id=server.id, bucket_at=_minute(3), discover=7))
    db_session.add(_heartbeat(DHCPMetricSample, server.id))
    await db_session.commit()

    for path in (
        "/api/v1/metrics/dhcp/timeseries?window=1h",
        f"/api/v1/dhcp/servers/{server.id}/stats?range=1h",
    ):
        points = await _series(client, token, path)
        assert [p["discover"] for p in points] == [7], path

    rows = await get_dhcp_lease_rate(db_session, user, GetDHCPLeaseRateArgs())
    assert [r["discover"] for r in rows] == [7]

    exported, _ = await collect_dhcp_points(db_session, None)
    assert [p.fields["discover"] for p in exported] == [7]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "counters",
    [
        # An idle server's report: it measured the losses and lost nothing.
        {"receive_drop": 0},
        # Starved: everything was lost before Kea read it.
        {"socket_drop": 40},
        {"queue_evicted": 2},
        {"inform": 1},
    ],
)
async def test_dhcp_young_report_counts(
    client: AsyncClient, db_session: AsyncSession, counters: dict[str, int]
) -> None:
    _, token = await _make_user(db_session)
    server = await _make_dhcp_server(db_session)
    db_session.add(DHCPMetricSample(server_id=server.id, bucket_at=_minute(0), **counters))
    await db_session.commit()

    points = await _series(client, token, "/api/v1/metrics/dhcp/timeseries?window=1h")
    assert len(points) == 1
