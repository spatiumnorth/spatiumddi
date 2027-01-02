"""A counter report that meets its server's heartbeat is added to the minute's
row (#6645).

Both requests write ``(server_id, bucket_at)``: the heartbeat the agent's memory,
the report the counters. A report that came while the heartbeat's transaction
was open found no row, inserted one, waited, and was answered 409. The agent
throws a report away on a 409, so that minute read 0 in every counter.

Every request here has its own session and connection, as in production.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.main import app
from app.models.alerts import AlertRule
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer
from app.models.metrics import DHCPMetricSample, DNSMetricSample
from app.services.agents.memory_status import apply_reported_memory
from app.services.alerts import (
    RULE_TYPE_DHCP_PACKETS_DROPPED,
    _matching_dhcp_packets_dropped_subjects,
)
from app.services.dhcp.agent_token import mint_agent_token as dhcp_token
from app.services.dns.agent_token import mint_agent_token as dns_token
from tests.conftest import _TestSessionLocal
from tests.test_metrics import _make_dhcp_server, _make_dns_server

MEMORY = {"used_bytes": 90_000_000, "peak_bytes": 91_000_000, "daemon_rss_bytes": 30_000_000}
COUNTS = {
    "dns": {"queries_total": 5000, "noerror": 4900, "nxdomain": 100, "rate_dropped": 3},
    "dhcp": {"discover": 14, "offer": 14, "request": 1097, "ack": 1097, "socket_drop": 7},
}

pytestmark = pytest.mark.asyncio


class Agent:
    """One server's agent, and the minute its reports are for."""

    def __init__(self, kind: str, api: AsyncClient) -> None:
        self.kind, self.api, self.counts = kind, api, COUNTS[kind]
        self.sample: type[DNSMetricSample] | type[DHCPMetricSample] = (
            DNSMetricSample if kind == "dns" else DHCPMetricSample
        )
        self.minute = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=2)

    async def create(self, db: AsyncSession) -> Agent:
        server: DNSServer | DHCPServer
        if self.kind == "dns":
            server, mint = await _make_dns_server(db), dns_token
        else:
            server, mint = await _make_dhcp_server(db), dhcp_token
            server.agent_approved = True
        self.id = server.id
        await db.commit()
        token, _ = mint(str(self.id), str(uuid.uuid4()), "fp")
        self.headers = {"Authorization": f"Bearer {token}"}
        return self

    async def heartbeat(self, db: AsyncSession) -> None:
        """What the heartbeat does with the memory block. The caller commits."""
        server = await db.get(DNSServer if self.kind == "dns" else DHCPServer, self.id)
        assert server is not None
        await apply_reported_memory(
            db, server, MEMORY, sample_model=self.sample, agent_kind=self.kind, now=self.minute
        )

    def report(self, batch_id: str | None = None, **counts: int) -> asyncio.Task[Response]:
        body = {"bucket_at": self.minute.isoformat(), **(counts or self.counts)}
        body["batch_id"] = batch_id or uuid.uuid4().hex
        return asyncio.create_task(
            self.api.post(f"/api/v1/{self.kind}/agents/metrics", headers=self.headers, json=body)
        )

    async def row(self) -> dict[str, Any]:
        """The minute's row without what is NULL or 0."""
        async with _TestSessionLocal() as db:
            sample = (
                await db.scalars(select(self.sample).where(self.sample.server_id == self.id))
            ).one()
            columns = {c.name: getattr(sample, c.name) for c in self.sample.__table__.columns}
        assert (columns.pop("server_id"), columns.pop("bucket_at")) == (self.id, self.minute)
        return {name: value for name, value in columns.items() if value}


@pytest_asyncio.fixture(params=["dns", "dhcp"])
async def agent(
    request: pytest.FixtureRequest, db_session: AsyncSession
) -> AsyncGenerator[Agent, None]:
    async def own_session() -> AsyncGenerator[AsyncSession, None]:
        async with _TestSessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = own_session
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as api:
        yield await Agent(request.param, api).create(db_session)
    app.dependency_overrides.pop(get_db, None)


async def _until_waiting(*requests: asyncio.Task[Response]) -> None:
    """Until each of ``requests`` waits for a lock."""
    async with _TestSessionLocal() as probe:
        for _ in range(400):
            for request in requests:
                assert not request.done(), f"answered instead of waiting: {request.result().text}"
            waiting = await probe.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
            await probe.rollback()  # a fresh pg_stat_activity snapshot each time
            if waiting == len(requests):
                return
            await asyncio.sleep(0.05)
    raise AssertionError("no request waited for a lock")


MEMORY_COLUMNS = {f"mem_{name}": value for name, value in MEMORY.items()}


async def test_a_report_that_meets_the_heartbeat(agent: Agent, db_session: AsyncSession) -> None:
    async with _TestSessionLocal() as heartbeat:
        await agent.heartbeat(heartbeat)
        report = agent.report()
        await _until_waiting(report)
        await heartbeat.commit()

    answer = await report
    assert answer.status_code == 200, answer.text
    assert answer.json()["duplicate"] is False
    assert await agent.row() == {**agent.counts, **MEMORY_COLUMNS}

    if agent.kind == "dhcp":  # and the packets lost in that minute raise the alert
        rule = AlertRule(name="t", rule_type=RULE_TYPE_DHCP_PACKETS_DROPPED, severity="warning")
        (alert,) = await _matching_dhcp_packets_dropped_subjects(db_session, rule)
        assert alert[0] == str(agent.id) and "lost 7 packet(s)" in alert[2]


async def test_the_heartbeat_was_rolled_back(agent: Agent) -> None:
    """Then there is no row to add to, and the report makes it."""
    async with _TestSessionLocal() as heartbeat:
        await agent.heartbeat(heartbeat)
        report = agent.report()
        await _until_waiting(report)
        await heartbeat.rollback()

    assert (await report).status_code == 200
    assert await agent.row() == agent.counts


async def test_a_report_sent_twice_is_counted_once(agent: Agent) -> None:
    """The agent sends a report again when it got no answer, and the first one
    can still be waiting for the heartbeat."""
    batch_id = uuid.uuid4().hex
    async with _TestSessionLocal() as heartbeat:
        await agent.heartbeat(heartbeat)
        sent = [agent.report(batch_id), agent.report(batch_id)]
        await _until_waiting(*sent)
        await heartbeat.commit()

    answers = await asyncio.gather(*sent)
    assert [a.status_code for a in answers] == [200, 200], [a.text for a in answers]
    assert sorted(a.json()["duplicate"] for a in answers) == [False, True]
    assert await agent.row() == {**agent.counts, **MEMORY_COLUMNS}


async def test_two_reports_for_one_minute_side_by_side(agent: Agent) -> None:
    """Neither overwrites what the other one added."""
    async with _TestSessionLocal() as other:
        await agent.heartbeat(other)
        await other.commit()
        await other.execute(select(agent.sample.server_id).with_for_update())
        sent = [agent.report(), agent.report()]
        await _until_waiting(*sent)
        await other.rollback()

    assert [a.status_code for a in await asyncio.gather(*sent)] == [200, 200]
    twice = {name: 2 * count for name, count in agent.counts.items()}
    assert await agent.row() == {**twice, **MEMORY_COLUMNS}
