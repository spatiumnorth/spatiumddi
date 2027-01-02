"""Query-log sampling at the agent, with exact counters at the control plane (#4730).

The agent ships one query in N plus exact counters for every query it saw.
These tests pin what the control plane does with that: rows carry the weight
they stand for, errors stay weight 1, counters accumulate and replay safely,
and the analytics read the exact figures rather than the sample.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns.agents import QueryLogBatch, agent_query_log_entries
from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dns import DNSServer, DNSServerGroup, DNSServerOptions
from app.models.logs import DNSQueryLogCounter, DNSQueryLogEntry
from app.services.dns.agent_config import build_config_bundle, render_bundle_body
from app.tasks.dns_server_removal import remove_server_with_session

pytestmark = pytest.mark.asyncio

_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_NOW = datetime.now(UTC) - timedelta(minutes=5)
_STAMP = f"{_NOW.day:02d}-{_MONTHS[_NOW.month - 1]}-{_NOW.year} {_NOW:%H:%M:%S}"


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _q(port: int, qname: str, qtype: str = "A") -> str:
    return (
        f"{_STAMP}.480 queries: info: client @0x7f83 10.1.2.3#{port} "
        f"({qname}): view internal: query: {qname} IN {qtype} +E(0)K (127.0.0.1)"
    )


def _r(port: int, qname: str, rcode: str) -> str:
    return (
        f"{_STAMP}.490 responses: info: client @0x7f83 10.1.2.3#{port} "
        f"({qname}): view internal: response: {qname} IN A {rcode} 1 1 1 +E(0)K (127.0.0.1)"
    )


async def _server(db: AsyncSession, group: DNSServerGroup | None = None) -> DNSServer:
    if group is None:
        group = DNSServerGroup(name=f"g-{_tag()}", description="")
        db.add(group)
        await db.flush()
    s = DNSServer(name=f"s-{_tag()}", host="127.0.0.1", port=53, driver="bind9", group_id=group.id)
    db.add(s)
    await db.flush()
    return s


async def _ingest(db: AsyncSession, server: DNSServer, **body: Any) -> dict[str, Any]:
    return dict(await agent_query_log_entries(QueryLogBatch(**body), db, auth=(server, {})))


async def _token(db: AsyncSession, permissions: list[dict] | None) -> dict[str, str]:
    u = User(
        username=f"u-{_tag()}",
        email=f"{_tag()}@example.test",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=permissions is None,
    )
    db.add(u)
    await db.flush()
    if permissions is not None:
        role = Role(name=f"r-{_tag()}", description="", permissions=permissions)
        db.add(role)
        await db.flush()
        grp = Group(name=f"g-{_tag()}", description="")
        grp.roles = [role]
        grp.users = [u]
        db.add(grp)
        await db.flush()
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def test_sampled_rows_carry_their_weight_and_errors_stay_one(
    db_session: AsyncSession,
) -> None:
    server = await _server(db_session)
    res = await _ingest(
        db_session,
        server,
        lines=[
            _q(1, "a.example.test"),
            _r(1, "a.example.test", "NOERROR"),
            _q(2, "b.example.test"),
            _r(2, "b.example.test", "SERVFAIL"),
            _q(3, "c.example.test"),
            _r(3, "c.example.test", "NOERROR"),
        ],
        sample_rate=50,
        exact=[2, 3],  # the agent rescued query 2 (SERVFAIL) and its response
    )
    assert res["inserted"] == 3
    rows = {
        r.qname: r for r in (await db_session.execute(select(DNSQueryLogEntry))).scalars().all()
    }
    assert rows["a.example.test"].sample_weight == 50
    assert rows["c.example.test"].sample_weight == 50
    assert rows["b.example.test"].sample_weight == 1
    assert {r.sample_rate for r in rows.values()} == {50}


async def test_error_on_a_sampled_in_query_is_weight_one(
    db_session: AsyncSession,
) -> None:
    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(7, "x.example.test"), _r(7, "x.example.test", "REFUSED")],
        sample_rate=20,
    )
    row = (await db_session.execute(select(DNSQueryLogEntry))).scalars().one()
    assert row.rcode == "REFUSED"
    assert row.sample_weight == 1


async def test_unsampled_batch_is_unchanged(db_session: AsyncSession) -> None:
    server = await _server(db_session)
    await _ingest(db_session, server, lines=[_q(1, "a.example.test")])
    row = (await db_session.execute(select(DNSQueryLogEntry))).scalars().one()
    assert (row.sample_rate, row.sample_weight) == (1, 1)
    assert (
        await db_session.execute(select(func.count()).select_from(DNSQueryLogCounter))
    ).scalar_one() == 0


async def test_counters_accumulate_and_a_replayed_batch_is_counted_once(
    db_session: AsyncSession,
) -> None:
    server = await _server(db_session)
    at = datetime.now(UTC) - timedelta(minutes=1)
    counters = {
        "total": 1000,
        "qtype": {"A": 900, "aaaa": 100},
        "rcode": {"NOERROR": 990, "SERVFAIL": 10},
        "client": {"10.1.2.3": 1000},
        "name": {"a.example.test": 600, "_other": 400},
        "at": at.isoformat(),
    }
    bid = "a" * 32
    res = await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test")],
        sample_rate=100,
        counters=counters,
        batch_id=bid,
    )
    assert res["counters_stored"] == 1 + 2 + 2 + 1 + 2
    again = await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test")],
        sample_rate=100,
        counters=counters,
        batch_id=bid,
    )
    assert again["duplicate"] is True
    # A second, different batch in the same minute adds to the same buckets.
    await _ingest(
        db_session,
        server,
        lines=[],
        sample_rate=100,
        counters={**counters, "total": 500},
        batch_id="b" * 32,
    )
    total = (
        (
            await db_session.execute(
                select(DNSQueryLogCounter.count).where(DNSQueryLogCounter.dimension == "total")
            )
        )
        .scalars()
        .all()
    )
    assert total == [1500]
    qtypes = {
        r.key: r.count
        for r in (
            await db_session.execute(
                select(DNSQueryLogCounter).where(DNSQueryLogCounter.dimension == "qtype")
            )
        ).scalars()
    }
    assert qtypes == {"A": 900 + 900, "AAAA": 100 + 100}
    assert (
        await db_session.execute(select(func.count()).select_from(DNSQueryLogEntry))
    ).scalar_one() == 1


async def test_counters_older_than_retention_are_skipped(
    db_session: AsyncSession,
) -> None:
    server = await _server(db_session)
    res = await _ingest(
        db_session,
        server,
        lines=[],
        sample_rate=10,
        counters={
            "total": 5,
            "at": (datetime.now(UTC) - timedelta(days=3)).isoformat(),
        },
    )
    assert res["counters_stored"] == 0


async def test_bad_sample_rate_is_refused(db_session: AsyncSession) -> None:
    with pytest.raises(ValueError):
        QueryLogBatch(lines=[], sample_rate=0)


async def test_analytics_read_exact_counters_not_the_sample(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test"), _q(2, "b.example.test")],
        sample_rate=100,
        counters={
            "total": 10_000,
            "qtype": {"A": 9000, "AAAA": 1000},
            "rcode": {"NOERROR": 9990, "SERVFAIL": 10},
            "client": {"10.1.2.3": 10_000},
            "name": {"a.example.test": 7000, "b.example.test": 3000},
            "at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        },
    )
    await db_session.commit()
    h = await _token(db_session, None)
    r = await client.post(
        "/api/v1/logs/dns-queries/analytics",
        json={"server_id": str(server.id)},
        headers=h,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sampled"] is True and body["sample_rate"] == 100
    assert body["total_queries"] == 10_000
    assert {x["key"]: x["count"] for x in body["qtype_distribution"]} == {
        "A": 9000,
        "AAAA": 1000,
    }
    assert body["top_qnames"][0] == {"key": "a.example.test", "count": 7000}
    assert body["top_clients"] == [{"key": "10.1.2.3", "count": 10_000}]
    rc = {x["key"]: x["count"] for x in body["rcode_distribution"]}
    assert rc["NOERROR"] == 9990 and rc["SERVFAIL"] == 10

    rows = await client.post(
        "/api/v1/logs/dns-queries", json={"server_id": str(server.id)}, headers=h
    )
    assert {e["sample_rate"] for e in rows.json()["events"]} == {100}
    assert {e["sample_weight"] for e in rows.json()["events"]} == {100}


async def test_filtered_analytics_on_a_sampled_log_sum_weights(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#4072 filters cannot narrow the counters, so they are not mixed in."""
    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test"), _q(2, "b.example.test")],
        sample_rate=100,
        counters={"total": 10_000, "name": {"a.example.test": 7000, "b.example.test": 3000}},
    )
    await db_session.commit()
    h = await _token(db_session, None)
    r = await client.post(
        "/api/v1/logs/dns-queries/analytics",
        json={"server_id": str(server.id), "q": "a.example"},
        headers=h,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sampled"] is True and body["sample_rate"] == 100
    assert body["total_queries"] == 100
    assert body["top_qnames"] == [{"key": "a.example.test", "count": 100}]
    assert body["rcode_distribution"] == [{"key": "UNKNOWN", "count": 100}]


async def test_unsampled_analytics_are_unchanged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)
    await _ingest(db_session, server, lines=[_q(1, "a.example.test"), _q(2, "a.example.test")])
    await db_session.commit()
    h = await _token(db_session, None)
    body = (
        await client.post(
            "/api/v1/logs/dns-queries/analytics",
            json={"server_id": str(server.id)},
            headers=h,
        )
    ).json()
    assert body["sampled"] is False and body["total_queries"] == 2


async def test_analytics_counters_respect_the_callers_scope(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    mine = await _server(db_session)
    other = await _server(db_session)
    for s, n in ((mine, 10), (other, 99_999)):
        await _ingest(
            db_session,
            s,
            lines=[_q(1, "a.example.test")],
            sample_rate=10,
            counters={
                "total": n,
                "at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
            },
        )
    await db_session.commit()
    scoped = await _token(
        db_session,
        [{"action": "read", "resource_type": "server", "resource_id": str(mine.id)}],
    )
    body = (await client.post("/api/v1/logs/dns-queries/analytics", json={}, headers=scoped)).json()
    assert body["total_queries"] == 10
    nobody = await _token(db_session, [])
    r = await client.post("/api/v1/logs/dns-queries/analytics", json={}, headers=nobody)
    assert r.status_code == 403


async def test_option_roundtrips_validates_and_reaches_the_bundle(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)
    await db_session.commit()
    h = await _token(db_session, None)
    url = f"/api/v1/dns/groups/{server.group_id}/options"
    assert (await client.get(url, headers=h)).json()["query_log_sample_rate"] == 1
    # Sampling off ships no key at all, so an upgrade leaves the bundle bytes alone.
    assert "query_log_sample_rate" not in (await build_config_bundle(db_session, server))["options"]
    assert (
        "query_log_sample_rate"
        not in (await render_bundle_body(db_session, server)).body["options"]
    )
    assert (await client.put(url, json={"query_log_sample_rate": 0}, headers=h)).status_code == 422
    r = await client.put(
        url, json={"query_log_enabled": True, "query_log_sample_rate": 25}, headers=h
    )
    assert r.status_code == 200, r.text
    assert r.json()["query_log_sample_rate"] == 25
    opts = (
        (
            await db_session.execute(
                select(DNSServerOptions).where(DNSServerOptions.group_id == server.group_id)
            )
        )
        .scalars()
        .one()
    )
    assert opts.query_log_sample_rate == 25
    bundle = await build_config_bundle(db_session, server)
    assert bundle["options"]["query_log_sample_rate"] == 25
    rendered = await render_bundle_body(db_session, server)
    assert rendered.body["options"]["query_log_sample_rate"] == 25


async def test_top_dns_clients_report_sums_weights(db_session: AsyncSession) -> None:
    """The report counts queries, not stored rows (a sampled row stands for N)."""
    from app.api.v1.reports.router import compute_top_dns_clients  # noqa: PLC0415

    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test"), _q(2, "b.example.test")],
        sample_rate=40,
    )
    rows = await compute_top_dns_clients(db_session)
    assert [(r.client_ip, r.query_count) for r in rows] == [("10.1.2.3", 80)]


async def test_stream_event_and_counter_keys_are_sane(db_session: AsyncSession) -> None:
    from app.services.log_stream_forward import dns_event  # noqa: PLC0415

    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test")],
        sample_rate=7,
        counters={"total": 3, "name": {"bad\x00name.test": 3}},
    )
    row = (await db_session.execute(select(DNSQueryLogEntry))).scalars().one()
    ev = dns_event(row, None)
    assert ev["sample_rate"] == 7 and ev["sample_weight"] == 7
    keys = (await db_session.execute(select(DNSQueryLogCounter.key))).scalars().all()
    assert "badname.test" in keys


async def test_removing_a_server_keeps_the_exact_totals(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#6065: the rows outlive the server, so the counters must too."""
    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test")],
        sample_rate=20,
        counters={
            "total": 6_000,
            "qtype": {"A": 6_000},
            "client": {"10.1.2.3": 6_000},
            "at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        },
    )
    await _ingest(db_session, server, lines=[_q(2, "b.example.test")])
    await db_session.commit()
    h = await _token(db_session, None)

    async def read() -> dict[str, Any]:
        r = await client.post("/api/v1/logs/dns-queries/analytics", json={}, headers=h)
        assert r.status_code == 200, r.text
        return dict(r.json())

    before = await read()
    assert before["total_queries"] == 6_001
    gone = await client.delete(
        f"/api/v1/dns/groups/{server.group_id}/servers/{server.id}", headers=h
    )
    assert gone.status_code == 202, gone.text
    done = await remove_server_with_session(db_session, server.id)
    assert done["status"] == "removed", done
    after = await read()
    assert after["total_queries"] == 6_001
    for panel in ("qtype_distribution", "top_clients", "top_qnames", "top_views"):
        assert after[panel] == before[panel], panel

    # A caller who may not read orphaned rows gets none of their counters.
    other = await _server(db_session)
    await db_session.commit()
    scoped = await _token(
        db_session,
        [{"action": "read", "resource_type": "server", "resource_id": str(other.id)}],
    )
    body = (await client.post("/api/v1/logs/dns-queries/analytics", json={}, headers=scoped)).json()
    assert body["total_queries"] == 0


async def test_no_share_of_a_sampled_total_exceeds_the_whole(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The view split is an estimate and can overshoot the exact total."""
    server = await _server(db_session)
    await _ingest(
        db_session,
        server,
        lines=[_q(1, "a.example.test"), _q(2, "a.example.test")],
        sample_rate=100,
        counters={
            "total": 150,
            "at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        },
    )
    await db_session.commit()
    h = await _token(db_session, None)
    body = (await client.post("/api/v1/logs/dns-queries/analytics", json={}, headers=h)).json()
    assert body["total_queries"] == 150
    assert body["top_views"] == [{"key": "internal", "count": 150}]
