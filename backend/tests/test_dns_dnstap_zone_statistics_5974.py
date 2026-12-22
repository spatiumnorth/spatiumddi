"""BIND9 dnstap per server group and per-zone statistics (#5974)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup, DNSView, DNSZone
from app.models.metrics import DNSMetricSample, DNSZoneMetricSample
from app.services.dns.agent_config import build_config_bundle
from app.services.dns.agent_token import mint_agent_token
from app.tasks.prune_metrics import _sweep_with_session


async def _user(db: AsyncSession, *, superadmin: bool = True) -> dict[str, str]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="u",
        hashed_password=hash_password("password123"),
        is_superadmin=superadmin,
    )
    u.groups = []
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _group(db: AsyncSession, driver: str = "bind9") -> tuple[DNSServerGroup, DNSServer]:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    s = DNSServer(
        group_id=g.id, name="ns1", driver=driver, host="ns1", port=53, agent_id=uuid.uuid4()
    )
    db.add(s)
    await db.flush()
    return g, s


async def _zone(db: AsyncSession, group: DNSServerGroup, name: str, **fields: object) -> DNSZone:
    z = DNSZone(
        group_id=group.id,
        name=name,
        zone_type=str(fields.pop("zone_type", "primary")),
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
        **fields,
    )
    db.add(z)
    await db.flush()
    return z


async def _bundle(db: AsyncSession, server_id: uuid.UUID) -> dict:
    db.expire_all()
    server = await db.get(DNSServer, server_id)
    assert server is not None
    return await build_config_bundle(db, server)


_DNSTAP = {"enabled": True, "message_types": ["client", "auth"], "sample_rate": 4}


@pytest.mark.asyncio
async def test_off_ships_nothing_and_on_ships_the_block(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    await _zone(db_session, group, "a.example.")
    gid, sid = group.id, server.id
    await db_session.commit()
    before = await _bundle(db_session, sid)
    assert "dnstap" not in before["options"]
    assert all("statistics" not in z for z in before["zones"])

    url = f"/api/v1/dns/groups/{gid}/options"
    # An off block on a group that never set dnstap stores nothing.
    r = await client.put(url, json={"dnstap": {"enabled": False}}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["dnstap"] is None
    assert (await _bundle(db_session, sid))["etag"] == before["etag"]

    r = await client.put(url, json={"dnstap": _DNSTAP}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["dnstap"]["message_types"] == ["auth", "client"]
    after = await _bundle(db_session, sid)
    assert after["options"]["dnstap"]["message_types"] == ["auth", "client"]
    assert after["options"]["dnstap"]["sample_rate"] == 4
    assert "enabled" not in after["options"]["dnstap"]
    assert after["etag"] != before["etag"]
    assert after["structural_etag"] != before["structural_etag"]

    r = await client.put(url, json={"dnstap": {**_DNSTAP, "enabled": False}}, headers=headers)
    assert r.status_code == 200, r.text
    off = await _bundle(db_session, sid)
    assert "dnstap" not in off["options"]
    assert off["etag"] == before["etag"]

    r = await client.put(url, json={"dnstap": None}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["dnstap"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "block",
    [
        {"enabled": True, "message_types": []},
        {"enabled": True, "message_types": ["all;}; evil"]},
        {"enabled": True, "target": "tcp"},
        {"enabled": True, "target": "tcp", "host": "c.example.com"},
        {"enabled": True, "target": "tcp", "host": "c example", "port": 1},
        {"enabled": True, "target": "tcp", "host": "c.example.com", "port": 70000},
        {"enabled": True, "target": "tcp", "host": "c.test", "port": 1, "format": "dnstap"},
        {"enabled": True, "sample_rate": 0},
        {"enabled": True, "zones": ['x"; }']},
        {"enabled": True, "file_max_mb": 101},
        {"enabled": True, "file_path": "/etc/passwd"},
    ],
)
async def test_bad_dnstap_settings_are_422(
    client: AsyncClient, db_session: AsyncSession, block: dict
) -> None:
    headers = await _user(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options", json={"dnstap": block}, headers=headers
    )
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_ipv6_collector_and_syslog_default_port(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"dnstap": {"enabled": True, "target": "syslog", "host": "[2001:db8::5]"}},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["dnstap"]["host"] == "2001:db8::5"
    assert r.json()["dnstap"]["port"] == 514


@pytest.mark.asyncio
@pytest.mark.parametrize("driver", ["powerdns", "technitium"])
async def test_other_drivers_refuse_both_settings(
    client: AsyncClient, db_session: AsyncSession, driver: str
) -> None:
    headers = await _user(db_session)
    group, _ = await _group(db_session, driver)
    zone = await _zone(db_session, group, "a.example.")
    gid, zid = group.id, zone.id
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{gid}/options", json={"dnstap": _DNSTAP}, headers=headers
    )
    assert r.status_code == 422, r.text
    r = await client.put(
        f"/api/v1/dns/groups/{gid}/zones/{zid}",
        json={"statistics_enabled": True},
        headers=headers,
    )
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_a_restricted_user_cannot_set_or_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session, superadmin=False)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options", json={"dnstap": _DNSTAP}, headers=headers
    )
    assert r.status_code == 403
    assert (await client.get("/api/v1/metrics/dns/zones", headers=headers)).status_code == 403


@pytest.mark.asyncio
async def test_zone_statistics_flag_reaches_the_bundle_for_that_zone_only(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    zone = await _zone(db_session, group, "a.example.")
    await _zone(db_session, group, "b.example.")
    gid, sid, zid = group.id, server.id, zone.id
    await db_session.commit()
    before = await _bundle(db_session, sid)

    url = f"/api/v1/dns/groups/{gid}/zones/{zid}"
    r = await client.put(url, json={"statistics_enabled": True}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["statistics_enabled"] is True
    after = await _bundle(db_session, sid)
    flags = {z["name"]: z.get("statistics") for z in after["zones"]}
    assert flags == {"a.example.": True, "b.example.": None}
    assert after["structural_etag"] != before["structural_etag"]

    r = await client.put(url, json={"statistics_enabled": None}, headers=headers)
    assert r.status_code == 422, r.text
    r = await client.put(url, json={"statistics_enabled": False}, headers=headers)
    assert r.status_code == 200, r.text
    assert (await _bundle(db_session, sid))["etag"] == before["etag"]


@pytest.mark.asyncio
async def test_a_forward_zone_is_refused_statistics(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, _ = await _group(db_session)
    gid = group.id
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dns/groups/{gid}/zones",
        json={
            "name": "f.example",
            "zone_type": "forward",
            "forwarders": ["192.0.2.1"],
            "statistics_enabled": True,
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text
    r = await client.post(
        f"/api/v1/dns/groups/{gid}/zones",
        json={"name": "p.example", "statistics_enabled": True},
        headers=headers,
    )
    assert r.status_code == 201, r.text
    assert r.json()["statistics_enabled"] is True


def _auth(server: DNSServer) -> dict[str, str]:
    token, _ = mint_agent_token(str(server.id), str(server.agent_id), "fp")
    return {"Authorization": f"Bearer {token}"}


def _report(bucket: datetime, zones: list[dict] | None = None, **extra: object) -> dict:
    body: dict = {"bucket_at": bucket.isoformat(), "queries_total": 5, **extra}
    if zones is not None:
        body["zones"] = zones
    return body


@pytest.mark.asyncio
async def test_reports_are_stored_per_zone_and_served(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    view = DNSView(group_id=group.id, name="internal", match_clients=["any"])
    db_session.add(view)
    await db_session.flush()
    shared = await _zone(db_session, group, "a.example.", statistics_enabled=True)
    pinned = await _zone(db_session, group, "b.example.", statistics_enabled=True, view_id=view.id)
    await _zone(db_session, group, "off.example.")
    agent = _auth(server)
    shared_id, pinned_id, sid = shared.id, pinned.id, server.id
    await db_session.commit()

    now = datetime.now(UTC).replace(second=0, microsecond=0)
    counters = {"queries": 6, "noerror": 4, "nxdomain": 2, "servfail": 0}
    zones = [
        # A shared zone answers in every view: the views add up.
        {"view": "internal", "zone": "a.example", **counters},
        {"view": "external", "zone": "A.example", **counters},
        {"view": "internal", "zone": "b.example", **counters},
        # Pinned to another view, not selected, or unknown: dropped.
        {"view": "external", "zone": "b.example", **counters},
        {"view": "internal", "zone": "off.example", **counters},
        {"view": "internal", "zone": "gone.example", **counters},
    ]
    url = "/api/v1/dns/agents/metrics"
    body = _report(now, zones, batch_id="b" * 32)
    assert (await client.post(url, json=body, headers=agent)).status_code == 200
    # A replayed batch adds nothing; a second delta for the minute accumulates.
    assert (await client.post(url, json=body, headers=agent)).json()["duplicate"] is True
    again = _report(now, zones[:1], batch_id="c" * 32)
    assert (await client.post(url, json=again, headers=agent)).status_code == 200
    # An agent older than #5974 sends no ``zones``.
    assert (await client.post(url, json=_report(now), headers=agent)).status_code == 200

    r = await client.get(f"/api/v1/metrics/dns/zones?server_id={sid}&window=1h", headers=headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["zone_total"] == 2
    by_id = {z["zone_id"]: z for z in data["zones"]}
    assert by_id[str(shared_id)]["queries"] == 18
    assert by_id[str(shared_id)]["nxdomain"] == 6
    assert by_id[str(pinned_id)]["queries"] == 6
    assert by_id[str(pinned_id)]["view"] == "internal"
    assert by_id[str(shared_id)]["points"][0]["covered_seconds"] == 60
    assert [z["zone_id"] for z in data["zones"]][0] == str(shared_id)

    # A zone in the Trash drops out; a restore brings its history back.
    zone = await db_session.get(DNSZone, shared_id)
    assert zone is not None
    zone.deleted_at = datetime.now(UTC)
    await db_session.commit()
    r = await client.get("/api/v1/metrics/dns/zones?window=1h", headers=headers)
    assert [z["zone_id"] for z in r.json()["zones"]] == [str(pinned_id)]


@pytest.mark.asyncio
async def test_thousands_of_zones_in_one_report_and_the_prune(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    db_session.add_all(
        [
            DNSZone(
                group_id=group.id,
                name=f"z{i}.example.",
                zone_type="primary",
                kind="forward",
                statistics_enabled=True,
                primary_ns="ns1.example.",
                admin_email="admin.example.",
            )
            for i in range(3000)
        ]
    )
    agent = _auth(server)
    await db_session.commit()
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    zones = [{"view": "_default", "zone": f"z{i}.example", "queries": i} for i in range(3000)]
    r = await client.post("/api/v1/dns/agents/metrics", json=_report(now, zones), headers=agent)
    assert r.status_code == 200, r.text
    r = await client.get("/api/v1/metrics/dns/zones?window=1h&limit=10", headers=headers)
    assert r.json()["zone_total"] == 3000
    assert [z["queries"] for z in r.json()["zones"]] == list(range(2999, 2989, -1))

    old = now - timedelta(days=30)
    await client.post("/api/v1/dns/agents/metrics", json=_report(old, zones[:5]), headers=agent)
    result = await _sweep_with_session(db_session)
    assert result["dns_zone_removed"] == 5
    assert await db_session.scalar(select(func.count()).select_from(DNSZoneMetricSample)) == 3000


@pytest.mark.asyncio
async def test_an_idle_zone_reads_zero_in_the_newest_bucket(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    await _zone(db_session, group, "a.example.", statistics_enabled=True)
    agent, sid = _auth(server), server.id
    await db_session.commit()
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    busy = [{"view": "_default", "zone": "a.example", "queries": 600}]
    url = "/api/v1/dns/agents/metrics"
    for body in (_report(now - timedelta(minutes=30), busy), _report(now)):
        assert (await client.post(url, json=body, headers=agent)).status_code == 200

    r = await client.get(f"/api/v1/metrics/dns/zones?server_id={sid}&window=1h", headers=headers)
    points = r.json()["zones"][0]["points"]
    assert [(p["queries"], p["covered_seconds"]) for p in points] == [(600, 60), (0, 60)]


@pytest.mark.asyncio
async def test_a_heartbeat_only_minute_does_not_read_a_busy_zone_as_idle(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    await _zone(db_session, group, "a.example.", statistics_enabled=True)
    agent, sid = _auth(server), server.id
    await db_session.commit()
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    busy = [{"view": "_default", "zone": "a.example", "queries": 600}]
    body = _report(now - timedelta(minutes=1), busy, queries_total=600)
    url = "/api/v1/dns/agents/metrics"
    assert (await client.post(url, json=body, headers=agent)).status_code == 200
    # The heartbeat's memory sample for this minute, before the counters.
    beat = {"memory": {"used_bytes": 1024, "daemon_rss_bytes": 512}}
    r = await client.post("/api/v1/dns/agents/heartbeat", json=beat, headers=agent)
    assert r.status_code == 200, r.text
    assert await db_session.get(DNSMetricSample, (sid, now)) is not None

    r = await client.get(f"/api/v1/metrics/dns/zones?server_id={sid}&window=1h", headers=headers)
    points = r.json()["zones"][0]["points"]
    assert [(p["queries"], p["covered_seconds"]) for p in points] == [(600, 60)]


@pytest.mark.asyncio
async def test_dnstap_is_refused_and_reported_where_named_cannot_run_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, server = await _group(db_session)
    gid = group.id
    agent = _auth(server)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{gid}/options"

    beat = "/api/v1/dns/agents/heartbeat"
    r = await client.post(
        beat, json={}, headers={**agent, "X-Spatium-Agent-Features": "soa-timers,no-dnstap"}
    )
    assert r.status_code == 200, r.text
    r = await client.put(url, json={"dnstap": _DNSTAP}, headers=headers)
    assert r.status_code == 422, r.text
    assert "ns1" in r.text
    support = (await client.get(url, headers=headers)).json()["option_support"]["dnstap"]
    assert (support["state"], support["locked"]) == ("not_applied", True)

    # A second server that can run it: allowed, and the other is named.
    db_session.add(
        DNSServer(
            group_id=gid, name="ns2", driver="bind9", host="ns2", port=53, agent_id=uuid.uuid4()
        )
    )
    await db_session.commit()
    r = await client.put(url, json={"dnstap": _DNSTAP}, headers=headers)
    assert r.status_code == 200, r.text
    body = (await client.get(url, headers=headers)).json()
    assert body["option_support"]["dnstap"]["state"] == "partial"
    assert any("ns1" in w for w in body["unapplied_warnings"])


@pytest.mark.asyncio
async def test_a_collector_host_with_a_line_break_is_422(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"dnstap": {"enabled": True, "target": "tcp", "host": "c\n.test", "port": 1}},
        headers=headers,
    )
    assert r.status_code == 422, r.text
