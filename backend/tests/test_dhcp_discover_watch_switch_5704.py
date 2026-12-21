"""The DISCOVER watch is switched on by the alert rule, not an env var (#5704).

The ``dhcp_discover_flood`` rule reads only what a Kea agent's DISCOVER watch
ships, and nothing in the product turned the watch on. The bundle now carries
``discover_watch`` while an enabled rule exists; the heartbeat reports whether
it is running; the rule API says so when it is not. What each group would look
like if it broke:

* bundle -- the flag is never sent (the watch stays off), or is sent without
  moving the ETag (the agents never re-fetch);
* rule changes -- enabling, disabling or deleting the rule leaves the stored
  bundle stale, so the agent never hears it;
* report / rule API -- an enabled rule with no watch behind it looks healthy.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import agents as dhcp_agents
from app.models.alerts import AlertRule
from app.models.dhcp import DHCPServer
from app.services.alerts import RULE_TYPE_DHCP_DISCOVER_FLOOD
from app.services.dhcp.config_bundle import build_config_bundle
from tests.test_dhcp_agent_bundle_1111 import (
    _estate,
    _is_current,
    _poll,
    _stored,
    _worker_render,
)
from tests.test_dhcp_pxe_vendor_match_validation import _headers


@pytest.fixture(autouse=True)
def _short_poll(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dhcp_agents, "LONGPOLL_TIMEOUT_SECONDS", 0)


async def _rule(db: AsyncSession, *, enabled: bool = True) -> AlertRule:
    r = AlertRule(
        name="flood",
        rule_type=RULE_TYPE_DHCP_DISCOVER_FLOOD,
        severity="warning",
        enabled=enabled,
    )
    db.add(r)
    await db.commit()
    return r


async def _wire(db: AsyncSession, server_id: Any) -> dict[str, Any]:
    import json

    stored = await _stored(db, server_id)
    assert stored is not None
    return json.loads(stored.body)


async def test_bundle_flag_follows_the_rule_and_moves_the_etag(db_session: AsyncSession) -> None:
    ids = await _estate(db_session)
    server = await db_session.get(DHCPServer, ids["server"])
    assert server is not None

    off = await build_config_bundle(db_session, server)
    assert off.discover_watch is False
    await _rule(db_session, enabled=False)  # a disabled rule asks for nothing
    assert (await build_config_bundle(db_session, server)).etag == off.etag

    rule = await db_session.get(AlertRule, (await _only_rule_id(db_session)))
    assert rule is not None
    rule.enabled = True
    await db_session.commit()
    on = await build_config_bundle(db_session, server)
    assert on.discover_watch is True
    assert on.etag != off.etag  # the agents' long-poll sees a change

    # An agentless server cannot watch, whatever the rule says.
    server.driver = "windows_dhcp"
    assert (await build_config_bundle(db_session, server)).discover_watch is False


async def _only_rule_id(db: AsyncSession) -> Any:
    from sqlalchemy import select

    return (await db.execute(select(AlertRule.id))).scalar_one()


async def test_wire_bundle_always_says_so(db_session: AsyncSession) -> None:
    ids = await _estate(db_session)
    await _worker_render(db_session, ids["server"])
    assert (await _wire(db_session, ids["server"]))["discover_watch"] is False
    await _rule(db_session)
    await _worker_render(db_session, ids["server"])
    assert (await _wire(db_session, ids["server"]))["discover_watch"] is True


async def test_rule_create_toggle_and_delete_each_dirty_the_bundle(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _estate(db_session)
    h = await _headers(db_session)
    await _worker_render(db_session, ids["server"])
    first = (await _poll(client, ids)).headers["etag"]
    assert await _is_current(db_session, ids["server"])

    created = await client.post(
        "/api/v1/alerts/rules",
        headers=h,
        json={"name": "f", "rule_type": RULE_TYPE_DHCP_DISCOVER_FLOOD, "enabled": False},
    )
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    assert not await _is_current(db_session, ids["server"])
    await _worker_render(db_session, ids["server"])
    assert (await _poll(client, ids)).headers["etag"] == first  # disabled: no change

    r = await client.patch(f"/api/v1/alerts/rules/{rid}", headers=h, json={"enabled": True})
    assert r.status_code == 200, r.text
    assert not await _is_current(db_session, ids["server"])
    await _worker_render(db_session, ids["server"])
    resp = await _poll(client, ids, etag=first)
    assert resp.status_code == 200 and resp.headers["etag"] != first
    assert resp.json()["bundle"]["discover_watch"] is True

    # Delete is a Core statement the ORM listener cannot see.
    assert (await client.delete(f"/api/v1/alerts/rules/{rid}", headers=h)).status_code == 204
    assert not await _is_current(db_session, ids["server"])
    await _worker_render(db_session, ids["server"])
    assert (await _poll(client, ids)).headers["etag"] == first


async def test_an_unrelated_rule_does_not_dirty_the_bundle(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _estate(db_session)
    h = await _headers(db_session)
    await _worker_render(db_session, ids["server"])
    r = await client.post(
        "/api/v1/alerts/rules",
        headers=h,
        json={"name": "u", "rule_type": "subnet_utilization", "threshold_percent": 90},
    )
    assert r.status_code == 201, r.text
    assert await _is_current(db_session, ids["server"])


async def test_heartbeat_stores_the_reported_state(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _estate(db_session)
    for state in ("running", "failed", "off"):
        r = await client.post(
            "/api/v1/dhcp/agents/heartbeat", headers=ids["agent"], json={"discover_watch": state}
        )
        assert r.status_code == 200, r.text
        db_session.expire_all()
        srv = await db_session.get(DHCPServer, ids["server"])
        assert srv is not None and srv.discover_watch_state == state
    # A heartbeat that says nothing is an older agent (a rollback to 1.1.0):
    # the last value a newer agent wrote is cleared, so the rule warns as for
    # "no watch running" instead of trusting a stale "running".
    await client.post(
        "/api/v1/dhcp/agents/heartbeat", headers=ids["agent"], json={"discover_watch": "running"}
    )
    r = await client.post("/api/v1/dhcp/agents/heartbeat", headers=ids["agent"], json={})
    assert r.status_code == 200, r.text
    db_session.expire_all()
    srv = await db_session.get(DHCPServer, ids["server"])
    assert srv is not None and srv.discover_watch_state is None
    bad = await client.post(
        "/api/v1/dhcp/agents/heartbeat", headers=ids["agent"], json={"discover_watch": "maybe"}
    )
    assert bad.status_code == 422


async def test_rule_api_says_when_no_agent_runs_the_watch(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _estate(db_session)
    h = await _headers(db_session)
    rule = await _rule(db_session)
    rid = rule.id

    r = await client.get(f"/api/v1/alerts/rules/{rid}", headers=h)
    watch = r.json()["discover_watch"]
    assert watch["running_servers"] == []
    assert "No Kea DHCP agent reports" in watch["warning"]
    assert "DHCP_DISCOVER_WATCH_ENABLED" in watch["warning"]  # names the override

    # An agent that never reported is not "running".
    srv = await db_session.get(DHCPServer, ids["server"])
    assert srv is not None
    srv.discover_watch_state = "failed"
    await db_session.commit()
    listed = {x["id"]: x for x in (await client.get("/api/v1/alerts/rules", headers=h)).json()}
    watch = listed[str(rid)]["discover_watch"]
    assert watch["failed_servers"] == [srv.name] and watch["warning"]

    srv.discover_watch_state = "running"
    await db_session.commit()
    watch = (await client.get(f"/api/v1/alerts/rules/{rid}", headers=h)).json()["discover_watch"]
    assert watch["running_servers"] == [srv.name]
    assert watch["warning"] is None

    # Windows DHCP servers are named as unable to watch.
    db_session.add(DHCPServer(name="win-1", driver="windows_dhcp", host="10.9.9.9", port=67))
    srv.discover_watch_state = None
    await db_session.commit()
    watch = (await client.get(f"/api/v1/alerts/rules/{rid}", headers=h)).json()["discover_watch"]
    assert watch["agentless_servers"] == 1
    assert "Windows DHCP servers cannot be watched" in watch["warning"]


async def test_other_rules_carry_no_watch_status(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    r = await client.post(
        "/api/v1/alerts/rules",
        headers=h,
        json={"name": "u", "rule_type": "subnet_utilization", "threshold_percent": 90},
    )
    assert r.status_code == 201
    assert r.json()["discover_watch"] is None


async def test_mcp_list_alert_rules_reports_the_watch(db_session: AsyncSession) -> None:
    from app.models.auth import User
    from app.services.ai.tools.network import ListAlertRulesArgs, list_alert_rules

    await _estate(db_session)
    await _rule(db_session)
    rows = await list_alert_rules(db_session, User(), ListAlertRulesArgs())
    flood = next(x for x in rows if x["rule_type"] == RULE_TYPE_DHCP_DISCOVER_FLOOD)
    assert flood["discover_watch"]["warning"]
