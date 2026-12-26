"""BIND9 allow-update-forwarding, stale-refresh-time and recursion limits (#3570).

``allow_update_forwarding`` is a grant (a secondary relays client DDNS to the
primary), so it is empty by default, validated as an address-match list (an
ACL name must exist, no free text reaches named.conf), applies to BIND9 only
and, on a zone, to secondary zones only. The resolver limits are range-checked
and move the bundle etag. A group that sets none of them keeps its bundle.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSAcl, DNSServer, DNSServerGroup, DNSZone
from app.services.dns.agent_config import build_config_bundle


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"sa-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="sa",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    u.groups = []
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _bundle(db: AsyncSession, server_id: uuid.UUID) -> dict:
    db.expire_all()
    server = await db.get(DNSServer, server_id)
    assert server is not None
    return await build_config_bundle(db, server)


async def _group(db: AsyncSession, driver: str = "bind9") -> tuple[DNSServerGroup, DNSServer]:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    s = DNSServer(group_id=g.id, name="ns1", driver=driver, host="ns1", port=53)
    db.add(s)
    await db.flush()
    return g, s


_LIMITS = {"stale_refresh_time": 30, "max_recursion_queries": 75, "max_query_count": 300}


@pytest.mark.asyncio
async def test_default_bundle_is_unchanged_and_limits_move_the_etag(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    sid = server.id
    await db_session.commit()
    before = await _bundle(db_session, sid)
    # Unchanged on upgrade: nothing new is shipped until an operator opts in.
    for key in ("allow_update_forwarding", *_LIMITS):
        assert key not in before["options"]

    body = {**_LIMITS, "allow_update_forwarding": ["10.0.0.0/8"]}
    r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=body, headers=headers)
    assert r.status_code == 200, r.text
    for k, v in body.items():
        assert r.json()[k] == v

    after = await _bundle(db_session, sid)
    for k, v in body.items():
        assert after["options"][k] == v
    assert after["etag"] != before["etag"]


@pytest.mark.asyncio
async def test_limits_and_the_list_can_be_cleared(client: AsyncClient, db_session: AsyncSession):
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    sid = server.id
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/options"
    first = await _bundle(db_session, sid)
    body = {**_LIMITS, "allow_update_forwarding": ["10.0.0.0/8"]}
    assert (await client.put(url, json=body, headers=headers)).status_code == 200
    r = await client.put(
        url,
        json={**dict.fromkeys(_LIMITS), "allow_update_forwarding": []},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    for k in _LIMITS:
        assert r.json()[k] is None
    assert r.json()["allow_update_forwarding"] == []
    assert (await _bundle(db_session, sid))["etag"] == first["etag"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"max_recursion_queries": 0},
        {"max_recursion_queries": 1001},
        {"max_query_count": 0},
        {"max_query_count": 10001},
        {"stale_refresh_time": -1},
        {"stale_refresh_time": 86401},
        {"stale_refresh_time": "soon"},
    ],
)
async def test_out_of_range_limits_are_422(
    client: AsyncClient, db_session: AsyncSession, body: dict
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=body, headers=headers)
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value",
    [
        ["undefined-acl"],
        ["10.0.0.300"],
        ["10.0.0.0/8; }; controls { "],
        ["key nosuchkey"],
    ],
)
async def test_a_bad_group_list_is_refused_and_not_stored(
    client: AsyncClient, db_session: AsyncSession, value: list[str]
):
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    sid = server.id
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"allow_update_forwarding": value},
        headers=headers,
    )
    assert r.status_code == 422, r.text
    assert "allow_update_forwarding" not in (await _bundle(db_session, sid))["options"]


@pytest.mark.asyncio
async def test_a_defined_acl_is_accepted_and_protected_from_delete(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    acl = DNSAcl(group_id=group.id, name="ddns-clients", description="")
    db_session.add(acl)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"allow_update_forwarding": ["ddns-clients"]},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/acls/{acl.id}", headers=headers)
    assert r.status_code == 409, r.text
    assert "allow_update_forwarding" in str(r.json())


@pytest.mark.asyncio
async def test_a_powerdns_group_refuses_the_options(client: AsyncClient, db_session: AsyncSession):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session, "powerdns")
    await db_session.commit()
    for body in (
        {"allow_update_forwarding": ["10.0.0.0/8"]},
        {"max_recursion_queries": 75},
        {"max_query_count": 300},
        {"stale_refresh_time": 30},
    ):
        r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=body, headers=headers)
        assert r.status_code == 422, (body, r.text)
        assert "PowerDNS" in str(r.json()["detail"])


@pytest.mark.asyncio
async def test_a_technitium_group_refuses_the_options(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session, "technitium")
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"allow_update_forwarding": ["10.0.0.0/8"]},
        headers=headers,
    )
    assert r.status_code == 422, r.text


# ── zone level ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_secondary_zone_stores_ships_and_clears_its_own_list(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    sid = server.id
    await db_session.commit()
    base = f"/api/v1/dns/groups/{group.id}/zones"
    r = await client.post(
        base,
        json={
            "name": "sec.example",
            "zone_type": "secondary",
            "masters": ["192.0.2.1"],
            "allow_update_forwarding": ["192.0.2.0/24"],
        },
        headers=headers,
    )
    assert r.status_code == 201, r.text
    assert r.json()["allow_update_forwarding"] == ["192.0.2.0/24"]
    zone_id = r.json()["id"]
    (z,) = [z for z in (await _bundle(db_session, sid))["zones"] if "sec.example" in z["name"]]
    assert z["allow_update_forwarding"] == ["192.0.2.0/24"]

    r = await client.put(
        f"{base}/{zone_id}", json={"allow_update_forwarding": None}, headers=headers
    )
    assert r.status_code == 200, r.text
    assert r.json()["allow_update_forwarding"] is None
    (z,) = [z for z in (await _bundle(db_session, sid))["zones"] if "sec.example" in z["name"]]
    assert "allow_update_forwarding" not in z


@pytest.mark.asyncio
async def test_a_zone_list_is_validated_like_the_group_one(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dns/groups/{group.id}/zones",
        json={
            "name": "sec.example",
            "zone_type": "secondary",
            "masters": ["192.0.2.1"],
            "allow_update_forwarding": ["undefined-acl"],
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["field"] == "allow_update_forwarding"


@pytest.mark.asyncio
@pytest.mark.parametrize("zone_type", ["primary", "stub"])
async def test_only_a_secondary_zone_takes_the_list(
    client: AsyncClient, db_session: AsyncSession, zone_type: str
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    body: dict = {
        "name": "z.example",
        "zone_type": zone_type,
        "allow_update_forwarding": ["192.0.2.0/24"],
    }
    if zone_type == "stub":
        body["masters"] = ["192.0.2.1"]
    r = await client.post(f"/api/v1/dns/groups/{group.id}/zones", json=body, headers=headers)
    assert r.status_code == 422, r.text
    assert "secondary" in str(r.json()["detail"])


@pytest.mark.asyncio
async def test_a_zone_on_a_powerdns_group_refuses_the_list(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session, "powerdns")
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dns/groups/{group.id}/zones",
        json={
            "name": "sec.example",
            "zone_type": "secondary",
            "masters": ["192.0.2.1"],
            "allow_update_forwarding": ["192.0.2.0/24"],
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text
    assert "BIND9 only" in str(r.json()["detail"])


@pytest.mark.asyncio
async def test_an_acl_a_zone_cites_cannot_be_deleted(client: AsyncClient, db_session: AsyncSession):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    acl = DNSAcl(group_id=group.id, name="ddns-clients", description="")
    db_session.add(acl)
    db_session.add(
        DNSZone(
            group_id=group.id,
            name="sec.example.",
            zone_type="secondary",
            kind="forward",
            masters=["192.0.2.1"],
            allow_update_forwarding=["ddns-clients"],
        )
    )
    await db_session.commit()
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/acls/{acl.id}", headers=headers)
    assert r.status_code == 409, r.text
    assert "sec.example." in str(r.json())


@pytest.mark.asyncio
async def test_a_dangling_zone_acl_is_dropped_to_deny_in_the_bundle(db_session: AsyncSession):
    group, server = await _group(db_session)
    db_session.add(
        DNSZone(
            group_id=group.id,
            name="sec.example.",
            zone_type="secondary",
            kind="forward",
            masters=["192.0.2.1"],
            allow_update_forwarding=["gone-acl"],
        )
    )
    await db_session.flush()
    bundle = await _bundle(db_session, server.id)
    (z,) = [z for z in bundle["zones"] if z["name"] == "sec.example."]
    # Dropping an undefined name must never widen: the list collapses to none.
    assert z["allow_update_forwarding"] == ["none"]


@pytest.mark.asyncio
async def test_the_copilot_settings_read_tool_shows_the_options(db_session: AsyncSession):
    from app.models.dns import DNSServerOptions
    from app.services.ai.tools.dns import (
        FindDNSRateLimitSettingsArgs,
        find_dns_rate_limit_settings,
    )

    group, _ = await _group(db_session)
    user = User(
        username="mcp", email="m@t.io", display_name="m", hashed_password="x", is_superadmin=True
    )
    out = await find_dns_rate_limit_settings(
        db_session, user, FindDNSRateLimitSettingsArgs(group_id=group.id)
    )
    assert out["groups"][0]["allow_update_forwarding"] == []
    db_session.add(
        DNSServerOptions(group_id=group.id, allow_update_forwarding=["10.0.0.0/8"], **_LIMITS)
    )
    await db_session.flush()
    out = await find_dns_rate_limit_settings(
        db_session, user, FindDNSRateLimitSettingsArgs(group_id=group.id)
    )
    g = out["groups"][0]
    assert g["allow_update_forwarding"] == ["10.0.0.0/8"]
    for k, v in _LIMITS.items():
        assert g[k] == v


# ── control-plane preview renderer (named.conf.j2 / zone.stanza.j2) ─────


def test_preview_render_mirrors_the_agent():
    import dataclasses
    from types import SimpleNamespace

    from app.drivers.dns.base import ServerOptions, ZoneData
    from app.drivers.dns.bind9 import BIND9Driver
    from tests.test_dns_driver import _bundle_with_opts

    zone = ZoneData(
        name="sec.example.",
        zone_type="secondary",
        kind="forward",
        ttl=3600,
        refresh=86400,
        retry=7200,
        expire=3600000,
        minimum=3600,
        primary_ns="ns1.example.",
        admin_email="hostmaster.example.",
        serial=1,
        masters=("192.0.2.1",),
        allow_update_forwarding=("192.0.2.0/24",),
    )
    opts = ServerOptions(
        allow_update_forwarding=("10.0.0.0/8",),
        serve_stale_enabled=True,
        stale_refresh_time=30,
        max_recursion_queries=75,
        max_query_count=300,
    )
    driver = BIND9Driver()
    out = driver.render_server_config(
        SimpleNamespace(id="x", name="ns1"), opts, bundle=_bundle_with_opts(zone, opts)
    )
    assert "allow-update-forwarding { 10.0.0.0/8; };" in out
    assert "stale-refresh-time 30;" in out
    assert "max-recursion-queries 75;" in out
    assert "max-query-count 300;" in out
    assert "allow-update-forwarding { 192.0.2.0/24; };" in driver.render_zone_config(zone)
    # The default renders none of it, and a primary zone never takes the clause.
    plain = driver.render_server_config(
        SimpleNamespace(id="x", name="ns1"),
        ServerOptions(),
        bundle=_bundle_with_opts(zone, ServerOptions()),
    )
    assert "update-forwarding" not in plain.split("zone ")[0]
    assert "stale-refresh-time" not in plain
    primary = dataclasses.replace(zone, zone_type="primary")
    assert "update-forwarding" not in driver.render_zone_config(primary)
