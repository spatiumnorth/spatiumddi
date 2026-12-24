"""BMP ingest mode of the BGP Looking Glass (#4625).

Covers the BMP router CRUD (validation, permission, audit, bundle and ETag),
the two agent endpoints end to end, the neighbour lifecycle (peer down, router
disconnect, the stale hold, dump sweep), the rule that pre-policy rows answer
no reachability question, and the firewall inputs.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.looking_glass.agents import BMPRoutesRequest, agent_bmp_routes
from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.bgp_looking_glass import (
    BGPLGBMPRouter,
    BGPLGPeer,
    BGPLGRoute,
    LookingGlassCollector,
)
from app.models.feature_module import FeatureModule
from app.services import feature_modules
from app.services.looking_glass import ipam_link
from app.services.looking_glass.bmp_firewall import bmp_firewall_inputs
from app.services.looking_glass.bmp_ingest import expire_stale_bmp, ingest_bmp_routes
from app.services.looking_glass.config_bundle import build_lg_config_bundle
from app.services.looking_glass.reachability import find_covering_routes

BASE = "/api/v1/looking-glass"


async def _user(db: AsyncSession, perm: dict | None = None, *, admin: bool = False) -> dict:
    u = User(
        username=f"bmp-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="BMP",
        hashed_password=hash_password("x"),
        is_superadmin=admin,
    )
    db.add(u)
    await db.flush()
    if perm is not None:
        role = Role(name=f"r-{uuid.uuid4().hex[:6]}", description="", permissions=[perm])
        db.add(role)
        await db.flush()
        group = Group(name=f"g-{uuid.uuid4().hex[:6]}", description="")
        group.roles = [role]
        group.users = [u]
        db.add(group)
        await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _collector(client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> tuple[str, dict]:
    """Register a collector the way the agent does: ``(id, agent headers)``."""
    monkeypatch.setenv("LG_AGENT_KEY", "bootstrap-secret")
    name = f"col-{uuid.uuid4().hex[:8]}"
    resp = await client.post(
        f"{BASE}/agents/register",
        headers={"X-LG-Agent-Key": "bootstrap-secret"},
        json={"hostname": name, "fingerprint": name, "version": "0.1"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    return body["collector_id"], {"Authorization": f"Bearer {body['agent_token']}"}


async def _router(client: AsyncClient, auth: dict, collector_id: str, **kw: Any) -> dict:
    body = {
        "name": "edge1",
        "collector_id": collector_id,
        "source_address": "192.0.2.10",
        "views": ["pre_policy", "post_policy"],
        **kw,
    }
    resp = await client.post(f"{BASE}/bmp-routers", headers=auth, json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _neighbour(address: str = "198.51.100.1", **kw: Any) -> dict:
    return {
        "peer_type": 0,
        "distinguisher": "",
        "address": address,
        "peer_asn": 64500,
        "local_asn": 64999,
        "up": True,
        "address_families": ["ipv4-unicast"],
        **kw,
    }


async def _status(
    client: AsyncClient,
    agent: dict,
    router_id: str,
    neighbours: list[dict] | None = None,
    state: str = "connected",
    **kw: Any,
) -> dict:
    resp = await client.post(
        f"{BASE}/agents/bmp/status",
        headers=agent,
        json={
            "routers": [
                {
                    "router_id": router_id,
                    "state": state,
                    "neighbours": neighbours or [],
                    **kw,
                }
            ]
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _push(client: AsyncClient, agent: dict, peer_id: str, view: str, **kw: Any) -> dict:
    resp = await client.post(
        f"{BASE}/agents/bmp/routes",
        headers=agent,
        json={"peer_id": peer_id, "rib_view": view, **kw},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _route(prefix: str, next_hop: str = "198.51.100.1", **kw: Any) -> dict:
    return {"prefix": prefix, "next_hop": next_hop, "origin_asn": 65010, "as_path": [65010], **kw}


async def _active(db: AsyncSession, view: str | None = None) -> set[str]:
    stmt = select(BGPLGRoute.prefix).where(BGPLGRoute.withdrawn_at.is_(None))
    if view:
        stmt = stmt.where(BGPLGRoute.rib_view == view)
    return {str(p) for p in (await db.execute(stmt)).scalars().all()}


async def _setup(
    client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict, dict, str, str]:
    """``(admin headers, agent headers, router id, neighbour peer id)``."""
    ipam_link._clear_cache_for_test()
    auth = await _user(db, admin=True)
    collector_id, agent = await _collector(client, monkeypatch)
    router = await _router(client, auth, collector_id)
    reply = await _status(client, agent, router["id"], [_neighbour()])
    return auth, agent, router["id"], reply["neighbours"][0]["peer_id"]


# ── CRUD, permissions, bundle ──────────────────────────────────────────


@pytest.mark.asyncio
async def test_router_crud_validation_and_audit(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth = await _user(db_session, admin=True)
    collector_id, _ = await _collector(client, monkeypatch)
    router = await _router(client, auth, collector_id, source_address="::ffff:192.0.2.10")
    assert router["source_address"] == "192.0.2.10"
    assert router["state"] == "never"

    base = {"name": "x", "collector_id": collector_id, "source_address": "192.0.2.11"}
    for bad in (
        {"source_address": "224.0.0.1"},
        {"source_address": "0.0.0.0"},
        {"source_address": "not-an-ip"},
        {"views": []},
        {"views": ["adj_rib_out"]},
        {"max_routes": 0},
        {"max_routes": 2_000_001},
    ):
        resp = await client.post(f"{BASE}/bmp-routers", headers=auth, json={**base, **bad})
        assert resp.status_code == 422, (bad, resp.text)

    dup = await client.post(
        f"{BASE}/bmp-routers", headers=auth, json={**base, "source_address": "192.0.2.10"}
    )
    assert dup.status_code == 409, dup.text

    url = f"{BASE}/bmp-routers/{router['id']}"
    patched = await client.patch(url, headers=auth, json={"max_routes": 1000})
    assert patched.status_code == 200 and patched.json()["max_routes"] == 1000
    assert (await client.delete(url, headers=auth)).status_code == 204
    assert (await client.get(url, headers=auth)).status_code == 404

    actions = (
        await db_session.execute(
            select(AuditLog.action).where(AuditLog.resource_type == "bgp_lg_bmp_router")
        )
    ).scalars()
    assert sorted(actions) == ["create", "delete", "update"]


@pytest.mark.asyncio
async def test_router_permissions_and_module_gate(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    collector_id, _ = await _collector(client, monkeypatch)
    body = {"name": "x", "collector_id": collector_id, "source_address": "192.0.2.11"}
    nobody = await _user(db_session)
    reader = await _user(db_session, {"action": "read", "resource_type": "bgp_lg_peer"})

    assert (await client.get(f"{BASE}/bmp-routers", headers=nobody)).status_code == 403
    assert (await client.get(f"{BASE}/bmp-routers", headers=reader)).status_code == 200
    resp = await client.post(f"{BASE}/bmp-routers", headers=reader, json=body)
    assert resp.status_code == 403, resp.text

    feature_modules.invalidate_cache()
    db_session.add(FeatureModule(id="network.looking_glass", enabled=False))
    await db_session.flush()
    feature_modules.invalidate_cache()
    admin = await _user(db_session, admin=True)
    assert (await client.get(f"{BASE}/bmp-routers", headers=admin)).status_code == 404
    feature_modules.invalidate_cache()


@pytest.mark.asyncio
async def test_bundle_names_bmp_routers_and_shifts_the_etag(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth = await _user(db_session, admin=True)
    collector_id, _ = await _collector(client, monkeypatch)
    collector = await db_session.get(LookingGlassCollector, uuid.UUID(collector_id))
    empty = await build_lg_config_bundle(db_session, collector)

    router = await _router(client, auth, collector_id)
    one = await build_lg_config_bundle(db_session, collector)
    assert [r.source_address for r in one.bmp_routers] == ["192.0.2.10"]
    assert one.etag != empty.etag
    # A BMP neighbour is never a peer gobgpd dials.
    assert not one.peers

    # Any edit of the entry reaches the collector: it lifts the path-limit hold.
    url = f"{BASE}/bmp-routers/{router['id']}"
    resp = await client.patch(url, headers=auth, json={"description": "rack 4"})
    assert resp.status_code == 200, resp.text
    noted = await build_lg_config_bundle(db_session, collector)
    assert noted.etag != one.etag

    await client.patch(f"{BASE}/bmp-routers/{router['id']}", headers=auth, json={"enabled": False})
    off = await build_lg_config_bundle(db_session, collector)
    assert not off.bmp_routers and off.etag == empty.etag


@pytest.mark.asyncio
async def test_another_collector_cannot_write(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, router_id, peer_id = await _setup(client, db_session, monkeypatch)
    _, other = await _collector(client, monkeypatch)
    assert (await _status(client, other, router_id, [_neighbour()]))["neighbours"] == []
    resp = await client.post(
        f"{BASE}/agents/bmp/routes",
        headers=other,
        json={"peer_id": peer_id, "rib_view": "post_policy", "routes": [_route("10.0.0.0/8")]},
    )
    assert resp.status_code == 404


# ── ingest and lifecycle ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_views_upsert_withdraw_and_sweep(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth, agent, router_id, peer_id = await _setup(client, db_session, monkeypatch)
    routes = [
        _route("10.0.0.0/24", ext_communities=["target:65000:1"]),
        _route("2001:db8::/32", "2001:db8::1"),
        _route("10.0.0.0/24", path_id=7),
    ]
    out = await _push(client, agent, peer_id, "pre_policy", routes=routes)
    assert out["upserted"] == 3 and out["errors"] == []
    await _push(client, agent, peer_id, "post_policy", routes=routes[:1])
    # Idempotent: the same batch again adds nothing.
    await _push(client, agent, peer_id, "pre_policy", routes=routes)
    total = (await db_session.execute(select(func.count()).select_from(BGPLGRoute))).scalar_one()
    assert total == 4
    assert await _active(db_session, "post_policy") == {"10.0.0.0/24"}

    # A withdraw names the path; the other add-path id stays.
    out = await _push(
        client, agent, peer_id, "pre_policy", withdrawn=[{"prefix": "10.0.0.0/24", "path_id": 7}]
    )
    assert out["withdrawn"] == 1
    assert await _active(db_session, "pre_policy") == {"10.0.0.0/24", "2001:db8::/32"}

    # A new dump that no longer has the IPv6 route: the sweep withdraws it.
    since = (await _status(client, agent, router_id, [_neighbour()]))["server_time"]
    await _push(client, agent, peer_id, "pre_policy", routes=routes[:1])
    out = await _push(client, agent, peer_id, "pre_policy", sweep_before=since)
    assert (out["swept"], out["active_count"]) == (1, 1)

    # The default listing leaves pre-policy out; asking for it shows it.
    listed = (await client.get(f"{BASE}/routes", headers=auth)).json()
    assert {r["rib_view"] for r in listed["items"]} == {"post_policy"}
    listed = (await client.get(f"{BASE}/routes?rib_view=all", headers=auth)).json()
    assert listed["total"] == 2

    sessions = (await client.get(f"{BASE}/sessions", headers=auth)).json()
    rows = sessions["items"] if isinstance(sessions, dict) else sessions
    assert rows[0]["source"] == "bmp" and rows[0]["bmp_router_name"] == "edge1"


@pytest.mark.asyncio
async def test_pre_policy_routes_answer_no_reachability_question(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, agent, _, peer_id = await _setup(client, db_session, monkeypatch)
    await _push(client, agent, peer_id, "pre_policy", routes=[_route("203.0.113.0/24")])
    assert await find_covering_routes(db_session, "203.0.113.5") == []
    await _push(client, agent, peer_id, "post_policy", routes=[_route("203.0.113.0/24")])
    assert await find_covering_routes(db_session, "203.0.113.5") != []


@pytest.mark.asyncio
async def test_peer_down_deconfigure_and_missing_neighbour(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, agent, router_id, peer_id = await _setup(client, db_session, monkeypatch)
    await _push(client, agent, peer_id, "post_policy", routes=[_route("10.0.0.0/24")])

    down = _neighbour(up=False, down_reason="neighbour closed the session")
    await _status(client, agent, router_id, [down])
    peer = await db_session.get(BGPLGPeer, uuid.UUID(peer_id))
    await db_session.refresh(peer)
    assert peer.session_state == "idle" and peer.last_down_reason
    assert await _active(db_session) == set()

    # Back up, then a restarted session that no longer reports it.
    await _status(client, agent, router_id, [_neighbour()])
    await _push(client, agent, peer_id, "post_policy", routes=[_route("10.0.0.0/24")])
    await _status(client, agent, router_id, [], neighbours_complete=True)
    await db_session.refresh(peer)
    assert peer.session_state == "idle" and await _active(db_session) == set()

    await _status(client, agent, router_id, [_neighbour(up=False, deconfigured=True)])
    left = (await db_session.execute(select(func.count()).select_from(BGPLGPeer))).scalar_one()
    assert left == 0


@pytest.mark.asyncio
async def test_disconnect_keeps_routes_for_the_hold_then_withdraws(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, agent, router_id, peer_id = await _setup(client, db_session, monkeypatch)
    await _push(client, agent, peer_id, "post_policy", routes=[_route("10.0.0.0/24")])

    await _status(client, agent, router_id, state="disconnected")
    router = await db_session.get(BGPLGBMPRouter, uuid.UUID(router_id))
    peer = await db_session.get(BGPLGPeer, uuid.UUID(peer_id))
    await db_session.refresh(router)
    await db_session.refresh(peer)
    assert router.state == "disconnected" and peer.session_state == "unknown"
    assert (await expire_stale_bmp(db_session))["routes_withdrawn"] == 0
    assert await _active(db_session) == {"10.0.0.0/24"}

    router.disconnected_at = datetime.now(UTC) - timedelta(minutes=6)
    await db_session.flush()
    assert (await expire_stale_bmp(db_session))["routes_withdrawn"] == 1
    assert await _active(db_session) == set()


@pytest.mark.asyncio
async def test_disabling_a_view_or_the_router_withdraws(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth, agent, router_id, peer_id = await _setup(client, db_session, monkeypatch)
    for view in ("pre_policy", "post_policy"):
        await _push(client, agent, peer_id, view, routes=[_route("10.0.0.0/24")])
    url = f"{BASE}/bmp-routers/{router_id}"
    await client.patch(url, headers=auth, json={"views": ["post_policy"]})
    assert await _active(db_session, "pre_policy") == set()
    assert await _active(db_session, "post_policy") == {"10.0.0.0/24"}
    # A collector that has not polled yet can't put the view back.
    out = await _push(client, agent, peer_id, "pre_policy", routes=[_route("10.0.0.0/24")])
    assert out["upserted"] == 0

    await client.patch(url, headers=auth, json={"enabled": False})
    assert await _active(db_session) == set()


@pytest.mark.asyncio
async def test_bmp_neighbour_is_read_only_and_may_share_an_address(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth, agent, router_id, peer_id = await _setup(client, db_session, monkeypatch)
    resp = await client.patch(f"{BASE}/peers/{peer_id}", headers=auth, json={"name": "x"})
    assert resp.status_code == 422, resp.text
    # A peering session to the same address on the same collector is separate.
    peer = await db_session.get(BGPLGPeer, uuid.UUID(peer_id))
    resp = await client.post(
        f"{BASE}/peers",
        headers=auth,
        json={
            "name": "direct",
            "collector_id": str(peer.collector_id),
            "local_asn": 64999,
            "peer_asn": 64500,
            "peer_address": "198.51.100.1",
        },
    )
    assert resp.status_code == 201, resp.text
    # And the same neighbour in two route distinguishers is two neighbours.
    reply = await _status(
        client,
        agent,
        router_id,
        [_neighbour(), _neighbour(peer_type=1, distinguisher="65000:1")],
    )
    assert len({n["peer_id"] for n in reply["neighbours"]}) == 2


@pytest.mark.asyncio
async def test_many_rows(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, agent, _, peer_id = await _setup(client, db_session, monkeypatch)
    routes = [_route(f"10.{i // 256}.{i % 256}.0/24") for i in range(5000)]
    assert (await _push(client, agent, peer_id, "post_policy", routes=routes))["upserted"] == 5000
    gone = [{"prefix": r["prefix"]} for r in routes[:2500]]
    out = await _push(client, agent, peer_id, "post_policy", withdrawn=gone)
    assert out["withdrawn"] == 2500


@pytest.mark.asyncio
async def test_firewall_opens_bmp_only_to_configured_routers(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth = await _user(db_session, admin=True)
    collector_id, _ = await _collector(client, monkeypatch)
    collector = await db_session.get(LookingGlassCollector, uuid.UUID(collector_id))
    appliance = Appliance(
        hostname=collector.name,
        public_key_der=b"x",
        public_key_fingerprint=uuid.uuid4().hex,
        state=APPLIANCE_STATE_APPROVED,
        assigned_roles=["looking-glass"],
    )
    db_session.add(appliance)
    await db_session.flush()

    assert await bmp_firewall_inputs(db_session, appliance) == (None, [])
    router = await _router(client, auth, collector_id)
    await _router(client, auth, collector_id, source_address="2001:db8::10")
    port, sources = await bmp_firewall_inputs(db_session, appliance)
    assert port == 1790
    assert sorted(sources) == ["192.0.2.10/32", "2001:db8::10/128"]

    appliance.assigned_roles = []
    assert await bmp_firewall_inputs(db_session, appliance) == (None, [])
    appliance.assigned_roles = ["looking-glass"]
    await client.patch(f"{BASE}/bmp-routers/{router['id']}", headers=auth, json={"enabled": False})
    assert (await bmp_firewall_inputs(db_session, appliance))[1] == ["2001:db8::10/128"]


async def test_disabling_the_collector_withdraws_and_refuses_late_reports(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The collector drops its routers when disabled and reports nothing more,
    so the control plane has to close their tables itself."""
    admin = await _user(db_session, admin=True)
    cid, agent = await _collector(client, monkeypatch)
    router = await _router(client, admin, cid)
    ids = await _status(client, agent, router["id"], [_neighbour()])
    peer_id = ids["neighbours"][0]["peer_id"]
    await _push(client, agent, peer_id, "post_policy", routes=[_route("10.9.0.0/24")])

    resp = await client.patch(f"{BASE}/collectors/{cid}", headers=admin, json={"enabled": False})
    assert resp.status_code == 200, resp.text

    async def _state() -> tuple[str, str, int]:
        sessions = (await client.get(f"{BASE}/sessions", headers=admin)).json()
        routes = (await client.get(f"{BASE}/routes?rib_view=all", headers=admin)).json()
        return sessions[0]["session_state"], sessions[0]["bmp_router_state"], routes["total"]

    assert await _state() == ("unknown", "disconnected", 0)
    # A report already on its way must not bring it back.
    assert (await _status(client, agent, router["id"], [_neighbour()]))["neighbours"] == []
    pushed = await _push(client, agent, peer_id, "post_policy", routes=[_route("10.9.1.0/24")])
    assert pushed["upserted"] == 0
    assert await _state() == ("unknown", "disconnected", 0)


async def test_api_refuses_bad_input_without_a_500(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = await _user(db_session, admin=True)
    cid, _ = await _collector(client, monkeypatch)
    row = await _router(client, admin, cid)
    good = {"name": "x", "collector_id": cid, "source_address": "192.0.2.99"}
    for bad in (
        {"name": ""},
        {"name": "n" * 256},
        {"source_address": "192.0.2.0/24"},
        {"source_address": "router.example"},
        {"source_address": "0.0.0.0"},
        {"source_address": "ff02::1"},
        {"source_address": "fe80::1%eth0"},
        {"max_routes": 0},
        {"max_routes": 2**40},
        {"views": []},
        {"views": ["adj_rib_out"]},
        {"collector_id": str(uuid.uuid4())},
    ):
        resp = await client.post(f"{BASE}/bmp-routers", headers=admin, json={**good, **bad})
        assert resp.status_code == 422, (bad, resp.status_code, resp.text)
        if "collector_id" not in bad:
            resp = await client.patch(f"{BASE}/bmp-routers/{row['id']}", headers=admin, json=bad)
            assert resp.status_code == 422, (bad, resp.status_code, resp.text)
    # IPv4-mapped is the IPv4 router it is, so it collides with it.
    resp = await client.post(
        f"{BASE}/bmp-routers", headers=admin, json={**good, "source_address": "::ffff:192.0.2.10"}
    )
    assert resp.status_code == 409, resp.text


async def test_deleting_a_router_while_a_batch_is_applied_does_not_deadlock(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The delete's cascade takes the neighbour row and then the routes; a batch
    in flight holds a route and needs the neighbour for its next one."""
    admin = await _user(db_session, admin=True)
    cid, agent = await _collector(client, monkeypatch)
    router = await _router(client, admin, cid)
    ids = await _status(client, agent, router["id"], [_neighbour()])
    peer_id = ids["neighbours"][0]["peer_id"]
    await _push(client, agent, peer_id, "post_policy", routes=[_route("10.9.0.0/24")])
    collector = await db_session.get(LookingGlassCollector, uuid.UUID(cid))

    written, go = asyncio.Event(), asyncio.Event()
    async with async_sessionmaker(db_session.bind, expire_on_commit=False)() as batch:
        commit = batch.commit

        async def paused_commit() -> None:
            written.set()
            await go.wait()
            peer = await batch.get(BGPLGPeer, uuid.UUID(peer_id))
            assert peer is not None
            await ingest_bmp_routes(batch, peer, "post_policy", [_route("10.9.1.0/24")], [])
            await commit()

        batch.commit = paused_commit  # type: ignore[method-assign]
        body = BMPRoutesRequest(
            peer_id=peer_id,
            rib_view="post_policy",
            routes=[_route("10.9.0.0/24", "198.51.100.2")],
        )
        push = asyncio.create_task(agent_bmp_routes(body, batch, (collector, {})))
        await asyncio.wait_for(written.wait(), 10)
        delete = asyncio.create_task(
            client.delete(f"{BASE}/bmp-routers/{router['id']}", headers=admin)
        )
        await asyncio.sleep(1.0)
        assert not delete.done()
        go.set()
        await asyncio.wait_for(push, 20)
        resp = await asyncio.wait_for(delete, 20)
    assert resp.status_code == 204, resp.text
    assert (
        await db_session.execute(select(func.count()).select_from(BGPLGRoute))
    ).scalar_one() == 0
