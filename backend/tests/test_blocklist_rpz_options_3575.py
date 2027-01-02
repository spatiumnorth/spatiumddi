"""Per-list RPZ options (#3575): API, bundle and refusals."""

from __future__ import annotations

import gzip
import json

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dns import DNSServer, DNSServerGroup, DNSView
from app.models.settings import PlatformSettings
from app.services.dns import agent_config
from app.services.dns.agent_config import render_bundle_body
from tests.test_dns_agent_bundle_blocklist_stream_1662 import _assign, _blocklist, _id, _server

URL = "/api/v1/dns/blocklists"
ENTRY = [("ads.example.com", "block", None, False)]


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username="bl3575",
        email="bl3575@example.com",
        display_name="bl3575",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _group(db: AsyncSession, name: str, *drivers: str) -> DNSServerGroup:
    g = DNSServerGroup(name=name)
    db.add(g)
    await db.flush()
    for i, d in enumerate(drivers):
        db.add(DNSServer(group_id=g.id, name=f"{name}-{i}", driver=d, host=f"10.35.7.{i + 1}"))
    await db.flush()
    return g


# ── API ─────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_options_round_trip_and_clear(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _admin(db_session)
    body = {
        "name": "opts3575",
        "rpz_policy": "nodata",
        "rpz_ede": "blocked",
        "rpz_log": False,
        "rpz_max_policy_ttl": 30,
        "rpz_recursive_only": True,
    }
    r = await client.post(URL, json=body, headers=h)
    assert r.status_code == 201, r.text
    got = r.json()
    for k, v in body.items():
        assert got[k] == v
    # A list that sets nothing reports null everywhere.
    plain = (await client.post(URL, json={"name": "plain3575"}, headers=h)).json()
    assert [plain[k] for k in body if k != "name"] == [None] * 5
    # Explicit null clears; an omitted field is left alone.
    r = await client.put(
        f"{URL}/{got['id']}", json={"rpz_ede": None, "rpz_policy": None}, headers=h
    )
    assert r.status_code == 200, r.text
    assert r.json()["rpz_ede"] is None and r.json()["rpz_policy"] is None
    assert r.json()["rpz_max_policy_ttl"] == 30


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("rpz_policy", "passthru"),
        ("rpz_policy", "cname x"),
        ("rpz_ede", "blocked; }"),
        ("rpz_max_policy_ttl", -1),
        ("rpz_max_policy_ttl", 2**31),
    ],
)
async def test_bad_values_are_422(
    client: AsyncClient, db_session: AsyncSession, field: str, value: object
) -> None:
    h = await _admin(db_session)
    r = await client.post(URL, json={"name": "bad3575", field: value}, headers=h)
    assert r.status_code == 422, r.text
    lid = (await client.post(URL, json={"name": "ok3575"}, headers=h)).json()["id"]
    r = await client.put(f"{URL}/{lid}", json={field: value}, headers=h)
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_non_superadmin_cannot_set_options(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    u = User(
        username="ro3575",
        email="ro3575@example.com",
        display_name="ro",
        hashed_password=hash_password("x"),
        is_superadmin=False,
        force_password_change=False,
    )
    db_session.add(u)
    await db_session.flush()
    role = Role(
        name="r3575",
        description="",
        permissions=[{"action": "read", "resource_type": "dns_blocklist"}],
    )
    db_session.add(role)
    await db_session.flush()
    grp = Group(name="g3575", description="")
    grp.roles = [role]
    grp.users = [u]
    db_session.add(grp)
    await db_session.commit()
    h = {"Authorization": f"Bearer {create_access_token(str(u.id))}"}
    r = await client.post(URL, json={"name": "x3575", "rpz_ede": "blocked"}, headers=h)
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_powerdns_group_refuses_options(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    bind = await _group(db_session, "bind3575", "bind9")
    mixed = await _group(db_session, "mixed3575", "bind9", "powerdns")
    plain = (await client.post(URL, json={"name": "p3575"}, headers=h)).json()["id"]
    # Setting an option while applied to a non-BIND9 group is refused...
    r = await client.put(
        f"{URL}/{plain}/assignments", json={"server_group_ids": [str(mixed.id)]}, headers=h
    )
    assert r.status_code == 200, r.text
    r = await client.put(f"{URL}/{plain}", json={"rpz_ede": "blocked"}, headers=h)
    assert r.status_code == 422, r.text
    assert "BIND9" in r.json()["detail"]
    assert (await client.get(f"{URL}/{plain}", headers=h)).json()["rpz_ede"] is None
    # ...but clearing, or setting one that is not applied there, is fine.
    r = await client.put(f"{URL}/{plain}", json={"rpz_ede": None}, headers=h)
    assert r.status_code == 200, r.text
    # And a list with options cannot be newly applied to such a group.
    opt = (await client.post(URL, json={"name": "o3575", "rpz_log": False}, headers=h)).json()["id"]
    for body in (
        {"server_group_ids": [str(mixed.id)]},
        {"add_server_group_ids": [str(mixed.id)]},
    ):
        r = await client.put(f"{URL}/{opt}/assignments", json=body, headers=h)
        assert r.status_code == 422, r.text
    r = await client.put(
        f"{URL}/{opt}/assignments", json={"server_group_ids": [str(bind.id)]}, headers=h
    )
    assert r.status_code == 200, r.text


# ── Bundle ──────────────────────────────────────────────────────────────────


async def _bundle_zones(db: AsyncSession, server: DNSServer, *, stream: bool) -> list[dict]:
    db.expunge_all()
    fresh = await db.get(DNSServer, server.id)
    assert fresh is not None
    if stream:
        enc = await agent_config.encode_bundle_body(db, fresh)
        return json.loads(gzip.decompress(enc.body_gz))["blocklists"]
    return (await render_bundle_body(db, fresh)).body["blocklists"]


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("views", [False, True])
async def test_zone_options_ship_in_the_bundle(
    db_session: AsyncSession, views: bool, stream: bool
) -> None:
    db_session.add(PlatformSettings(id=1))
    await db_session.flush()
    base = 0x8000 + (0x400 if views else 0) + (0x800 if stream else 0)
    group, server = await _server(db_session, base, f"opts-{views}-{stream}")
    view = None
    if views:
        view = DNSView(id=_id(base + 0x50), group_id=group.id, name="internal", order=0)
        db_session.add(view)
        await db_session.flush()
    # Name order decides: "a" sets ede, "b" sets a conflicting ede + a TTL.
    a = await _blocklist(
        db_session, base + 0x10000, f"a-{base}", ENTRY, rpz_ede="blocked", rpz_log=False
    )
    b = await _blocklist(
        db_session,
        base + 0x20000,
        f"b-{base}",
        [("more.example.com", "block", None, False)],
        rpz_ede="filtered",
        rpz_max_policy_ttl=30,
        rpz_recursive_only=True,
    )
    off = await _blocklist(
        db_session,
        base + 0x30000,
        f"c-{base}",
        [("off.example.com", "block", None, False)],
        enabled=False,
        rpz_max_policy_ttl=1,
    )
    for bl in (a, b, off):
        await _assign(db_session, bl, group=group)
        if view is not None:
            await _assign(db_session, bl, view=view)
    await db_session.commit()
    zones = await _bundle_zones(db_session, server, stream=stream)
    assert len(zones) == 1
    # First setter wins per option; a disabled list contributes nothing.
    assert zones[0]["rpz_options"] == {
        "ede": "blocked",
        "log": False,
        "max_policy_ttl": 30,
        "recursive_only": True,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_unset_options_leave_the_bundle_unchanged(
    db_session: AsyncSession, stream: bool
) -> None:
    db_session.add(PlatformSettings(id=1))
    await db_session.flush()
    group, server = await _server(db_session, 0x9000 + (0x100 if stream else 0), f"none-{stream}")
    bl = await _blocklist(db_session, 0x90000 + (0x1000 if stream else 0), f"n-{stream}", ENTRY)
    await _assign(db_session, bl, group=group)
    await db_session.commit()
    zones = await _bundle_zones(db_session, server, stream=stream)
    assert "rpz_options" not in zones[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_policy_override_wins_over_block_mode(db_session: AsyncSession, stream: bool) -> None:
    db_session.add(PlatformSettings(id=1))
    await db_session.flush()
    base = 0xA000 + (0x100 if stream else 0)
    group, server = await _server(db_session, base, f"pol-{stream}")
    bl = await _blocklist(
        db_session,
        base + 0x10000,
        f"pol-{stream}",
        ENTRY,
        block_mode="sinkhole",
        sinkhole_ip="192.0.2.9",
        rpz_policy="drop",
    )
    await _assign(db_session, bl, group=group)
    await db_session.commit()
    entries = (await _bundle_zones(db_session, server, stream=stream))[0]["entries"]
    assert [(e["block_mode"], "sinkhole_ip" in e) for e in entries] == [("drop", False)]


@pytest.mark.asyncio
async def test_conflicting_zone_options_are_reported(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Two lists in one zone set different ``ede``: the first by name wins in
    the bundle, and the loser's response names the winner instead of looking
    like its setting took effect."""
    h = await _admin(db_session)
    group, server = await _server(db_session, 0xA000, "conflict")
    a = await _blocklist(db_session, 0xA0000, "a-first", ENTRY, rpz_ede="blocked", rpz_log=False)
    b = await _blocklist(db_session, 0xA1000, "b-second", ENTRY, rpz_ede="censored", rpz_log=False)
    await _assign(db_session, a, group=group)
    await _assign(db_session, b, group=group)
    await db_session.commit()
    zones = await _bundle_zones(db_session, server, stream=False)
    assert zones[0]["rpz_options"] == {"ede": "blocked", "log": False}
    loser = (await client.get(f"{URL}/{b.id}", headers=h)).json()
    assert loser["rpz_option_conflicts"] == [
        {"option": "ede", "winner": "a-first", "winner_value": "blocked", "zone": "group conflict"}
    ]
    assert (await client.get(f"{URL}/{a.id}", headers=h)).json()["rpz_option_conflicts"] == []
    listed = {x["name"]: x for x in (await client.get(URL, headers=h)).json()}
    assert listed["b-second"]["rpz_option_conflicts"][0]["winner"] == "a-first"
