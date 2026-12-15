"""Per-service content filtering (#3298).

The fake ``services.json`` below is hand-written in the shape of AdGuard's
HostlistsRegistry file (``{"blocked_services": [{id, name, group, rules,
icon_svg}]}``); none of the real file's domain lists is reproduced here.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import (
    DNSBlockList,
    DNSBlockListEntry,
    DNSContentFilterCatalog,
)
from app.models.feature_module import FeatureModule
from app.services.dns import content_filter
from app.services.dns.content_filter import CatalogRefused, parse_services

# example.* / *.test names only.
FEED_V1 = {
    "blocked_services": [
        {
            "id": "videoco",
            "name": "VideoCo",
            "group": "streaming",
            "icon_svg": "<svg/>",
            "rules": [
                "||video.example^",
                "||cdn.video.example^$important",
                "|exact.video.example^",
                "||narrow.video.example^$domain=other.example",
                "||rw.video.example^$dnsrewrite=NXDOMAIN",
                "/video-regex\\d+\\.example/",
                "||mid-*.video.example^",
                "@@||ok.video.example^",
            ],
        },
        {
            "id": "gamez",
            "name": "Gamez",
            "group": "gaming",
            "rules": ["||play.gamez.example^", "||video.example^"],
        },
        {"id": "Bad Id!", "name": "Broken", "group": "gaming", "rules": ["||x.example^"]},
        {"id": "norules", "name": "No rules", "group": "gaming"},
    ]
}
FEED_V2 = {
    "blocked_services": [
        {
            "id": "videoco",
            "name": "VideoCo",
            "group": "streaming",
            "rules": ["||video.example^", "||newhost.video.example^"],
        },
        {"id": "gamez", "name": "Gamez", "group": "gaming", "rules": ["||play.gamez.example^"]},
    ]
}


# ── translation ─────────────────────────────────────────────────────────────


def test_translation_keeps_what_dns_can_say_and_counts_the_rest() -> None:
    svcs = {s["id"]: s for s in parse_services(json.dumps(FEED_V1))}
    assert set(svcs) == {"videoco", "gamez"}  # bad id and rule-less entry dropped
    v = svcs["videoco"]
    assert v["domains"] == ["cdn.video.example", "video.example"]  # ||name^ = wildcard
    assert v["literals"] == ["exact.video.example"]  # |name^ = the name alone
    assert v["group"] == "streaming"
    assert v["skipped"]["modifier"] == 2  # $domain= and $dnsrewrite= are not guessed at
    assert v["skipped"]["regex"] == 1
    assert v["skipped"]["star_in_name"] == 1
    assert v["skipped"]["exceptions_ignored"] == 1
    assert "icon_svg" not in v


@pytest.mark.parametrize(
    "body",
    ["not json", "[]", '{"blocked_services": "x"}', '{"blocked_services": []}', "<html></html>"],
)
def test_unusable_bodies_are_refused(body: str) -> None:
    with pytest.raises(CatalogRefused):
        parse_services(body)


# ── API ─────────────────────────────────────────────────────────────────────


async def _user(db: AsyncSession, name: str, *, superadmin: bool) -> dict[str, str]:
    from app.core.security import create_access_token, hash_password
    from app.models.auth import User

    u = User(
        username=name,
        email=f"{name}@example.test",
        display_name=name,
        hashed_password=hash_password("x"),
        auth_source="local",
        is_superadmin=superadmin,
    )
    u.groups = []
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


@pytest.fixture
def feed(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Controls what the fake feed answers; ``body`` or ``error``."""
    state: dict[str, Any] = {"body": json.dumps(FEED_V1), "error": None, "calls": 0}

    async def fake_get(url: str, **kw: Any) -> str:
        state["calls"] += 1
        assert url == content_filter.SERVICES_FEED_URL
        if state["error"] is not None:
            raise state["error"]
        return str(state["body"])

    monkeypatch.setattr(content_filter, "safe_get_text", fake_get)
    return state


async def _enable_module(db: AsyncSession) -> None:
    db.add(FeatureModule(id="dns.content_filtering", enabled=True))
    await db.flush()


async def _manual_list(db: AsyncSession, name: str = "kids") -> DNSBlockList:
    bl = DNSBlockList(name=name, source_type="manual")
    db.add(bl)
    await db.flush()
    return bl


async def _entries(db: AsyncSession, bl: DNSBlockList) -> dict[str, tuple[bool, str]]:
    rows = (
        await db.execute(
            select(
                DNSBlockListEntry.domain, DNSBlockListEntry.is_wildcard, DNSBlockListEntry.source
            ).where(DNSBlockListEntry.list_id == bl.id)
        )
    ).all()
    return {d: (w, s) for d, w, s in rows}


@pytest.mark.asyncio
async def test_module_off_is_404(client: AsyncClient, db_session: AsyncSession) -> None:
    db_session.add(FeatureModule(id="dns.content_filtering", enabled=False))
    h = await _user(db_session, "adm0", superadmin=True)
    r = await client.get("/api/v1/dns/content-filter/services", headers=h)
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_writes_need_superadmin(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "plain", superadmin=False)
    bl = await _manual_list(db_session)
    assert (
        await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    ).status_code == 403
    assert (await client.post("/api/v1/dns/content-filter/refresh", headers=h)).status_code == 403
    r = await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}",
        json={"service_ids": ["videoco"]},
        headers=h,
    )
    assert r.status_code == 403
    assert feed["calls"] == 0
    # Reads follow the blocklist routes: dns_blocklist read, which a user with
    # no role does not hold.
    assert (await client.get("/api/v1/dns/content-filter/services", headers=h)).status_code == 403
    assert (
        await client.get(f"/api/v1/dns/content-filter/blocklists/{bl.id}", headers=h)
    ).status_code == 403


@pytest.mark.asyncio
async def test_dns_blocklist_reader_can_read_but_not_write(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    from app.models.auth import Group, Role

    await _enable_module(db_session)
    h = await _user(db_session, "reader", superadmin=False)
    from app.models.auth import User

    u = (await db_session.execute(select(User).where(User.username == "reader"))).scalar_one()
    role = Role(name="bl-read", permissions=[{"action": "read", "resource_type": "dns_blocklist"}])
    grp = Group(name="bl-readers")
    grp.roles = [role]
    grp.users = [u]
    db_session.add_all([role, grp])
    await db_session.flush()
    bl = await _manual_list(db_session)
    assert (await client.get("/api/v1/dns/content-filter/services", headers=h)).status_code == 200
    assert (
        await client.get(f"/api/v1/dns/content-filter/blocklists/{bl.id}", headers=h)
    ).status_code == 200
    r = await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}", json={"service_ids": []}, headers=h
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_feed_is_off_by_default_and_makes_no_request(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm1", superadmin=True)
    r = await client.get("/api/v1/dns/content-filter/services", headers=h)
    assert r.json()["feed"]["enabled"] is False
    assert r.json()["services"] == []
    assert (await client.post("/api/v1/dns/content-filter/refresh", headers=h)).status_code == 409
    assert feed["calls"] == 0


@pytest.mark.asyncio
async def test_enable_fetches_then_select_materialises_and_refresh_follows(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm2", superadmin=True)
    bl = await _manual_list(db_session)

    r = await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    assert r.status_code == 200
    assert r.json()["service_count"] == 2
    assert r.json()["last_status"] == "success"

    cat = (await client.get("/api/v1/dns/content-filter/services", headers=h)).json()
    assert [(s["id"], s["group"]) for s in cat["services"]] == [
        ("gamez", "gaming"),
        ("videoco", "streaming"),
    ]

    r = await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}",
        json={"service_ids": ["videoco", "gamez"]},
        headers=h,
    )
    assert r.status_code == 200, r.text
    got = await _entries(db_session, bl)
    assert got == {
        "video.example": (True, "service"),
        "cdn.video.example": (True, "service"),
        "exact.video.example": (False, "service"),
        "play.gamez.example": (True, "service"),
    }
    await db_session.refresh(bl)
    assert bl.entry_count == 4
    sel = await client.get(f"/api/v1/dns/content-filter/blocklists/{bl.id}", headers=h)
    assert sel.json()["service_ids"] == ["gamez", "videoco"]

    # Upstream drops cdn/exact, adds a host: the next refresh follows.
    feed["body"] = json.dumps(FEED_V2)
    r = await client.post("/api/v1/dns/content-filter/refresh", headers=h)
    assert r.status_code == 200 and r.json()["last_status"] == "success"
    assert set(await _entries(db_session, bl)) == {
        "video.example",
        "newhost.video.example",
        "play.gamez.example",
    }

    # Deselecting a service removes the entries only it owned.
    r = await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}",
        json={"service_ids": ["gamez"]},
        headers=h,
    )
    assert r.json()["removed"] == 2
    assert set(await _entries(db_session, bl)) == {"play.gamez.example"}


@pytest.mark.asyncio
async def test_shared_domain_stays_while_either_owner_is_selected(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm3", superadmin=True)
    bl = await _manual_list(db_session)
    await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    url = f"/api/v1/dns/content-filter/blocklists/{bl.id}"
    await client.put(url, json={"service_ids": ["videoco", "gamez"]}, headers=h)
    await client.put(url, json={"service_ids": ["gamez"]}, headers=h)
    # video.example is in both services' rules; gamez still wants it.
    assert "video.example" in await _entries(db_session, bl)


@pytest.mark.asyncio
async def test_failed_fetch_keeps_cache_and_entries(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm4", superadmin=True)
    bl = await _manual_list(db_session)
    await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}",
        json={"service_ids": ["videoco"]},
        headers=h,
    )
    before = await _entries(db_session, bl)
    assert before

    for failure in (httpx.ConnectError("boom"), None):
        feed["error"] = failure
        feed["body"] = json.dumps({"blocked_services": []})  # unusable answer
        r = await client.post("/api/v1/dns/content-filter/refresh", headers=h)
        assert r.status_code == 200
        assert r.json()["last_status"] == "error"
        assert r.json()["last_error"]
        assert r.json()["service_count"] == 2  # last good cache kept
        assert await _entries(db_session, bl) == before


@pytest.mark.asyncio
async def test_selection_rules(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm5", superadmin=True)
    await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    bl = await _manual_list(db_session)
    url = f"/api/v1/dns/content-filter/blocklists/{bl.id}"
    r = await client.put(url, json={"service_ids": ["nope"]}, headers=h)
    assert r.status_code == 422
    feed_list = DNSBlockList(name="remote", source_type="url", feed_url="https://x.example/f")
    db_session.add(feed_list)
    await db_session.flush()
    r = await client.put(
        f"/api/v1/dns/content-filter/blocklists/{feed_list.id}",
        json={"service_ids": ["videoco"]},
        headers=h,
    )
    assert r.status_code == 422
    r = await client.put(
        "/api/v1/dns/content-filter/blocklists/00000000-0000-0000-0000-000000000001",
        json={"service_ids": []},
        headers=h,
    )
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_a_hand_made_entry_is_not_overwritten(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm6", superadmin=True)
    await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    bl = await _manual_list(db_session)
    db_session.add(
        DNSBlockListEntry(list_id=bl.id, domain="video.example", source="manual", is_wildcard=False)
    )
    await db_session.flush()
    r = await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}",
        json={"service_ids": ["videoco"]},
        headers=h,
    )
    assert r.json()["conflicts"] == 1
    assert (await _entries(db_session, bl))["video.example"] == (False, "manual")


@pytest.mark.asyncio
async def test_service_dropped_upstream_keeps_its_last_known_entries(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    await _enable_module(db_session)
    h = await _user(db_session, "adm7", superadmin=True)
    await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    bl = await _manual_list(db_session)
    url = f"/api/v1/dns/content-filter/blocklists/{bl.id}"
    await client.put(url, json={"service_ids": ["gamez"]}, headers=h)
    feed["body"] = json.dumps(
        {
            "blocked_services": [
                {"id": "other", "name": "O", "group": "x", "rules": ["||o.example^"]}
            ]
        }
    )
    await client.post("/api/v1/dns/content-filter/refresh", headers=h)
    assert "play.gamez.example" in await _entries(db_session, bl)  # not silently unblocked
    # Deselecting it is how the operator lets go.
    await client.put(url, json={"service_ids": []}, headers=h)
    assert await _entries(db_session, bl) == {}


@pytest.mark.asyncio
async def test_refresh_catalog_does_nothing_while_the_feed_is_off(
    db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    out = await content_filter.refresh_catalog(db_session)
    assert out.status == "disabled"
    assert feed["calls"] == 0
    row = await db_session.get(DNSContentFilterCatalog, 1)
    assert row is not None and row.enabled is False and row.services is None


@pytest.mark.asyncio
async def test_mcp_tool_lists_services_and_selection(
    client: AsyncClient, db_session: AsyncSession, feed: dict[str, Any]
) -> None:
    from app.models.auth import User
    from app.services.ai.tools.dns import (
        FindContentFilterServicesArgs,
        find_content_filter_services,
    )

    await _enable_module(db_session)
    h = await _user(db_session, "adm8", superadmin=True)
    await client.put("/api/v1/dns/content-filter/feed", json={"enabled": True}, headers=h)
    bl = await _manual_list(db_session)
    await client.put(
        f"/api/v1/dns/content-filter/blocklists/{bl.id}",
        json={"service_ids": ["gamez"]},
        headers=h,
    )
    user = (await db_session.execute(select(User).where(User.username == "adm8"))).scalar_one()
    out = await find_content_filter_services(
        db_session, user, FindContentFilterServicesArgs(selected_in=bl.id, query="game")
    )
    assert out["feed_enabled"] is True
    assert [(s["id"], s["selected"]) for s in out["services"]] == [("gamez", True)]
    assert "domains" not in out["services"][0]


# ── translation: shapes in the real feed that DNS cannot express ────────────


def test_inexpressible_shapes_are_skipped_never_widened() -> None:
    body = {
        "blocked_services": [
            {
                "id": "shapes",
                "name": "Shapes",
                "group": "x",
                "rules": [
                    "||wide.example^$denyallow=a.wide.example|b.wide.example",
                    "||typed.example^$dnstype=~CNAME",
                    "||rw2.example^$dnsrewrite=NXDOMAIN;;",
                    "||example^",
                    "@@||allowed.example^",
                    "@@||allowed2.example^$important",
                    "||ok.example^$important",
                    "||c.example^$client=192.0.2.1",
                    "192.0.2.7",
                    "|https://path.example/x",
                ],
            }
        ]
    }
    (svc,) = parse_services(json.dumps(body))
    # Only the plain (and $important) block survives; an @@ allow never becomes
    # a block and a $denyallow / $dnstype rule is not widened to the whole name.
    assert svc["domains"] == ["ok.example"]
    assert svc["literals"] == []
    assert svc["skipped"]["exceptions_ignored"] == 2


# ── fetch safety ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_fetch_refuses_an_oversized_body_and_a_cross_host_redirect() -> None:
    from app.core.safe_fetch import (
        CROSS_HOST_REDIRECT_MESSAGE,
        RESPONSE_TOO_LARGE_MESSAGE,
        FetchRefusedError,
        safe_get_text,
    )

    big = httpx.MockTransport(lambda req: httpx.Response(200, content=b"x" * 5000))
    with pytest.raises(FetchRefusedError, match=RESPONSE_TOO_LARGE_MESSAGE):
        await safe_get_text("https://feed.example/a", label="t", transport=big, max_bytes=1000)

    def hop(req: httpx.Request) -> httpx.Response:
        if req.url.host == "feed.example":
            return httpx.Response(302, headers={"location": "https://other.example/b"})
        return httpx.Response(200, text="{}")

    with pytest.raises(FetchRefusedError, match=CROSS_HOST_REDIRECT_MESSAGE):
        await safe_get_text(
            "https://feed.example/a",
            label="t",
            transport=httpx.MockTransport(hop),
            same_host_redirects=True,
        )
    # Within the cap, and a same-host redirect, still works.
    ok = httpx.MockTransport(
        lambda req: (
            httpx.Response(302, headers={"location": "/b"})
            if req.url.path == "/a"
            else httpx.Response(200, text="hello")
        )
    )
    assert (
        await safe_get_text(
            "https://feed.example/a",
            label="t",
            transport=ok,
            max_bytes=1000,
            same_host_redirects=True,
        )
        == "hello"
    )


@pytest.mark.asyncio
async def test_catalog_fetch_passes_the_size_cap_and_same_host_policy(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    async def fake_get(url: str, **kw: Any) -> str:
        seen.update(kw)
        return "not json"

    monkeypatch.setattr(content_filter, "safe_get_text", fake_get)
    row = await content_filter.get_catalog_row(db_session)
    row.enabled = True
    row.services = [
        {"id": "keep", "name": "Keep", "group": "g", "domains": [], "literals": [], "skipped": {}}
    ]
    out = await content_filter.refresh_catalog(db_session)
    assert out.status == "error"
    assert seen["max_bytes"] == content_filter.MAX_FEED_BYTES
    assert seen["same_host_redirects"] is True
    assert [s["id"] for s in row.services] == ["keep"]  # last good cache kept
