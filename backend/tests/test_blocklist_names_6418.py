"""One line that is not a name must not stop a zone's lists (#6418), and the
"Blocked by" lookup knows ``*.name`` entries (#6428)."""

from __future__ import annotations

import base64
import gzip
import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.blocklist_names import (
    clean_entry_name,
    clean_exception_name,
    dedupe_domains,
    max_rendered_length,
    render_name,
)
from app.core.security import create_access_token, hash_password
from app.drivers.dns.base import BlocklistEntry, EffectiveBlocklistData
from app.drivers.dns.bind9 import BIND9Driver, _redirect_rdata
from app.models.auth import User
from app.models.dns import (
    DNSBlockList,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSServer,
    DNSServerGroup,
)
from app.services.dns.agent_config import build_config_bundle, encode_bundle_body
from app.services.dns_blocklist_match import match_domain
from app.services.dns_blocklist_parse import parse_feed_detailed

#: What BIND 9.20 refuses a policy zone for, as a stored row could hold it.
UNLOADABLE = [
    "0.0.0.0 pasted.example",
    "ads.example # seen in the log",
    "ads example.com",
    "a..b.example",
    "(ads.example",
    "a;b.example",
    'a"b.example',
    "a\\b.example",
    "$ttl.example",
    "a" * 64 + ".example",
    "evil.example\n@ IN A 192.0.2.1",
]


def test_render_name_leaves_out_only_what_cannot_load() -> None:
    for row in UNLOADABLE:
        assert render_name(row) is None, row
    # Odd names named loads keep blocking.
    for row in ("-a.example", "a-.example", "_x.example", "*.two.example", "*.zip", "a+b.example"):
        assert render_name(row) == row
    assert render_name("name.example.") == "name.example"
    assert render_name("bücher.example") == "xn--bcher-kva.example"
    assert max_rendered_length("spatium-blocklist.rpz.") == 229
    assert render_name("a." * 115 + "example", 229) is None


def test_input_forms() -> None:
    assert clean_entry_name(" Ads.Example. ") == "ads.example"
    assert clean_entry_name("*.Two.Example") == "*.two.example"
    assert clean_entry_name("*.zip") == "*.zip"
    assert clean_entry_name("Bücher.example") == "xn--bcher-kva.example"
    assert clean_exception_name("*.good.example") == "good.example"
    assert clean_exception_name("*.com") == "com"
    for bad in [*UNLOADABLE[:-1], "zip", "*", "a.*.example", "http://x.example/p", "0.0.0.0"]:
        with pytest.raises(ValueError):
            clean_entry_name(bad)


def test_bulk_lines() -> None:
    assert dedupe_domains(
        [
            "plain.example",
            "0.0.0.0 pasted.example",
            "127.0.0.1\tPasted.Example  # again",
            "noted.example # seen in the log",
            "# a comment.example",
            "! another.example",
            "0.0.0.0 one.example two.example",
            "0.0.0.0 localhost",
            "ads example.com",
            "||adblock.example^",
            "x.example#y",
        ]
    ) == ["plain.example", "pasted.example", "noted.example"]


def test_adblock_rule_over_the_label_limit_is_not_an_entry() -> None:
    parsed = parse_feed_detailed(f"||{'a' * 64}.example^\n||ok.example^\n", "adblock")
    assert parsed.domains == ["ok.example"]
    assert parsed.skipped is not None and parsed.skipped.as_dict()["malformed"] == 1


def test_control_plane_renderer_skips_and_strips() -> None:
    entries = tuple(
        BlocklistEntry(
            domain=d,
            action="block",
            block_mode="nxdomain",
            sinkhole_ip=None,
            target=None,
            is_wildcard=True,
        )
        for d in [*UNLOADABLE, "good.example", "other.example"]
    )
    zone = BIND9Driver().render_rpz_zone(
        EffectiveBlocklistData(
            rpz_zone_name="spatium-blocklist.rpz.",
            entries=entries,
            exceptions=frozenset({"*.good.example"}),
        )
    )
    owners = [line.split(" IN ")[0] for line in zone.splitlines() if line.endswith("CNAME .")]
    assert owners == ["other.example", "*.other.example"]


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="u",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession) -> tuple[DNSServerGroup, DNSServer]:
    grp = DNSServerGroup(name=f"g{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    srv = DNSServer(group_id=grp.id, name=f"s{uuid.uuid4().hex[:6]}", driver="bind9", host="h")
    db.add(srv)
    await db.flush()
    return grp, srv


async def _list(
    db: AsyncSession,
    grp: DNSServerGroup,
    entries: list[str],
    exceptions: list[str] = [],  # noqa: B006
    *,
    wildcard: bool = True,
) -> DNSBlockList:
    """A list with rows written straight to the table, as before the fix."""
    bl = DNSBlockList(name=f"l{uuid.uuid4().hex[:6]}", server_groups=[grp])
    db.add(bl)
    await db.flush()
    db.add_all(
        [DNSBlockListEntry(list_id=bl.id, domain=d, is_wildcard=wildcard) for d in entries]
        + [DNSBlockListException(list_id=bl.id, domain=d) for d in exceptions]
    )
    await db.flush()
    return bl


def _zone_domains(zone: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for item in zone["entries"]:
        if "packed" in item:
            out += gzip.decompress(base64.b64decode(item["domains_gz"])).decode().split("\n")
        else:
            out.append(item["domain"])
    return [d for d in out if d]


@pytest.mark.asyncio
@pytest.mark.parametrize("packs", [False, True])
async def test_stored_rows_are_left_out_of_both_renders(
    db_session: AsyncSession, packs: bool
) -> None:
    """An existing install recovers: the bundle carries names only, and the
    streamed render writes the same bytes as the materialised one."""
    grp, srv = await _group(db_session)
    srv.agent_renders_packed_blocklists = packs
    good = [f"n{i:02}.example" for i in range(20)]
    await _list(db_session, grp, [*UNLOADABLE, *good], ["*.n00.example", "bad exception"])
    await db_session.commit()

    bundle = await build_config_bundle(db_session, srv)
    (zone,) = bundle["blocklists"]
    assert sorted(_zone_domains(zone)) == good
    assert zone["exceptions"] == ["n00.example"]

    encoded = await encode_bundle_body(db_session, srv)
    body = json.loads(gzip.decompress(encoded.body_gz))
    assert body["blocklists"] == bundle["blocklists"]
    assert encoded.etag == bundle["etag"]


@pytest.mark.asyncio
async def test_api_refuses_or_cleans(client: AsyncClient, db_session: AsyncSession) -> None:
    headers = await _headers(db_session)
    await db_session.commit()
    resp = await client.post("/api/v1/dns/blocklists", json={"name": "names"}, headers=headers)
    base = f"/api/v1/dns/blocklists/{resp.json()['id']}"

    resp = await client.post(
        f"{base}/entries/bulk",
        json={"domains": ["0.0.0.0 pasted.example", "a.example # note", "ads example.com"]},
        headers=headers,
    )
    assert resp.json() == {"added": 2, "skipped": 1, "total": 3}
    items = (await client.get(f"{base}/entries", headers=headers)).json()["items"]
    assert sorted(e["domain"] for e in items) == ["a.example", "pasted.example"]

    for path in ("entries", "exceptions"):
        for bad in ("0.0.0.0 ads.example", "ads.example # c", "a..b.example"):
            resp = await client.post(f"{base}/{path}", json={"domain": bad}, headers=headers)
            assert resp.status_code == 422, (path, bad, resp.text)

    resp = await client.post(
        f"{base}/exceptions", json={"domain": "*.Good.Example"}, headers=headers
    )
    assert (resp.status_code, resp.json()["domain"]) == (201, "good.example")
    ex = f"{base}/exceptions/{resp.json()['id']}"
    resp = await client.put(ex, json={"domain": "bad name.example"}, headers=headers)
    assert resp.status_code == 422
    resp = await client.put(ex, json={"domain": "*.other.example"}, headers=headers)
    assert resp.json()["domain"] == "other.example"
    resp = await client.put(
        f"{base}/entries/{items[0]['id']}", json={"domain": "x y.example"}, headers=headers
    )
    assert resp.status_code == 422

    resp = await client.post(
        f"{base}/entries",
        json={"domain": "r.example", "entry_type": "redirect", "target": "a" * 64 + ".example"},
        headers=headers,
    )
    assert resp.status_code == 422, resp.text


@pytest.mark.asyncio
async def test_a_row_stored_before_the_check_can_still_be_edited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    grp, _ = await _group(db_session)
    bl = await _list(db_session, grp, ["0.0.0.0 old.example"])
    await db_session.commit()
    base = f"/api/v1/dns/blocklists/{bl.id}/entries"
    (row,) = (await client.get(base, headers=headers)).json()["items"]
    resp = await client.put(
        f"{base}/{row['id']}",
        json={"domain": row["domain"], "reason": "pasted"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_lookup_knows_star_entries(db_session: AsyncSession) -> None:
    grp, _ = await _group(db_session)
    await _list(db_session, grp, ["*.trk.example", "*.zip"], wildcard=False)
    await db_session.commit()

    async def ask(name: str) -> tuple[str, list[str]]:
        res = await match_domain(db_session, name, group_id=grp.id, view_id=None)
        return res.effective, [m.entry_domain for m in res.matches]

    assert await ask("www.trk.example") == ("blocked", ["*.trk.example"])
    assert await ask("a.b.trk.example") == ("blocked", ["*.trk.example"])
    assert await ask("trk.example") == ("none", [])
    assert await ask("nottrk.example") == ("none", [])
    assert await ask("some.zip") == ("blocked", ["*.zip"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exception", "name", "effective"),
    [
        ("trk.example", "www.trk.example", "allowed"),
        ("*.trk.example", "www.trk.example", "allowed"),
        ("a.trk.example", "a.trk.example", "allowed"),
        ("a.trk.example", "x.a.trk.example", "allowed"),
        ("*.a.trk.example", "a.trk.example", "allowed"),
        ("a.trk.example", "b.trk.example", "blocked"),
        ("example", "www.trk.example", "blocked"),
    ],
)
async def test_lookup_star_entry_against_exceptions(
    db_session: AsyncSession, exception: str, name: str, effective: str
) -> None:
    grp, _ = await _group(db_session)
    await _list(db_session, grp, ["*.trk.example"], [exception])
    await db_session.commit()
    res = await match_domain(db_session, name, group_id=grp.id, view_id=None)
    assert res.effective == effective


@pytest.mark.asyncio
async def test_lookup_idn_and_skipped_rows(db_session: AsyncSession) -> None:
    grp, _ = await _group(db_session)
    await _list(db_session, grp, ["bücher.example"])
    await db_session.commit()
    for asked in ("www.xn--bcher-kva.example", "bücher.example"):
        res = await match_domain(db_session, asked, group_id=grp.id, view_id=None)
        assert res.effective == "blocked", asked


def test_control_plane_writes_the_redirect_target_it_checked() -> None:
    """63 characters and a zero-width space passed as typed, and named refused
    the zone: the A-label form is what is checked, so it is what is written."""
    assert _redirect_rdata("a" * 63 + "\u200b.example") == f"CNAME {'a' * 63}.example."
    assert _redirect_rdata("bücher.example") == "CNAME xn--bcher-kva.example."
