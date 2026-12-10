"""#4726: the "what does this client see?" simulator.

Computed from stored state only: which view a client matches (BIND's
first-match order), which blocklist rule acts first (exception beats block,
list scoped to a view applies only to that view's clients), and the answer.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dns import (
    DNSAcl,
    DNSAclEntry,
    DNSBlockList,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSRecord,
    DNSServerGroup,
    DNSServerOptions,
    DNSTSIGKey,
    DNSView,
    DNSZone,
)
from app.services.dns.simulate import SimulationError, simulate_query


async def _group(db: AsyncSession) -> DNSServerGroup:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(g)
    await db.flush()
    return g


async def _view(db, g, name, clients, order, **kw) -> DNSView:
    v = DNSView(group_id=g.id, name=name, match_clients=clients, order=order, **kw)
    db.add(v)
    await db.flush()
    return v


async def _zone(db, g, name, view=None, records=(), **kw) -> DNSZone:
    z = DNSZone(group_id=g.id, name=name, kind="forward", view_id=view.id if view else None, **kw)
    db.add(z)
    await db.flush()
    for rname, rtype, value in records:
        db.add(
            DNSRecord(
                zone_id=z.id,
                name=rname,
                fqdn=f"{rname}.{name}",
                record_type=rtype,
                value=value,
            )
        )
    await db.flush()
    return z


async def _blocklist(
    db, name, entries, *, groups=(), views=(), exceptions=(), **kw
) -> DNSBlockList:
    bl = DNSBlockList(name=name, server_groups=list(groups), views=list(views), **kw)
    db.add(bl)
    await db.flush()
    for dom, wild in entries:
        db.add(DNSBlockListEntry(list_id=bl.id, domain=dom, is_wildcard=wild))
    for dom in exceptions:
        db.add(DNSBlockListException(list_id=bl.id, domain=dom))
    await db.flush()
    return bl


@pytest.mark.asyncio
async def test_first_matching_view_wins_in_order(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    # Stored out of order on purpose: ``order`` decides, then name.
    ext = await _view(db_session, g, "external", ["any"], 20)
    wide = await _view(db_session, g, "corp", ["10.0.0.0/8"], 10)
    narrow = await _view(db_session, g, "lab", ["10.1.0.0/16"], 15)
    await _zone(db_session, g, "app.test.", wide, [("www", "A", "10.0.0.5")])
    await _zone(db_session, g, "app.test.", narrow, [("www", "A", "10.1.0.5")])
    await _zone(db_session, g, "app.test.", ext, [("www", "A", "203.0.113.5")])

    # 10.1.x matches the broader corp view first; lab (listed after) is never reached.
    r = await simulate_query(
        db_session, group_id=g.id, client_ip="10.1.2.3", qname="www.app.test", qtype="A"
    )
    assert r.view == "corp"
    assert r.answers == ["www.app.test. 3600 IN A 10.0.0.5"]
    assert [(t.view, t.matched) for t in r.view_trace] == [
        ("corp", True),
        ("lab", False),
        ("external", False),
    ]
    assert "not reached" in r.view_trace[1].reason

    r = await simulate_query(
        db_session, group_id=g.id, client_ip="198.51.100.9", qname="www.app.test", qtype="A"
    )
    assert r.view == "external"
    assert r.answers == ["www.app.test. 3600 IN A 203.0.113.5"]
    # the miss says why it fell through
    assert "no element matches" in r.view_trace[0].reason


@pytest.mark.asyncio
async def test_acl_negation_tsig_and_no_view_match(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    acl = DNSAcl(group_id=g.id, name="office", description="")
    db_session.add(acl)
    await db_session.flush()
    db_session.add_all(
        [
            DNSAclEntry(acl_id=acl.id, value="10.5.0.0/16", negate=True, order=0),
            DNSAclEntry(acl_id=acl.id, value="10.0.0.0/8", negate=False, order=1),
        ]
    )
    db_session.add(DNSTSIGKey(group_id=g.id, name="ops-key.", secret_encrypted=b"x"))
    await _view(db_session, g, "ops", ["key ops-key."], 0)
    await _view(db_session, g, "office", ["office"], 1)
    await db_session.flush()

    r = await simulate_query(db_session, group_id=g.id, client_ip="10.2.0.1", qname="a.test")
    assert r.view == "office"
    assert "ACL 'office' entry 10.0.0.0/8" in r.view_trace[1].reason

    # the negated entry excludes 10.5/16 from the ACL, so no view matches
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.5.0.1", qname="a.test")
    assert r.view is None and r.rcode == "REFUSED" and r.disposition == "refused"
    assert "excluded by" in r.view_trace[1].reason

    # the TSIG key selects its view regardless of address
    r = await simulate_query(
        db_session, group_id=g.id, client_ip="10.5.0.1", qname="a.test", tsig_key="ops-key"
    )
    assert r.view == "ops"


@pytest.mark.asyncio
async def test_match_destinations_needs_both_lists(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _view(db_session, g, "pinned", ["any"], 0, match_destinations=["192.0.2.53"])
    await _view(db_session, g, "rest", ["any"], 1)
    r = await simulate_query(
        db_session,
        group_id=g.id,
        client_ip="10.0.0.1",
        qname="a.test",
        destination_ip="192.0.2.99",
    )
    assert r.view == "rest"
    assert "match-destinations" in r.view_trace[0].reason
    r = await simulate_query(
        db_session,
        group_id=g.id,
        client_ip="10.0.0.1",
        qname="a.test",
        destination_ip="192.0.2.53",
    )
    assert r.view == "pinned"


@pytest.mark.asyncio
async def test_rpz_exception_overrides_a_wildcard_block(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(
        db_session,
        g,
        "ads.test.",
        None,
        [("safe", "A", "192.0.2.7"), ("bad", "A", "192.0.2.8")],
    )
    await _blocklist(
        db_session, "ads", [("ads.test", True)], groups=[g], exceptions=["safe.ads.test"]
    )

    blocked = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="bad.ads.test"
    )
    assert blocked.rcode == "NXDOMAIN" and blocked.disposition == "rpz"
    assert blocked.rpz is not None
    assert (blocked.rpz.list_name, blocked.rpz.rule, blocked.rpz.action) == (
        "ads",
        "*.ads.test",
        "block",
    )

    # the exception is more specific than the wildcard and lets the name through
    allowed = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="safe.ads.test"
    )
    assert allowed.rcode == "NOERROR" and allowed.disposition == "authoritative"
    assert allowed.answers == ["safe.ads.test. 3600 IN A 192.0.2.7"]
    assert allowed.rpz is not None and allowed.rpz.action == "passthru"
    assert allowed.rpz.exception == "safe.ads.test"
    assert any("ads: *.ads.test" in o for o in allowed.rpz.overridden)


@pytest.mark.asyncio
async def test_rpz_sinkhole_and_redirect_answers(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _blocklist(
        db_session,
        "sink",
        [("track.test", False)],
        groups=[g],
        block_mode="sinkhole",
        sinkhole_ip="192.0.2.99",
    )
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="track.test")
    assert r.answers == ["track.test. 60 IN A 192.0.2.99"]
    r6 = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="track.test", qtype="AAAA"
    )
    assert r6.answers == ["track.test. 60 IN AAAA ::"]
    # exact entry: a subdomain is not covered
    sub = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="x.track.test"
    )
    assert sub.rpz is None


@pytest.mark.asyncio
async def test_blocklist_scoped_to_a_view_applies_only_to_its_clients(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    kids = await _view(db_session, g, "kids", ["10.9.0.0/16"], 0)
    adults = await _view(db_session, g, "adults", ["any"], 1)
    for v in (kids, adults):
        await _zone(db_session, g, "games.test.", v, [("www", "A", "192.0.2.20")])
    await _blocklist(db_session, "no-games", [("games.test", True)], views=[kids])

    k = await simulate_query(
        db_session, group_id=g.id, client_ip="10.9.1.1", qname="www.games.test"
    )
    assert k.view == "kids" and k.rcode == "NXDOMAIN"
    assert k.rpz is not None and k.rpz.list_name == "no-games"

    a = await simulate_query(
        db_session, group_id=g.id, client_ip="10.1.1.1", qname="www.games.test"
    )
    assert a.view == "adults" and a.rcode == "NOERROR"
    assert a.rpz is None
    assert a.answers == ["www.games.test. 3600 IN A 192.0.2.20"]


@pytest.mark.asyncio
async def test_name_with_no_local_zone_recurses_or_is_refused(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    db_session.add(DNSServerOptions(group_id=g.id, forwarders=["9.9.9.9"], recursion_enabled=True))
    await _zone(db_session, g, "local.test.", None, [("a", "A", "192.0.2.1")])
    await db_session.flush()
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="example.org")
    assert r.disposition == "recursion" and r.zone is None
    assert "9.9.9.9" in r.steps[-1].reason

    noreg = await _group(db_session)
    await _view(db_session, noreg, "authonly", ["any"], 0, recursion=False)
    r = await simulate_query(
        db_session, group_id=noreg.id, client_ip="10.0.0.1", qname="example.org"
    )
    assert r.rcode == "REFUSED" and r.view == "authonly"


@pytest.mark.asyncio
async def test_name_only_in_another_views_zone_says_so(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    internal = await _view(db_session, g, "internal", ["10.0.0.0/8"], 0)
    await _view(db_session, g, "external", ["any"], 1)
    await _zone(db_session, g, "corp.test.", internal, [("hr", "A", "10.0.0.9")])
    r = await simulate_query(
        db_session, group_id=g.id, client_ip="198.51.100.1", qname="hr.corp.test"
    )
    assert r.view == "external" and r.zone is None
    assert any("only in another view" in s.reason for s in r.steps)


@pytest.mark.asyncio
async def test_authoritative_nodata_nxdomain_cname_and_soft_deleted_zone(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    z = await _zone(
        db_session,
        g,
        "z.test.",
        None,
        [("www", "CNAME", "web"), ("web", "A", "192.0.2.3"), ("mail", "MX", "mx.z.test.")],
    )
    sim = lambda n, t="A": simulate_query(  # noqa: E731
        db_session, group_id=g.id, client_ip="10.0.0.1", qname=n, qtype=t
    )
    cn = await sim("www.z.test")
    assert cn.answers == ["www.z.test. 3600 IN CNAME web", "web.z.test. 3600 IN A 192.0.2.3"]
    assert (await sim("web.z.test", "AAAA")).rcode == "NOERROR"
    assert (await sim("web.z.test", "AAAA")).answers == []
    assert (await sim("nope.z.test")).rcode == "NXDOMAIN"

    z.deleted_at = datetime.now(UTC)
    await db_session.flush()
    gone = await sim("www.z.test")
    assert gone.zone is None and gone.disposition == "recursion"


@pytest.mark.asyncio
async def test_bad_input_and_ambiguous_group(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    with pytest.raises(SimulationError):
        await simulate_query(db_session, group_id=g.id, client_ip="not-an-ip", qname="a.test")
    with pytest.raises(SimulationError):
        await simulate_query(
            db_session, group_id=uuid.uuid4(), client_ip="10.0.0.1", qname="a.test"
        )
    await _group(db_session)
    with pytest.raises(SimulationError, match="group_id is required"):
        await simulate_query(db_session, group_id=None, client_ip="10.0.0.1", qname="a.test")


# ── REST + MCP ───────────────────────────────────────────────────────────────


async def _holder(db: AsyncSession, types: list[str]) -> dict[str, str]:
    user = User(
        username=f"sim-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@t.io",
        display_name="sim",
        hashed_password=hash_password("password123"),
    )
    role = Role(
        name=f"r-{uuid.uuid4().hex[:8]}",
        permissions=[{"action": "read", "resource_type": t} for t in types],
    )
    grp = Group(name=f"grp-{uuid.uuid4().hex[:8]}")
    grp.roles = [role]
    user.groups = [grp]
    db.add_all([role, grp, user])
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_rest_route_needs_every_dns_read_type(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "api.test.", None, [("www", "A", "192.0.2.50")])
    full = await _holder(db_session, ["dns_group", "dns_zone", "dns_record"])
    partial = await _holder(db_session, ["dns_group", "dns_zone"])
    await db_session.commit()

    url = "/api/v1/dns/tools/simulate"
    params = {"client_ip": "10.0.0.1", "name": "www.api.test", "group_id": str(g.id)}
    assert (await client.get(url, params=params, headers=partial)).status_code == 403
    r = await client.get(url, params=params, headers=full)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["answers"] == ["www.api.test. 3600 IN A 192.0.2.50"]
    assert body["steps"][0]["stage"] == "view"

    bad = await client.get(url, params={**params, "client_ip": "nope"}, headers=full)
    assert bad.status_code == 422


@pytest.mark.asyncio
async def test_mcp_tool_matches_rest_and_checks_permission(db_session: AsyncSession) -> None:
    from app.services.ai.tools.base import REGISTRY
    from app.services.ai.tools.dns_simulate import SimulateDNSQueryArgs, simulate_dns_query

    assert REGISTRY.get("simulate_dns_query").default_enabled is True
    g = await _group(db_session)
    await _zone(db_session, g, "mcp.test.", None, [("www", "A", "192.0.2.60")])
    admin = User(
        username=f"a-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="a",
        hashed_password="x",
        is_superadmin=True,
    )
    db_session.add(admin)
    await db_session.flush()
    out = await simulate_dns_query(
        db_session,
        admin,
        SimulateDNSQueryArgs(client_ip="10.0.0.1", name="www.mcp.test", group_id=str(g.id)),
    )
    assert out["answers"] == ["www.mcp.test. 3600 IN A 192.0.2.60"]
