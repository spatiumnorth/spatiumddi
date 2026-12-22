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
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dns import (
    DNSAcl,
    DNSAclEntry,
    DNSBlockList,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSTSIGKey,
    DNSView,
    DNSZone,
)
from app.services.dns.agent_config import build_config_bundle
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
    assert "no element matches" in r.view_trace[1].reason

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
    assert r.answers == ["track.test. 5 IN A 192.0.2.99"]
    r6 = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="track.test", qtype="AAAA"
    )
    assert r6.answers == ["track.test. 5 IN AAAA ::"]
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
    # a relative CNAME target is read relative to the apex, as the zone file does
    assert cn.answers == [
        "www.z.test. 3600 IN CNAME web.z.test.",
        "web.z.test. 3600 IN A 192.0.2.3",
    ]
    assert (await sim("web.z.test", "AAAA")).rcode == "NOERROR"
    assert (await sim("web.z.test", "AAAA")).answers == []
    assert (await sim("nope.z.test")).rcode == "NXDOMAIN"

    z.deleted_at = datetime.now(UTC)
    await db_session.flush()
    gone = await sim("www.z.test")
    assert gone.zone is None and gone.disposition == "recursion"


# ── semantics checked against a live named 9.20 (#4726 validation) ───────────


@pytest.mark.asyncio
async def test_rpz_is_not_applied_without_recursion(db_session: AsyncSession) -> None:
    """BIND applies response policy only to queries it would recurse for, even
    to a name a local zone holds: a ``recursion no`` view answers the zone."""
    g = await _group(db_session)
    await _view(db_session, g, "auth", ["10.9.0.0/16"], 0, recursion=False)
    await _view(db_session, g, "rec", ["any"], 1, recursion=True)
    for v in ("auth", "rec"):
        view = (await db_session.execute(select(DNSView).where(DNSView.name == v))).scalar_one()
        await _zone(db_session, g, "corp.test.", view, [("bad", "A", "192.0.2.9")])
    await _blocklist(db_session, "ads", [("bad.corp.test", False)], groups=[g])

    off = await simulate_query(
        db_session, group_id=g.id, client_ip="10.9.0.1", qname="bad.corp.test"
    )
    assert off.view == "auth" and off.rcode == "NOERROR" and off.rpz is None
    assert off.answers == ["bad.corp.test. 3600 IN A 192.0.2.9"]
    assert [x.outcome for x in off.steps if x.stage == "rpz"] == ["not applied"]
    on = await simulate_query(
        db_session, group_id=g.id, client_ip="10.1.1.1", qname="bad.corp.test"
    )
    assert on.view == "rec" and on.rcode == "NXDOMAIN" and on.rpz is not None


@pytest.mark.asyncio
async def test_recursion_and_cache_acls_decide_rpz_and_unknown_names(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    db_session.add(
        DNSServerOptions(group_id=g.id, recursion_enabled=True, allow_recursion=["10.0.0.0/8"])
    )
    await _zone(db_session, g, "corp.test.", None, [("bad", "A", "192.0.2.9")])
    await _blocklist(
        db_session, "ads", [("bad.corp.test", False), ("evil.test", False)], groups=[g]
    )
    await db_session.flush()

    outside = await simulate_query(
        db_session, group_id=g.id, client_ip="198.51.100.7", qname="bad.corp.test"
    )
    # allow-recursion (and so the cache ACL it implies) excludes the client: the
    # zone answers unrewritten, and a name no zone holds is REFUSED
    assert outside.rcode == "NOERROR" and outside.rpz is None
    refused = await simulate_query(
        db_session, group_id=g.id, client_ip="198.51.100.7", qname="evil.test"
    )
    assert refused.rcode == "REFUSED" and refused.rpz is None
    inside = await simulate_query(
        db_session, group_id=g.id, client_ip="10.1.1.1", qname="evil.test"
    )
    assert inside.rcode == "NXDOMAIN" and inside.rpz is not None

    # a cache ACL that admits the client but not allow-recursion: no recursion,
    # but the server answers from its cache / hints with a referral
    g2 = await _group(db_session)
    db_session.add(
        DNSServerOptions(
            group_id=g2.id,
            recursion_enabled=True,
            allow_recursion=["10.0.0.0/8"],
            allow_query_cache=["198.51.100.0/24"],
        )
    )
    await db_session.flush()
    ref = await simulate_query(
        db_session, group_id=g2.id, client_ip="198.51.100.7", qname="example.org"
    )
    assert ref.rcode == "NOERROR" and ref.disposition == "delegation"
    assert "referral to the root hints" in ref.steps[-1].reason


@pytest.mark.asyncio
async def test_allow_query_guards_zones_not_unknown_names(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _view(db_session, g, "v", ["any"], 0, allow_query=["10.1.0.0/16"])
    view = (await db_session.execute(select(DNSView).where(DNSView.group_id == g.id))).scalar_one()
    await _zone(db_session, g, "corp.test.", view, [("www", "A", "192.0.2.9")])
    await _blocklist(db_session, "ads", [("evil.test", False)], groups=[g])
    await db_session.flush()

    denied = await simulate_query(
        db_session, group_id=g.id, client_ip="10.2.0.1", qname="www.corp.test"
    )
    assert denied.rcode == "REFUSED" and denied.steps[-1].stage == "allow_query"
    # the same client is still rewritten for a name no zone holds
    blocked = await simulate_query(
        db_session, group_id=g.id, client_ip="10.2.0.1", qname="evil.test"
    )
    assert blocked.rcode == "NXDOMAIN" and blocked.rpz is not None


@pytest.mark.asyncio
async def test_cname_chased_only_for_a_client_that_may_recurse(
    db_session: AsyncSession,
) -> None:
    """A client that may recurse gets the CNAME followed into any zone of its
    view. One that may not gets the CNAME alone (a fresh named), with a note
    that the real answer can vary; a missing target is still NOERROR."""
    g = await _group(db_session)
    await _view(db_session, g, "rec", ["10.1.0.0/16"], 0, recursion=True)
    await _view(db_session, g, "auth", ["any"], 1, recursion=False)
    for v in ("rec", "auth"):
        view = (await db_session.execute(select(DNSView).where(DNSView.name == v))).scalar_one()
        await _zone(
            db_session,
            g,
            "a.test.",
            view,
            [("x", "CNAME", "www.b.test."), ("nx", "CNAME", "none.b.test.")],
        )
        await _zone(db_session, g, "b.test.", view, [("www", "A", "192.0.2.5")])
    chased = await simulate_query(db_session, group_id=g.id, client_ip="10.1.0.1", qname="x.a.test")
    assert chased.view == "rec"
    assert chased.answers == [
        "x.a.test. 3600 IN CNAME www.b.test.",
        "www.b.test. 3600 IN A 192.0.2.5",
    ]
    # recursion-off view: the CNAME alone, with the variability note
    off = await simulate_query(db_session, group_id=g.id, client_ip="203.0.113.1", qname="x.a.test")
    assert off.view == "auth" and off.rcode == "NOERROR"
    assert off.answers == ["x.a.test. 3600 IN CNAME www.b.test."]
    assert any("response-policy work" in n for n in off.notes)
    # a CNAME to a name the other zone lacks: NOERROR with the CNAME, not NXDOMAIN
    nx = await simulate_query(db_session, group_id=g.id, client_ip="203.0.113.1", qname="nx.a.test")
    assert nx.rcode == "NOERROR" and nx.answers == ["nx.a.test. 3600 IN CNAME none.b.test."]


@pytest.mark.asyncio
async def test_cname_alone_for_a_client_outside_allow_recursion_chased_inside(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    db_session.add(
        DNSServerOptions(group_id=g.id, recursion_enabled=True, allow_recursion=["10.0.0.0/8"])
    )
    await _zone(db_session, g, "a.test.", None, [("x", "CNAME", "www.b.test.")])
    await _zone(db_session, g, "b.test.", None, [("www", "A", "192.0.2.5")])
    out = await simulate_query(db_session, group_id=g.id, client_ip="203.0.113.1", qname="x.a.test")
    assert out.answers == ["x.a.test. 3600 IN CNAME www.b.test."]
    assert any("response-policy work" in n for n in out.notes)
    inside = await simulate_query(db_session, group_id=g.id, client_ip="10.1.2.3", qname="x.a.test")
    assert inside.answers == [
        "x.a.test. 3600 IN CNAME www.b.test.",
        "www.b.test. 3600 IN A 192.0.2.5",
    ]
    assert not any("response-policy work" in n for n in inside.notes)


@pytest.mark.asyncio
async def test_group_recursive_flag_off_means_no_recursion_and_no_rpz(
    db_session: AsyncSession,
) -> None:
    """The agent renders recursion from the options flag AND the group's
    ``is_recursive``; a view-less group with the latter off does not recurse."""
    g = await _group(db_session)
    g.is_recursive = False
    db_session.add(DNSServerOptions(group_id=g.id, forwarders=["9.9.9.9"], recursion_enabled=True))
    await _zone(db_session, g, "z.test.", None, [("ads", "A", "192.0.2.7")])
    await _blocklist(db_session, "bl-q", [("ads.z.test", False)], groups=[g])
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="x.other.test")
    assert r.disposition == "refused" and r.rcode == "REFUSED"
    z = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="ads.z.test")
    assert z.disposition == "authoritative" and z.answers == ["ads.z.test. 3600 IN A 192.0.2.7"]
    assert z.rpz is None

    # A recursive group with a recursion-off view stays off; the view flag only tightens.
    g2 = await _group(db_session)
    db_session.add(DNSServerOptions(group_id=g2.id, recursion_enabled=False))
    await _view(db_session, g2, "v", ["any"], 0, recursion=True)
    r2 = await simulate_query(
        db_session, group_id=g2.id, client_ip="10.0.0.1", qname="x.other.test"
    )
    assert r2.rcode == "REFUSED"


@pytest.mark.asyncio
async def test_unevaluable_acl_elements_only_note_when_they_could_matter(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "z.test.", None, [("a", "A", "192.0.2.7")])
    opts = DNSServerOptions(
        group_id=g.id,
        recursion_enabled=True,
        allow_recursion=["localhost", "localnets", "10.0.0.0/8"],
    )
    db_session.add(opts)
    await db_session.flush()
    # A later entry admits the client: the skipped elements decided nothing.
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.1.2.3", qname="x.other.test")
    assert r.disposition == "recursion"
    assert not any("localhost" in n or "localnets" in n for n in r.notes)
    # No entry admits the client: localnets could have, so the note stays.
    r = await simulate_query(
        db_session, group_id=g.id, client_ip="203.0.113.1", qname="x.other.test"
    )
    assert r.disposition == "refused"
    assert any("localnets" in n for n in r.notes)
    assert any("localhost" in n for n in r.notes)


@pytest.mark.asyncio
async def test_rpz_redirect_target_in_a_local_zone_is_chased(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "safe.test.", None, [("www", "A", "192.0.2.77")])
    bl = await _blocklist(db_session, "safe", [], groups=[g])
    db_session.add(
        DNSBlockListEntry(
            list_id=bl.id,
            domain="search.test",
            is_wildcard=False,
            entry_type="redirect",
            target="www.safe.test",
        )
    )
    await db_session.flush()
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="search.test")
    assert r.answers == [
        "search.test. 5 IN CNAME www.safe.test.",
        "www.safe.test. 3600 IN A 192.0.2.77",
    ]


@pytest.mark.asyncio
async def test_delegation_is_followed_with_recursion_and_referred_without(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    await _view(db_session, g, "rec", ["10.1.0.0/16"], 0, recursion=True)
    await _view(db_session, g, "auth", ["any"], 1, recursion=False)
    for v in ("rec", "auth"):
        view = (await db_session.execute(select(DNSView).where(DNSView.name == v))).scalar_one()
        await _zone(
            db_session,
            g,
            "corp.test.",
            view,
            [("sub", "NS", "ns.sub.corp.test."), ("ns.sub", "A", "10.9.9.9")],
        )
    rec = await simulate_query(
        db_session, group_id=g.id, client_ip="10.1.0.1", qname="x.sub.corp.test"
    )
    assert rec.disposition == "recursion" and rec.answers == []
    ref = await simulate_query(
        db_session, group_id=g.id, client_ip="203.0.113.1", qname="x.sub.corp.test"
    )
    assert ref.disposition == "delegation"
    assert ref.answers == ["sub.corp.test. 3600 IN NS ns.sub.corp.test."]


@pytest.mark.asyncio
async def test_owners_are_verbatim_and_the_apex_is_generated(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "corp.test.", None, [("dup.corp.test", "A", "192.0.2.7")])
    # the agent writes owners verbatim: no trailing dot means relative to the apex
    dup = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="dup.corp.test"
    )
    assert dup.rcode == "NXDOMAIN"
    dbl = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="dup.corp.test.corp.test"
    )
    assert dbl.answers == ["dup.corp.test.corp.test. 3600 IN A 192.0.2.7"]
    # the SOA / apex NS and the ns1 placeholder glue are generated by the agent
    ns1 = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="ns1.corp.test"
    )
    assert ns1.answers == ["ns1.corp.test. 3600 IN A 127.0.0.1"]
    soa = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="corp.test", qtype="SOA"
    )
    assert soa.rcode == "NOERROR" and "generated by the agent" in soa.steps[-1].reason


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
    full = await _holder(db_session, ["dns_group", "dns_zone", "dns_record", "dns_blocklist"])
    partial = await _holder(db_session, ["dns_group", "dns_zone", "dns_record"])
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


@pytest.mark.asyncio
async def test_list_policy_override_decides_the_block_answer(db_session: AsyncSession) -> None:
    """#3575: ``rpz_policy`` replaces ``block_mode`` in what the agent renders."""
    g = await _group(db_session)
    await _blocklist(db_session, "nd", [("nd.test", False)], groups=[g], rpz_policy="nodata")
    await _blocklist(db_session, "dr", [("dr.test", False)], groups=[g], rpz_policy="drop")
    await _blocklist(
        db_session,
        "nx",
        [("nx.test", False)],
        groups=[g],
        block_mode="sinkhole",
        rpz_policy="nxdomain",
    )

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)

    r = await ask("nd.test")
    assert (r.disposition, r.rcode, r.answers) == ("rpz", "NOERROR", [])
    assert r.rpz is not None and r.rpz.block_mode == "nodata"
    r = await ask("dr.test")
    assert (r.disposition, r.rcode) == ("rpz", "NO RESPONSE")
    r = await ask("nx.test")
    assert (r.rcode, r.answers) == ("NXDOMAIN", [])


@pytest.mark.asyncio
async def test_rewrite_ttl_is_capped_by_max_policy_ttl(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    bl = await _blocklist(
        db_session, "sink", [("s.test", False)], groups=[g], block_mode="sinkhole"
    )

    async def ask():
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="s.test")

    # BIND's default max-policy-ttl is 5 s, under the zone file's 60.
    assert (await ask()).answers == ["s.test. 5 IN A 0.0.0.0"]
    bl.rpz_max_policy_ttl = 3600
    await db_session.flush()
    assert (await ask()).answers == ["s.test. 60 IN A 0.0.0.0"]
    bl.rpz_ede = "blocked"
    await db_session.flush()
    assert "Extended DNS Error 'blocked'" in next(
        s.reason for s in (await ask()).steps if s.stage == "rpz"
    )


@pytest.mark.asyncio
async def test_recursive_only_no_rewrites_for_a_client_that_may_not_recurse(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    v = await _view(db_session, g, "all", ["any"], 0, recursion=False)
    await _zone(db_session, g, "a.test.", v, [("www", "A", "192.0.2.1")])
    bl = await _blocklist(
        db_session, "l", [("www.a.test", False), ("gone.example", False)], groups=[g]
    )

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)

    assert (await ask("www.a.test")).rcode == "NOERROR"
    bl.rpz_recursive_only = False
    await db_session.flush()
    assert (await ask("www.a.test")).rcode == "NXDOMAIN"
    # A name no zone holds is still refused before any policy.
    assert (await ask("gone.example")).rcode == "REFUSED"


@pytest.mark.asyncio
async def test_blackholed_client_gets_no_response(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "a.test.", None, [("www", "A", "192.0.2.1")])
    db_session.add(DNSServerOptions(group_id=g.id, blackhole=["!10.0.0.9", "10.0.0.0/24"]))
    await db_session.flush()

    async def ask(ip: str):
        return await simulate_query(db_session, group_id=g.id, client_ip=ip, qname="www.a.test")

    r = await ask("10.0.0.5")
    assert (r.disposition, r.rcode, r.answers) == ("dropped", "NO RESPONSE", [])
    assert r.steps[0].stage == "blackhole"
    assert (await ask("10.0.0.9")).rcode == "NOERROR"


@pytest.mark.asyncio
async def test_data_held_elsewhere_is_unknown_not_nxdomain(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "sec.test.", zone_type="secondary", masters=["192.0.2.9"])
    await _zone(db_session, g, "stub.test.", zone_type="stub", masters=["192.0.2.9"])
    await _zone(db_session, g, "apex.test.", None, [("c", "CNAME", "x.sec.test.")])

    for name in ("x.sec.test", "x.stub.test"):
        r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)
        assert (r.disposition, r.rcode, r.answers) == ("unknown", "UNKNOWN", [])

    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="c.apex.test")
    assert any("secondary zone sec.test." in n for n in r.notes)


@pytest.mark.asyncio
async def test_forward_zone_needs_recursion_and_a_forwarder(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "fwd.test.", zone_type="forward", forwarders=["192.0.2.9"])
    await _zone(db_session, g, "empty.test.", zone_type="forward", forwarders=[])

    async def ask(ip: str, name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip=ip, qname=name)

    assert (await ask("10.0.0.1", "a.fwd.test")).disposition == "forward"
    # 203.0.113.0/24 is outside the default allow-recursion.
    assert (await ask("203.0.113.5", "a.fwd.test")).rcode == "REFUSED"
    # The agent renders no zone without a forwarder: the name is recursed for.
    r = await ask("10.0.0.1", "a.empty.test")
    assert (r.disposition, r.zone) == ("recursion", None)
    assert any("empty.test. is not served" in n for n in r.notes)


@pytest.mark.asyncio
async def test_other_drivers_are_said_to_be_unmodelled(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    db_session.add(DNSServer(group_id=g.id, name="w1", driver="windows_dns", host="192.0.2.4"))
    await db_session.flush()
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="a.test")
    assert any("windows_dns, not BIND9" in n for n in r.notes)


async def _acl(db, g, name, entries) -> None:
    acl = DNSAcl(group_id=g.id, name=name, description="")
    db.add(acl)
    await db.flush()
    for i, v in enumerate(entries):
        db.add(DNSAclEntry(acl_id=acl.id, value=v.lstrip("!"), negate=v.startswith("!"), order=i))
    await db.flush()


@pytest.mark.parametrize(
    "allow,client,admitted",
    [
        # a negative match inside a nested ACL is no match: the list goes on
        (["inner", "10.0.0.0/8"], "10.5.0.1", True),
        # so ``!`` cannot turn it into a match
        (["!inner"], "10.5.0.1", False),
        (["!inner", "any"], "10.5.0.1", True),
        (["!inner", "any"], "10.6.0.1", False),
        # an inline ``none`` is ``!any``
        (["none", "any"], "10.6.0.1", False),
        (["!none"], "10.6.0.1", True),
    ],
)
@pytest.mark.asyncio
async def test_nested_negation_and_none_follow_bind(
    db_session: AsyncSession, allow: list[str], client: str, admitted: bool
) -> None:
    g = await _group(db_session)
    await _acl(db_session, g, "inner", ["!10.5.0.0/24", "10.6.0.0/16"])
    await _zone(db_session, g, "a.test.", None, [("www", "A", "192.0.2.1")], allow_query=allow)
    r = await simulate_query(db_session, group_id=g.id, client_ip=client, qname="www.a.test")
    assert r.rcode == ("NOERROR" if admitted else "REFUSED")


@pytest.mark.asyncio
async def test_policy_follows_the_cname_chain(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(
        db_session,
        g,
        "a.test.",
        None,
        [
            ("out", "CNAME", "x.ads.example."),
            ("in", "CNAME", "secret"),
            ("secret", "A", "192.0.2.2"),
            ("drop", "CNAME", "d.example."),
            ("ok", "CNAME", "secret"),
            ("via", "CNAME", "ok"),
        ],
    )
    await _blocklist(
        db_session,
        "l",
        [("ads.example", True), ("secret.a.test", False)],
        groups=[g],
        exceptions=["ok.a.test"],
    )
    await _blocklist(db_session, "d", [("d.example", False)], groups=[g], rpz_policy="drop")

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)

    r = await ask("out.a.test")
    assert (r.disposition, r.rcode) == ("rpz", "NXDOMAIN")
    assert r.answers == ["out.a.test. 3600 IN CNAME x.ads.example."]
    r = await ask("in.a.test")
    assert (r.rcode, len(r.answers)) == ("NXDOMAIN", 1)
    assert r.rpz is not None and r.rpz.rule == "secret.a.test"
    r = await ask("drop.a.test")
    assert (r.rcode, r.answers) == ("NO RESPONSE", [])
    # An exception on any name of the chain ends policy for the rest of it.
    for name in ("ok.a.test", "via.a.test"):
        r = await ask(name)
        assert r.rcode == "NOERROR" and r.answers[-1] == "secret.a.test. 3600 IN A 192.0.2.2"
        assert r.disposition == "authoritative" and r.rpz is not None


@pytest.mark.asyncio
async def test_cname_into_a_child_zone_is_answered_by_the_child(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(
        db_session,
        g,
        "a.test.",
        None,
        [("*", "A", "192.0.2.9"), ("c", "CNAME", "h.child.a.test.")],
    )
    await _zone(db_session, g, "child.a.test.", None, [("h", "A", "192.0.2.17")])
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname="c.a.test")
    assert r.answers[-1] == "h.child.a.test. 3600 IN A 192.0.2.17"


@pytest.mark.asyncio
async def test_names_that_exist_without_records(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "a.test.", None, [("*", "A", "192.0.2.9"), ("x.ent", "A", "::1")])
    await _zone(db_session, g, "empty.test.", None, [])

    async def ask(name: str, qtype: str = "A"):
        r = await simulate_query(
            db_session, group_id=g.id, client_ip="10.0.0.1", qname=name, qtype=qtype
        )
        return r.rcode, r.answers

    # below an empty non-terminal the zone's wildcard does not reach
    assert await ask("y.ent.a.test") == ("NXDOMAIN", [])
    assert await ask("ent.a.test") == ("NOERROR", [])
    # an apex always exists, as does the placeholder ns1
    assert await ask("empty.test") == ("NOERROR", [])
    assert await ask("ns1.empty.test", "AAAA") == ("NOERROR", [])


@pytest.mark.asyncio
async def test_cname_loop_and_long_chain(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    records = [("loop", "CNAME", "loop")]
    records += [(f"c{i}", "CNAME", f"c{i + 1}") for i in range(14)]
    records.append(("c14", "A", "192.0.2.1"))
    await _zone(db_session, g, "a.test.", None, records)

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)

    r = await ask("loop.a.test")
    assert (r.rcode, len(r.answers)) == ("SERVFAIL", 1)
    assert (await ask("c5.a.test")).rcode == "NOERROR"
    assert (await ask("c0.a.test")).rcode == "SERVFAIL"


@pytest.mark.asyncio
async def test_dname_rewrites_the_names_below_it(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(db_session, g, "a.test.", None, [("dn", "DNAME", "b.test.")])
    await _zone(db_session, g, "b.test.", None, [("host", "A", "192.0.2.5")])
    r = await simulate_query(
        db_session, group_id=g.id, client_ip="10.0.0.1", qname="host.dn.a.test"
    )
    assert r.answers == [
        "dn.a.test. 3600 IN DNAME b.test.",
        "host.dn.a.test. 3600 IN CNAME host.b.test.",
        "host.b.test. 3600 IN A 192.0.2.5",
    ]


@pytest.mark.asyncio
async def test_txt_is_shown_as_the_server_sends_it(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(
        db_session,
        g,
        "a.test.",
        None,
        [("t", "TXT", '  say "x"; ok '), ("long", "TXT", "k" * 300)],
    )

    async def ask(name: str):
        r = await simulate_query(
            db_session, group_id=g.id, client_ip="10.0.0.1", qname=name, qtype="TXT"
        )
        return r.answers

    assert await ask("t.a.test") == ['t.a.test. 3600 IN TXT "  say \\"x\\"; ok "']
    assert await ask("long.a.test") == [f'long.a.test. 3600 IN TXT "{"k" * 255}" "{"k" * 45}"']


@pytest.mark.asyncio
async def test_cache_only_client_of_a_forward_zone_gets_a_referral(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    db_session.add(
        DNSServerOptions(
            group_id=g.id,
            allow_recursion=["10.1.0.0/16"],
            allow_query_cache=["10.1.0.0/16", "10.2.0.0/16"],
        )
    )
    await _zone(db_session, g, "fwd.test.", zone_type="forward", forwarders=["192.0.2.9"])
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.2.0.1", qname="a.fwd.test")
    assert (r.disposition, r.rcode) == ("delegation", "NOERROR")
    r = await simulate_query(db_session, group_id=g.id, client_ip="10.3.0.1", qname="a.fwd.test")
    assert r.rcode == "REFUSED"


@pytest.mark.parametrize("operator_views", [True, False])
@pytest.mark.asyncio
async def test_geo_view_gets_the_policy_the_bundle_gives_it(
    db_session: AsyncSession, operator_views: bool
) -> None:
    g = await _group(db_session)
    if operator_views:
        await _view(db_session, g, "internal", ["any"], 0)
    z = await _zone(db_session, g, "a.test.", None, [("www", "A", "192.0.2.1")])
    pool = DNSPool(group_id=g.id, zone_id=z.id, name="p", description="", record_name="p")
    db_session.add(pool)
    await db_session.flush()
    db_session.add(
        DNSPoolMember(pool_id=pool.id, address="198.51.100.1", serving_cidrs=["10.9.0.0/16"])
    )
    await _blocklist(db_session, "grp", [("grp.example", False)], groups=[g])
    bundle = await build_config_bundle(db_session, await _server(db_session, g))
    geo_has_zone = any(b["view_name"] is None for b in bundle["blocklists"])
    assert geo_has_zone is not operator_views

    r = await simulate_query(db_session, group_id=g.id, client_ip="10.9.0.5", qname="grp.example")
    assert r.view is not None and r.view.startswith("spatium-geo-")
    assert r.rcode == ("NOERROR" if operator_views else "NXDOMAIN")
    assert any("gets no blocking list" in n for n in r.notes) is operator_views


async def _server(db, g) -> DNSServer:
    s = DNSServer(group_id=g.id, name="ns1", driver="bind9", host="192.0.2.53")
    db.add(s)
    await db.flush()
    return s


@pytest.mark.asyncio
async def test_partial_answers_are_marked(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _zone(
        db_session,
        g,
        "a.test.",
        None,
        [("out", "CNAME", "cdn.example.net."), ("in", "CNAME", "h"), ("h", "A", "192.0.2.1")],
    )

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)

    assert (await ask("out.a.test")).partial is True
    assert (await ask("in.a.test")).partial is False


@pytest.mark.asyncio
async def test_v4_mapped_client_is_read_as_ipv4(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    await _view(db_session, g, "lan", ["10.0.0.0/8"], 0)
    r = await simulate_query(db_session, group_id=g.id, client_ip="::ffff:10.1.2.3", qname="a.test")
    assert r.view == "lan"
    assert any("IPv4-mapped" in n for n in r.notes)


@pytest.mark.asyncio
async def test_chain_policy_and_referral_for_a_client_without_cache(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    db_session.add(DNSServerOptions(group_id=g.id, allow_recursion=["10.1.0.0/16"]))
    await _zone(
        db_session,
        g,
        "a.test.",
        None,
        [
            ("ext", "CNAME", "x.ads.example."),
            ("own", "CNAME", "bad"),
            ("bad", "A", "192.0.2.2"),
            ("del", "CNAME", "h.sub"),
            ("sub", "NS", "ns.elsewhere.test."),
        ],
    )
    await _blocklist(
        db_session,
        "l",
        [("ads.example", True), ("bad.a.test", False)],
        groups=[g],
        rpz_recursive_only=False,
    )

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.9.0.1", qname=name)

    # a target no zone holds, which the client may not look up, is not rewritten
    r = await ask("ext.a.test")
    assert (r.rcode, r.answers) == ("NOERROR", ["ext.a.test. 3600 IN CNAME x.ads.example."])
    # one a zone holds is
    assert (await ask("own.a.test")).rcode == "NXDOMAIN"
    # the referral behind a CNAME is not part of the answer section
    assert (await ask("del.a.test")).answers == ["del.a.test. 3600 IN CNAME h.sub.a.test."]


# ── rebinding protection (#4728) ─────────────────────────────────────────────


def _rebinding(r) -> list[tuple[str, str]]:
    return [(s.outcome, s.reason) for s in r.steps if s.stage == "rebinding"]


@pytest.mark.asyncio
async def test_upstream_answers_pass_the_views_rebinding_protection(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    await _view(
        db_session,
        g,
        "own",
        ["10.1.0.0/16"],
        0,
        deny_answer_private=True,
        deny_answer_ranges=["10.0.0.0/8", "fc00::/7"],
        deny_answer_except_from=["vpn.test"],
    )
    await _view(db_session, g, "preset", ["10.2.0.0/16"], 1, deny_answer_private=True)
    await _view(db_session, g, "off", ["any"], 2)

    async def ask(client: str, name: str, qtype: str = "A"):
        return await simulate_query(
            db_session, group_id=g.id, client_ip=client, qname=name, qtype=qtype
        )

    r = await ask("10.1.0.1", "www.example.org")
    assert r.disposition == "recursion" and r.answer_filtered
    [(outcome, reason)] = _rebinding(r)
    assert outcome == "filtered" and "10.0.0.0/8" in reason and "SERVFAIL" in reason
    assert "192.168.0.0/16" not in reason and "fc00::/7" not in reason
    assert "fc00::/7" in _rebinding(await ask("10.1.0.1", "www.example.org", "AAAA"))[0][1]
    assert "192.168.0.0/16" in _rebinding(await ask("10.2.0.1", "www.example.org"))[0][1]

    r = await ask("10.1.0.1", "a.vpn.test")
    assert _rebinding(r)[0][0] == "exempt" and "alias" in _rebinding(r)[0][1]
    assert _rebinding(await ask("10.2.0.1", "a.vpn.test"))[0][0] == "filtered"
    # Not an address answer, and a view without the setting: nothing to say.
    for r in (await ask("10.1.0.1", "www.example.org", "TXT"), await ask("10.3.0.1", "x.org")):
        assert not _rebinding(r) and not r.answer_filtered


@pytest.mark.asyncio
async def test_rebinding_follows_the_chain_and_spares_held_zones(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    v = await _view(
        db_session,
        g,
        "int",
        ["any"],
        0,
        deny_answer_private=True,
        deny_answer_except_from=["vpn.test"],
    )
    await _zone(
        db_session,
        g,
        "corp.test.",
        v,
        [
            ("own", "A", "10.9.9.9"),
            ("near", "CNAME", "own.corp.test."),
            ("out", "CNAME", "host.example.org."),
            ("partner", "CNAME", "host.vpn.test."),
            ("fwd", "CNAME", "host.up.test."),
            ("kept", "CNAME", "host.sec.test."),
            ("sub", "NS", "ns.example.org."),
        ],
    )
    await _zone(db_session, g, "up.test.", v, zone_type="forward", forwarders=["192.0.2.53"])
    await _zone(db_session, g, "sec.test.", v, zone_type="secondary", masters=["192.0.2.53"])
    bl = await _blocklist(db_session, "safe", [], views=[v])
    db_session.add(
        DNSBlockListEntry(
            list_id=bl.id,
            domain="search.test",
            is_wildcard=False,
            entry_type="redirect",
            target="safe.example.org",
        )
    )
    await db_session.flush()

    async def ask(name: str):
        return await simulate_query(db_session, group_id=g.id, client_ip="10.0.0.1", qname=name)

    for name, outcome in (
        ("out.corp.test", "filtered"),
        ("partner.corp.test", "exempt"),
        ("fwd.corp.test", "filtered"),
        ("fwd.up.test", "filtered"),
        ("search.test", "filtered"),
        ("h.sub.corp.test", "filtered"),
    ):
        r = await ask(name)
        assert [o for o, _ in _rebinding(r)] == [outcome], name
        assert r.answer_filtered, name
    # What the server holds itself is never filtered, private address or not.
    for name in ("own.corp.test", "near.corp.test", "kept.corp.test", "host.sec.test"):
        r = await ask(name)
        assert not _rebinding(r) and not r.answer_filtered, name
