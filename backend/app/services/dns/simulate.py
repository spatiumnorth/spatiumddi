"""DNS resolution simulator — "what does this client see?" (#4726).

Given a client (IP, optionally the TSIG key it signs with) and a query name +
type, work out how a server group would answer, from the control plane's own
state and with no query sent anywhere:

1. which view the client lands in: views are tried in ``(order, name)`` order
   (BIND's first-match-wins, #24) and a view needs BOTH ``match-clients`` and
   ``match-destinations`` to match; a group with views and no match answers
   REFUSED;
2. the zone that holds the name in that view (longest suffix among the zones
   the view renders), and whether ``allow-query`` admits the client;
3. the response-policy (RPZ) rule that acts first, using the semantics the
   agent renders (``dns_blocklist_match`` documents them): an exact owner beats
   a wildcard, the closest wildcard beats a farther one, an exception
   (``rpz-passthru``) for ``N`` covers ``N`` and ``*.N`` and drops a block of
   the same owner. A list's policy override and the merged zone's options
   (#3575) are read through the bundle builder's own helpers;
4. the answer: the authoritative RRset, a CNAME, NODATA, NXDOMAIN, a referral,
   a forward, or recursion.

Every stage appends a :class:`Step` with a one-line reason, and a miss says
where it fell through. Read-only: nothing here writes, probes or publishes.
A client the group's ``blackhole`` list matches gets no response at all.

Limits, stated in ``notes`` when they bite: ``localnets`` cannot be evaluated
(the server's interface networks are not known here), RFC 2308 negative-cache
and DNSSEC are not modelled, and RPZ is applied as BIND does to a recursive
(RD) query. The data of a secondary or stub zone lives on its primaries, so it
is reported as unknown. The rules are BIND9's: a group with other drivers is
said so in the notes.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.dns import (
    DEFAULT_ALLOW_QUERY_CACHE,
    DEFAULT_ALLOW_RECURSION,
    DNSAcl,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSRecord,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSTSIGKey,
    DNSView,
    DNSZone,
)
from app.services.dns.agent_config import effective_recursion
from app.services.dns.named_conf_validation import split_zone_forwarders
from app.services.dns.pool_geo import (
    build_geo_steering,
    build_view_descriptors,
    places_zone,
    records_for_view,
    views_rendering_zone,
)
from app.services.dns_blocklist import (
    effective_lists_for_group,
    effective_lists_for_view,
    exception_domains,
    rpz_zone_options,
)

_MAX_ACL_DEPTH = 8
_MAX_CNAME_HOPS = 8
#: TTL of the records in an RPZ zone file (its ``$TTL``), and BIND's default
#: ``max-policy-ttl``, which caps it on the wire unless a list sets another.
_RPZ_ZONE_TTL = 60
_RPZ_DEFAULT_MAX_POLICY_TTL = 5
#: ``rcode`` of a query the server never answers (blackhole, RPZ drop).
NO_RESPONSE = "NO RESPONSE"
#: ``rcode`` of an answer the control plane does not hold.
UNKNOWN = "UNKNOWN"
_HELD_ELSEWHERE = ("secondary", "slave", "stub")
SINKHOLE_V4 = "0.0.0.0"
SINKHOLE_V6 = "::"


class Step(BaseModel):
    stage: str  # view | allow_query | zone | rpz | answer
    outcome: str
    reason: str


class ViewTrace(BaseModel):
    view: str
    matched: bool
    reason: str


class RpzRule(BaseModel):
    list_name: str | None = None
    rule: str  # the owner name the rule is written on, e.g. "*.example.com"
    action: str  # block | redirect | passthru
    block_mode: str | None = None
    target: str | None = None
    exception: str | None = None
    # Entries that the winning exception (or a more specific rule) overrode.
    overridden: list[str] = Field(default_factory=list)


class Simulation(BaseModel):
    group_id: uuid.UUID
    group_name: str
    client_ip: str
    tsig_key: str | None
    qname: str
    qtype: str
    view: str | None
    #: authoritative | rpz | forward | recursion | refused | delegation |
    #: dropped (no response) | unknown (the data is not held here)
    disposition: str
    rcode: str
    answers: list[str]
    zone: str | None
    rpz: RpzRule | None
    steps: list[Step]
    view_trace: list[ViewTrace]
    notes: list[str]


class SimulationError(ValueError):
    """The request cannot be simulated (unknown group, ambiguous group, bad input)."""


@dataclass
class _Ctx:
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    key: str | None
    acls: dict[str, list[tuple[str, bool]]]
    notes: list[str] = field(default_factory=list)

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)


def _key_norm(name: str | None) -> str:
    return (name or "").strip().rstrip(".").lower()


def _element(tok: str, ctx: _Ctx, depth: int, unknown: list[str]) -> tuple[bool | None, str]:
    """One address-match element: True matched, False matched negatively
    (inside a nested ACL), None no match. An element that cannot be evaluated
    here appends its note to ``unknown``; :func:`_match_list` decides whether
    the note matters."""
    low = tok.lower()
    if low == "any":
        return True, "any"
    if low == "none":
        return None, "none"
    if low == "localhost":
        if ctx.ip.is_loopback:
            return True, "localhost"
        unknown.append(
            "`localhost` only matches a loopback client here: the server's own "
            "interface addresses are not known to the control plane."
        )
        return None, "localhost"
    if low == "localnets":
        unknown.append(
            "`localnets` cannot be evaluated (the server's interface networks are "
            "not known to the control plane) and is treated as not matching."
        )
        return None, "localnets"
    if low.startswith("key "):
        want = _key_norm(tok[4:].strip().strip('"'))
        if ctx.key is not None and _key_norm(ctx.key) == want:
            return True, f'key "{want}"'
        return None, f'key "{want}"'
    try:
        net = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.version == ctx.ip.version and ctx.ip in net:
            return True, tok
        return None, tok
    acl = ctx.acls.get(tok)
    if acl is None:
        ctx.note(f"`{tok}` names no ACL of this group; treated as not matching.")
        return None, tok
    if depth >= _MAX_ACL_DEPTH:
        ctx.note(f"ACL `{tok}` nests too deeply to follow; treated as not matching.")
        return None, tok
    inner = [("!" if neg else "") + val.strip().lstrip("!").strip() for val, neg in acl]
    res, why = _match_list(inner, ctx, depth + 1)
    if res is None:
        return None, tok
    return res, f"ACL '{tok}' entry {why}"


def _match_list(items: list[str], ctx: _Ctx, depth: int = 0) -> tuple[bool | None, str]:
    """BIND address-match-list semantics: the first element that matches
    decides, and a ``!`` turns that into an explicit no. Returns (True, why) for
    a match, (False, why) for an explicit exclusion, (None, why) for no match.

    An element this module cannot evaluate (``localhost`` for a non-loopback
    client, ``localnets``) is skipped, and its note is kept only when it could
    have changed the answer: a later definite match that agrees with what the
    skipped element would have said makes the note noise."""
    pending: list[tuple[str, bool]] = []
    result: tuple[bool | None, str] = (None, "no element matched")
    for raw in items:
        tok = str(raw).strip()
        if not tok:
            continue
        neg = tok.startswith("!")
        if neg:
            tok = tok[1:].strip()
        unknown: list[str] = []
        res, why = _element(tok, ctx, depth, unknown)
        pending.extend((n, neg) for n in unknown)
        if res is None:
            continue
        final = (not res) if neg else res
        result = final, (f"!{why}" if neg else why)
        break
    for text, neg in pending:
        # Had the skipped element matched, the list would have said ``not neg``.
        if result[0] is None or result[0] != (not neg):
            ctx.note(text)
    return result


def _fmt_list(items: list[str] | tuple[str, ...]) -> str:
    return "{ " + "; ".join(str(i) for i in items) + "; }" if items else "{ }"


def _norm_name(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _ancestors(name: str) -> list[str]:
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels))]


# ── RPZ ───────────────────────────────────────────────────────────────────────


def _redirect_rdata(target: str) -> tuple[str, str] | None:
    text = target.strip()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        name = text.rstrip(".")
        if not name or any(c.isspace() for c in name) or ".." in name:
            return None
        return "CNAME", f"{name}."
    return ("AAAA" if ip.version == 6 else "A"), str(ip)


def _sinkhole_rdatas(sinkhole_ip: str | None) -> list[tuple[str, str]]:
    v4, v6 = SINKHOLE_V4, SINKHOLE_V6
    text = (sinkhole_ip or "").strip()
    if text:
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            pass
        else:
            if ip.version == 6:
                v6 = str(ip)
            else:
                v4 = str(ip)
    return [("A", v4), ("AAAA", v6)]


@dataclass
class _RpzHit:
    rule: RpzRule
    rdatas: list[tuple[str, str]]  # empty for passthru / nxdomain
    nxdomain: bool
    passthru: bool
    drop: bool = False


async def _rpz_lookup(db: AsyncSession, lists: list[Any], qname: str) -> _RpzHit | None:
    enabled = [bl for bl in lists if bl.enabled]
    if not enabled:
        return None
    ids = [bl.id for bl in enabled]
    order = {bl.id: i for i, bl in enumerate(enabled)}
    names = {bl.id: bl.name for bl in enabled}
    # The list's RPZ policy override wins over ``block_mode`` (#3575), exactly
    # as the bundle ships each entry.
    modes = {bl.id: (bl.effective_block_mode, bl.sinkhole_ip) for bl in enabled}

    # Owners the agent writes that could cover qname, most specific first: the
    # name itself, then ``*.<ancestor>`` from the closest ancestor out.
    owners = [qname] + [f"*.{a}" for a in _ancestors(qname)]
    bases = {qname, *_ancestors(qname)}
    wanted = bases | {o for o in owners if o.startswith("*.")}
    rows = (
        await db.execute(
            select(
                DNSBlockListEntry.list_id,
                DNSBlockListEntry.domain,
                DNSBlockListEntry.entry_type,
                DNSBlockListEntry.target,
                DNSBlockListEntry.is_wildcard,
            ).where(DNSBlockListEntry.list_id.in_(ids), DNSBlockListEntry.domain.in_(wanted))
        )
    ).tuples()
    by_owner: dict[str, list[tuple[Any, ...]]] = {}
    for list_id, domain, entry_type, target, is_wild in rows:
        d = domain.lower().rstrip(".")
        if d == qname:
            by_owner.setdefault(d, []).append((list_id, d, entry_type, target, is_wild))
        if d != qname and d in _ancestors(qname) and is_wild:
            by_owner.setdefault(f"*.{d}", []).append((list_id, d, entry_type, target, is_wild))
        if d.startswith("*."):
            by_owner.setdefault(d, []).append((list_id, d, entry_type, target, is_wild))
    for lst in by_owner.values():
        lst.sort(key=lambda r: order[r[0]])

    exceptions = {e.rstrip(".").lower() for e in await exception_domains(db, enabled)}

    for owner in owners:
        base = owner.removeprefix("*.")
        entries = by_owner.get(owner, [])
        if base in exceptions:
            # An exception drops the entries on its own owner and answers
            # passthru for ``N`` and ``*.N``.
            exc_rows = (
                await db.execute(
                    select(DNSBlockListException.list_id, DNSBlockListException.domain).where(
                        DNSBlockListException.list_id.in_(ids),
                    )
                )
            ).tuples()
            holders = sorted(
                {names[lid] for lid, dom in exc_rows if dom.lower().rstrip(".") == base}
            )
            overridden = [f"{names[e[0]]}: {owner}" for e in entries]
            # A block elsewhere in the owner chain that this exception beat.
            for other in owners[owners.index(owner) + 1 :]:
                for e in by_owner.get(other, []):
                    overridden.append(f"{names[e[0]]}: {other}")
            return _RpzHit(
                rule=RpzRule(
                    list_name=", ".join(holders) or None,
                    rule=owner,
                    action="passthru",
                    exception=base,
                    overridden=overridden,
                ),
                rdatas=[],
                nxdomain=False,
                passthru=True,
            )
        for list_id, _d, entry_type, target, _w in entries:
            block_mode, sinkhole_ip = modes[list_id]
            if entry_type == "redirect" and target:
                rd = _redirect_rdata(str(target))
                if rd is None:
                    continue  # unusable target: the agent drops the entry
                return _RpzHit(
                    rule=RpzRule(
                        list_name=names[list_id],
                        rule=owner,
                        action="redirect",
                        target=str(target),
                    ),
                    rdatas=[rd],
                    nxdomain=False,
                    passthru=False,
                )
            if block_mode == "sinkhole":
                return _RpzHit(
                    rule=RpzRule(
                        list_name=names[list_id],
                        rule=owner,
                        action="block",
                        block_mode="sinkhole",
                    ),
                    rdatas=_sinkhole_rdatas(sinkhole_ip),
                    nxdomain=False,
                    passthru=False,
                )
            # ``nodata`` (CNAME *.) and ``drop`` (CNAME rpz-drop.) come from a
            # list's policy override; anything else is NXDOMAIN (CNAME .).
            mode = block_mode if block_mode in ("nodata", "drop") else "nxdomain"
            return _RpzHit(
                rule=RpzRule(
                    list_name=names[list_id],
                    rule=owner,
                    action="block",
                    block_mode=mode,
                ),
                rdatas=[],
                nxdomain=mode == "nxdomain",
                passthru=False,
                drop=mode == "drop",
            )
    return None


# ── authoritative answer ─────────────────────────────────────────────────────


def _owner(rec: DNSRecord, apex: str) -> str:
    """The owner the agent's zone file gives ``rec``: verbatim, so a name with
    no trailing dot is relative to the apex (a stored ``www.example.com`` in
    ``example.com.`` serves ``www.example.com.example.com.``, as BIND reads
    it)."""
    raw = (rec.name or "").strip().lower()
    if raw.endswith("."):
        return raw.rstrip(".")
    if raw in ("", "@"):
        return apex
    return f"{raw}.{apex}"


def _qualify(value: str, apex: str) -> str:
    """A name-valued rdata as the zone file reads it: absolute with a trailing
    dot, else relative to the apex (``@`` is the apex)."""
    v = str(value).strip()
    if v == "@":
        return f"{apex}."
    return v if v.endswith(".") else f"{v}.{apex}."


def _rdata(rec: DNSRecord, apex: str) -> str:
    t = rec.record_type.upper()
    if t == "MX":
        return f"{rec.priority if rec.priority is not None else 0} {_qualify(rec.value, apex)}"
    if t == "SRV":
        return (
            f"{rec.priority if rec.priority is not None else 0} "
            f"{rec.weight if rec.weight is not None else 0} "
            f"{rec.port if rec.port is not None else 0} {_qualify(rec.value, apex)}"
        )
    if t in ("CNAME", "NS", "PTR", "DNAME"):
        return _qualify(rec.value, apex)
    return str(rec.value)


def _present(owner: str, rec: DNSRecord, zone_ttl: int, apex: str) -> str:
    ttl = rec.ttl if rec.ttl is not None else zone_ttl
    return f"{owner}. {ttl} IN {rec.record_type.upper()} {_rdata(rec, apex)}"


@dataclass
class _ZoneAnswer:
    disposition: str
    rcode: str
    answers: list[str]
    reason: str
    #: A CNAME target outside this zone (absolute, no trailing dot): the caller
    #: chases it into another zone of the same view when there is one.
    follow: str | None = None
    #: The referral a delegation produced, when ``disposition`` is delegation.
    cut: str | None = None


def _answer_in_zone(
    zone_name: str,
    zone_ttl: int,
    records: list[DNSRecord],
    qname: str,
    qtype: str,
    primary_ns: str | None = None,
) -> _ZoneAnswer:
    """The answer for ``qname`` from one zone's records, as the agent renders
    them."""
    apex = _norm_name(zone_name)
    by_owner: dict[str, list[DNSRecord]] = {}
    for r in records:
        by_owner.setdefault(_owner(r, apex), []).append(r)
    generated_ns = not any(r.record_type.upper() == "NS" for r in by_owner.get(apex, []))

    answers: list[str] = []
    name = qname
    for _hop in range(_MAX_CNAME_HOPS):
        if name == apex and (qtype == "SOA" or (qtype == "NS" and generated_ns)):
            return _ZoneAnswer(
                "authoritative",
                "NOERROR",
                answers,
                "the SOA and, when the zone holds no NS record of its own, the apex NS set "
                "are generated by the agent from the zone's primary NS and admin e-mail; "
                "they are not computed here",
            )
        if (
            qtype == "A"
            and name == f"ns1.{apex}"
            and generated_ns
            and not primary_ns
            and name not in by_owner
        ):
            return _ZoneAnswer(
                "authoritative",
                "NOERROR",
                answers + [f"{name}. {zone_ttl} IN A 127.0.0.1"],
                "the zone names no name server, so the agent serves the placeholder "
                "ns1 glue A 127.0.0.1",
            )
        # A delegation below the apex cuts the zone: refer, do not answer.
        labels = name.split(".")
        apex_depth = len(apex.split("."))
        for i in range(0, len(labels) - apex_depth):
            cut = ".".join(labels[i:])
            ns = [r for r in by_owner.get(cut, []) if r.record_type.upper() == "NS"]
            if cut != apex and ns:
                return _ZoneAnswer(
                    "delegation",
                    "NOERROR",
                    answers + [_present(cut, r, zone_ttl, apex) for r in ns],
                    f"{cut} is delegated to its own name servers; the zone answers with a referral",
                    cut=cut,
                )
        rrs = by_owner.get(name)
        synth = ""
        if rrs is None:
            has_below = any(o.endswith("." + name) for o in by_owner)
            if not has_below:
                # Closest-encloser wildcard.
                parts = name.split(".")
                for i in range(1, len(parts) - apex_depth + 1):
                    enc = ".".join(parts[i:])
                    wild = by_owner.get(f"*.{enc}")
                    if wild is not None:
                        rrs = wild
                        synth = f" (synthesised from *.{enc})"
                        break
                    if enc in by_owner:
                        break
        if rrs is None:
            if answers:
                return _ZoneAnswer(
                    "authoritative",
                    "NXDOMAIN",
                    answers,
                    f"CNAME chain ends at {name}, which has no data in the zone: NXDOMAIN",
                )
            has_below = any(o.endswith("." + name) for o in by_owner)
            if has_below:
                return _ZoneAnswer(
                    "authoritative",
                    "NOERROR",
                    [],
                    f"{name} exists only as a parent of other names: NODATA",
                )
            return _ZoneAnswer(
                "authoritative",
                "NXDOMAIN",
                [],
                f"{name} has no records in {apex}., so NXDOMAIN",
            )
        match = [r for r in rrs if r.record_type.upper() == qtype]
        if match:
            return _ZoneAnswer(
                "authoritative",
                "NOERROR",
                answers + [_present(name, r, zone_ttl, apex) for r in match],
                f"{len(match)} {qtype} record(s) at {name}{synth}",
            )
        cn = [r for r in rrs if r.record_type.upper() == "CNAME"]
        if cn and qtype != "CNAME":
            c = cn[0]
            answers.append(_present(name, c, zone_ttl, apex))
            target = _qualify(c.value, apex).rstrip(".").lower()
            if target == apex or target.endswith("." + apex):
                name = target
                continue
            return _ZoneAnswer(
                "authoritative",
                "NOERROR",
                answers,
                f"CNAME to {target}, outside this zone",
                follow=target,
            )
        return _ZoneAnswer(
            "authoritative",
            "NOERROR",
            answers,
            f"{name} exists but holds no {qtype} record: NODATA",
        )
    return _ZoneAnswer("authoritative", "SERVFAIL", answers, "CNAME chain longer than 8 hops")


def _not_served(zone: DNSZone) -> str | None:
    """Why the BIND9 agent renders no ``zone`` statement for ``zone``, or None
    when it does: a forward zone with no forwarder it can use, a secondary or
    stub zone with no primary."""
    if zone.zone_type == "forward":
        if not split_zone_forwarders([str(f) for f in (zone.forwarders or [])])[0]:
            return "it has no usable forwarder"
    elif zone.zone_type in _HELD_ELSEWHERE and not [m for m in (zone.masters or []) if m]:
        return "it names no primary server"
    return None


async def _driver_note(db: AsyncSession, group_id: uuid.UUID) -> str | None:
    """Say so when the group has servers these rules do not describe."""
    drivers = set(
        (await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group_id))).scalars()
    )
    others = sorted(drivers - {"bind9"})
    if not others:
        return None
    if "bind9" in drivers:
        return (
            f"This group also has {', '.join(others)} server(s). The simulation follows BIND9; "
            "those servers may answer differently."
        )
    return (
        f"This group's servers run {', '.join(others)}, not BIND9. The simulation follows "
        "BIND9's rules and reads only the records held here: views, access lists and "
        "blocking lists may not apply there, and what the provider or server really answers "
        "is not known."
    )


# ── driver ───────────────────────────────────────────────────────────────────


async def simulate_query(
    db: AsyncSession,
    *,
    group_id: uuid.UUID | None,
    client_ip: str,
    qname: str,
    qtype: str = "A",
    tsig_key: str | None = None,
    destination_ip: str | None = None,
    allow_zone: Any = None,
) -> Simulation:
    """Simulate one query. ``allow_zone(zone_id) -> bool`` narrows a
    resource-scoped caller: a zone it may not see is reported as not found."""
    try:
        ip = ipaddress.ip_address(client_ip.strip())
    except ValueError as exc:
        raise SimulationError(f"client_ip {client_ip!r} is not an IP address") from exc
    dest: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    if destination_ip:
        try:
            dest = ipaddress.ip_address(destination_ip.strip())
        except ValueError as exc:
            raise SimulationError(
                f"destination_ip {destination_ip!r} is not an IP address"
            ) from exc
    q = _norm_name(qname)
    if not q or any(not label for label in q.split(".")) or any(c.isspace() for c in q):
        raise SimulationError(f"{qname!r} is not a DNS name")
    qtype = qtype.upper()

    if group_id is None:
        groups = (await db.execute(select(DNSServerGroup).limit(2))).scalars().all()
        if len(groups) != 1:
            raise SimulationError("group_id is required when there is more than one server group")
        group = groups[0]
    else:
        group = await db.get(DNSServerGroup, group_id)
        if group is None:
            raise SimulationError(f"server group {group_id} not found")

    acl_rows = (
        (
            await db.execute(
                select(DNSAcl)
                .where(DNSAcl.group_id == group.id)
                .options(selectinload(DNSAcl.entries))
            )
        )
        .scalars()
        .all()
    )
    acls = {
        a.name: [
            (e.value, bool(e.negate)) for e in sorted(a.entries, key=lambda e: (e.order, e.value))
        ]
        for a in acl_rows
    }
    ctx = _Ctx(ip=ip, key=tsig_key, acls=acls)
    if tsig_key:
        known = {
            _key_norm(n)
            for n in (
                await db.execute(select(DNSTSIGKey.name).where(DNSTSIGKey.group_id == group.id))
            ).scalars()
        }
        if _key_norm(tsig_key) not in known:
            ctx.note(
                f"TSIG key `{tsig_key}` is not defined on this group; it is still tried "
                "against `key` elements by name."
            )

    opts = (
        await db.execute(select(DNSServerOptions).where(DNSServerOptions.group_id == group.id))
    ).scalar_one_or_none()
    view_rows = (
        (await db.execute(select(DNSView).where(DNSView.group_id == group.id))).scalars().all()
    )
    geo = await build_geo_steering(db, group.id)
    descs = build_view_descriptors(sorted(view_rows, key=lambda v: (v.order, v.name)), geo)

    steps: list[Step] = []
    trace: list[ViewTrace] = []
    if driver_note := await _driver_note(db, group.id):
        ctx.note(driver_note)

    def done(
        *,
        view: str | None,
        disposition: str,
        rcode: str,
        answers: list[str] | None = None,
        zone: str | None = None,
        rpz: RpzRule | None = None,
    ) -> Simulation:
        return Simulation(
            group_id=group.id,
            group_name=group.name,
            client_ip=str(ip),
            tsig_key=tsig_key,
            qname=q,
            qtype=qtype,
            view=view,
            disposition=disposition,
            rcode=rcode,
            answers=answers or [],
            zone=zone,
            rpz=rpz,
            steps=steps,
            view_trace=trace,
            notes=ctx.notes,
        )

    # 0. blackhole: BIND drops a matching client before any other ACL is read.
    blackhole = [str(x) for x in (opts.blackhole or [])] if opts is not None else []
    if blackhole:
        res, why = _match_list(blackhole, ctx)
        if res is True:
            steps.append(
                Step(
                    stage="blackhole",
                    outcome="dropped",
                    reason=f"blackhole {_fmt_list(blackhole)} matched {why}: the server sends "
                    "no response at all",
                )
            )
            return done(view=None, disposition="dropped", rcode=NO_RESPONSE)

    # 1. view
    chosen: dict[str, Any] | None = None
    if not descs:
        steps.append(
            Step(
                stage="view",
                outcome="none",
                reason="the group has no views: one flat view serves every client",
            )
        )
    else:
        for vd in descs:
            if chosen is not None:
                trace.append(
                    ViewTrace(
                        view=vd["name"],
                        matched=False,
                        reason="not reached (an earlier view matched)",
                    )
                )
                continue
            mc = [str(x) for x in (vd["match_clients"] or ["any"])]
            res, why = _match_list(mc, ctx)
            if res is not True:
                msg = (
                    f"match-clients {_fmt_list(mc)}: excluded by {why}"
                    if res is False
                    else f"match-clients {_fmt_list(mc)}: no element matches {ip}"
                    + (f" / key {tsig_key}" if tsig_key else "")
                )
                trace.append(ViewTrace(view=vd["name"], matched=False, reason=msg))
                continue
            md = [str(x) for x in (vd["match_destinations"] or [])]
            if md:
                if dest is None:
                    ctx.note(
                        f"View `{vd['name']}` has match-destinations; pass destination_ip to "
                        "evaluate them (assumed to match)."
                    )
                else:
                    dctx = _Ctx(ip=dest, key=tsig_key, acls=acls, notes=ctx.notes)
                    dres, dwhy = _match_list(md, dctx)
                    if dres is not True:
                        trace.append(
                            ViewTrace(
                                view=vd["name"],
                                matched=False,
                                reason=f"match-clients matched ({why}) but match-destinations "
                                f"{_fmt_list(md)} does not match {dest}",
                            )
                        )
                        continue
            chosen = vd
            trace.append(
                ViewTrace(view=vd["name"], matched=True, reason=f"match-clients matched {why}")
            )
        if chosen is None:
            steps.append(
                Step(
                    stage="view",
                    outcome="no match",
                    reason=f"no view's match-clients admits {ip}: BIND answers REFUSED",
                )
            )
            return done(view=None, disposition="refused", rcode="REFUSED")
        steps.append(
            Step(
                stage="view",
                outcome=chosen["name"],
                reason=trace[[t.matched for t in trace].index(True)].reason,
            )
        )

    view_name = chosen["name"] if chosen else None

    # 2. the zone that holds the name, among those the view renders
    async def find_zone(name: str) -> tuple[DNSZone | None, list[DNSRecord], str | None]:
        """(zone, its records as this view serves them, a zone of that name that
        only another view holds)."""
        other: str | None = None
        cands = [name, *_ancestors(name)]
        zrows = (
            (
                await db.execute(
                    select(DNSZone).where(
                        DNSZone.group_id == group.id,
                        DNSZone.name.in_([c + "." for c in cands] + cands),
                    )
                )
            )
            .scalars()
            .all()
        )
        by_name: dict[str, list[DNSZone]] = {}
        for z in zrows:
            by_name.setdefault(_norm_name(z.name), []).append(z)
        for cand in cands:
            for z in by_name.get(cand, []):
                if allow_zone is not None and not allow_zone(z.id):
                    continue
                if why_not := _not_served(z):
                    ctx.note(f"Zone {z.name} is not served: {why_not}.")
                    continue
                recs_all = list(
                    (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == z.id)))
                    .scalars()
                    .all()
                )
                if chosen is None:
                    return z, recs_all, other
                pids = [r.view_id for r in recs_all if places_zone(r)]
                if chosen not in views_rendering_zone(descs, z.view_id, pids):
                    other = other or z.name
                    continue
                return z, records_for_view(recs_all, chosen, geo), other
        return None, [], other

    zone, zone_records, other_view_zone = await find_zone(q)

    def admits(z: DNSZone) -> bool:
        """Whether allow-query (zone, then view, then options) admits the client
        to ``z``."""
        lst = (
            z.allow_query
            or (chosen.get("allow_query") if chosen is not None else None)
            or (opts.allow_query if opts is not None else None)
        )
        return not lst or _match_list([str(x) for x in lst], ctx)[0] is True

    if zone is None:
        steps.append(
            Step(
                stage="zone",
                outcome="none",
                reason=(
                    f"{other_view_zone} exists, but only in another view; this view holds no zone for {q}"
                    if other_view_zone
                    else f"no zone of this group holds {q}"
                ),
            )
        )
    else:
        steps.append(
            Step(
                stage="zone",
                outcome=zone.name,
                reason=f"longest-suffix zone for {q} among those {view_name or 'the group'} serves ({zone.zone_type})",
            )
        )

    # 3. allow-query: zone, then view, then the group's options. It guards the
    # zones the server holds only: a name no zone holds is governed by the
    # recursion / cache ACLs below, so a client outside a view's allow-query is
    # still resolved, or rewritten by response policy, for it (verified on 9.20).
    aq: list[str] | None = None
    aq_from = ""
    if zone is None:
        pass
    elif zone.allow_query:
        aq, aq_from = [str(x) for x in zone.allow_query], f"zone {zone.name}"
    elif chosen is not None and chosen.get("allow_query"):
        aq, aq_from = [str(x) for x in chosen["allow_query"]], f"view {view_name}"
    elif opts is not None and opts.allow_query:
        aq, aq_from = [str(x) for x in opts.allow_query], "the server options"
    if aq is not None:
        res, why = _match_list(aq, ctx)
        if res is not True:
            steps.append(
                Step(
                    stage="allow_query",
                    outcome="denied",
                    reason=f"allow-query {_fmt_list(aq)} from {aq_from} does not admit {ip}: REFUSED",
                )
            )
            return done(
                view=view_name,
                disposition="refused",
                rcode="REFUSED",
                zone=zone.name if zone else None,
            )
        steps.append(
            Step(
                stage="allow_query",
                outcome="allowed",
                reason=f"allow-query from {aq_from} matched {why}",
            )
        )

    # Recursion: the view's ``recursion``, the options' allow-recursion and the
    # cache ACL (the view's or the options' allow-query-cache, which defaults to
    # allow-recursion). It decides what a name no zone holds gets (resolved,
    # REFUSED, or a referral to the root hints), AND whether response policy
    # applies at all: BIND applies RPZ only to queries it would recurse for, so
    # in a view with ``recursion no`` (or for a client outside allow-recursion
    # or allow-query-cache) a blocked name that a local zone holds is answered
    # from the zone, unrewritten. Verified against named 9.20 for #4726.
    # The effective flag is the bundle builder's own (the group's Recursive flag
    # AND the options' flag); a view's own flag can only tighten it further.
    options_recursion = effective_recursion(opts, group)
    recursion_on = (
        bool(chosen["recursion"]) and options_recursion if chosen is not None else options_recursion
    )
    rec_ok, cache_ok, rec_why = True, True, ""
    if not recursion_on:
        rec_ok, cache_ok = False, False
        rec_why = (
            "recursion is off in this view"
            if chosen is not None and options_recursion
            else "recursion is off"
        )
    else:
        allow_rec = (
            list(DEFAULT_ALLOW_RECURSION)
            if opts is None or opts.allow_recursion is None
            else [str(x) for x in opts.allow_recursion]
        )
        rres, _why = _match_list(allow_rec, ctx) if allow_rec else (False, "")
        rec_ok = rres is True
        explicit_cache = (
            [str(x) for x in chosen["allow_query_cache"]]
            if chosen is not None and chosen.get("allow_query_cache")
            else None
        )
        if explicit_cache is None and opts is not None and opts.allow_query_cache:
            if tuple(opts.allow_query_cache) != DEFAULT_ALLOW_QUERY_CACHE:
                explicit_cache = [str(x) for x in opts.allow_query_cache]
        if explicit_cache is None:
            cache_ok = rec_ok
            if not rec_ok:
                rec_why = f"allow-recursion {_fmt_list(allow_rec)} does not admit {ip}"
        else:
            cres, _cwhy = _match_list(explicit_cache, ctx)
            cache_ok = cres is True
            if not cache_ok and any(
                c.lower().lstrip("!") in ("localnets", "localhost") for c in explicit_cache
            ):
                cache_ok = True
                ctx.note(
                    f"allow-query-cache {_fmt_list(explicit_cache)} names `localnets`, which "
                    "cannot be evaluated here; the client is assumed to be on a local network."
                )
            if not cache_ok:
                rec_why = f"allow-query-cache {_fmt_list(explicit_cache)} does not admit {ip}"
            elif not rec_ok:
                rec_why = f"allow-recursion {_fmt_list(allow_rec)} does not admit {ip}"
    rpz_on = rec_ok and cache_ok

    # 4. response policy
    if chosen is None or chosen.get("id") is None:
        lists = await effective_lists_for_group(db, group.id)
    else:
        lists = await effective_lists_for_view(db, chosen["id"])
    # The zone options of the merged policy zone, as the bundle ships them.
    rpz_options = rpz_zone_options(lists)
    rpz_ttl = min(
        _RPZ_ZONE_TTL, int(rpz_options.get("max_policy_ttl", _RPZ_DEFAULT_MAX_POLICY_TTL))
    )
    # ``recursive-only no`` also rewrites queries the server would not recurse
    # for. A name it may not even look up (no zone, no cache) is still REFUSED.
    rpz_applies = rpz_on or (
        rpz_options.get("recursive_only") is False and (zone is not None or cache_ok)
    )
    hit: _RpzHit | None = None
    if not rpz_applies:
        steps.append(
            Step(
                stage="rpz",
                outcome="not applied",
                reason=f"response policy applies only to queries the server would recurse for, and {rec_why}",
            )
        )
    else:
        hit = await _rpz_lookup(db, lists or [], q)
        if hit is None:
            steps.append(
                Step(
                    stage="rpz",
                    outcome="no rule",
                    reason="no blocking-list rule covers this name in this view",
                )
            )
        elif hit.passthru:
            steps.append(
                Step(
                    stage="rpz",
                    outcome="passthru",
                    reason=f"exception {hit.rule.exception} (list {hit.rule.list_name or '?'}) lets the name through"
                    + (
                        f"; it overrides {', '.join(hit.rule.overridden)}"
                        if hit.rule.overridden
                        else ""
                    ),
                )
            )
        else:
            r = hit.rule
            if hit.drop:
                what = "nothing (the query is dropped)"
            elif hit.nxdomain:
                what = "NXDOMAIN"
            elif hit.rdatas:
                what = ", ".join(f"{t} {v}" for t, v in hit.rdatas)
            else:
                what = "NODATA"
            if ede := rpz_options.get("ede"):
                if ede != "none" and not hit.drop:
                    what += f", with Extended DNS Error '{ede}'"
            steps.append(
                Step(
                    stage="rpz",
                    outcome=r.action,
                    reason=f"list {r.list_name}, rule {r.rule}: answers {what}",
                )
            )
            if hit.nxdomain or hit.drop:
                return done(
                    view=view_name,
                    disposition="rpz",
                    rcode=NO_RESPONSE if hit.drop else "NXDOMAIN",
                    zone=zone.name if zone else None,
                    rpz=r,
                )
            ans: list[str] = []
            follow: str | None = None
            for rtype, val in hit.rdatas:
                if rtype == "CNAME":
                    ans.append(f"{q}. {rpz_ttl} IN CNAME {val}")
                    follow = val.rstrip(".").lower()
                elif rtype == qtype:
                    ans.append(f"{q}. {rpz_ttl} IN {rtype} {val}")
            if follow is not None and qtype != "CNAME":
                # BIND resolves the rewrite's CNAME target in the same view: a
                # name a local zone holds is answered from it.
                chased = await _chase(follow, qtype, find_zone, admits)
                ans += chased.answers
                note = chased.reason
                rcode = chased.rcode
            else:
                note, rcode = "", "NOERROR"
            steps.append(
                Step(
                    stage="answer",
                    outcome="rewritten",
                    reason=(
                        "the rewrite replaces the real answer" + (f"; {note}" if note else "")
                        if ans
                        else f"the rewrite holds no {qtype} data: NODATA"
                    ),
                )
            )
            return done(
                view=view_name,
                disposition="rpz",
                rcode=rcode,
                answers=ans,
                zone=zone.name if zone else None,
                rpz=r,
            )

    # 5. answer
    rpz_rule = hit.rule if hit is not None else None
    if zone is None:
        if not cache_ok:
            steps.append(
                Step(
                    stage="answer",
                    outcome="refused",
                    reason=f"no local zone and {rec_why}: REFUSED",
                )
            )
            return done(view=view_name, disposition="refused", rcode="REFUSED", rpz=rpz_rule)
        if not rec_ok:
            steps.append(
                Step(
                    stage="answer",
                    outcome="referral",
                    reason=f"no local zone and {rec_why}: the server may read its cache but "
                    "does not recurse, so it answers with a referral to the root hints",
                )
            )
            return done(view=view_name, disposition="delegation", rcode="NOERROR", rpz=rpz_rule)
        fwd = list((chosen or {}).get("forwarders") or []) or list(
            opts.forwarders or [] if opts else []
        )
        steps.append(
            Step(
                stage="answer",
                outcome="recursion",
                reason=(
                    f"no local zone: resolved by recursion via forwarders {', '.join(map(str, fwd))}"
                    if fwd
                    else "no local zone: resolved by recursion from the root"
                ),
            )
        )
        ctx.note("The answer depends on the live internet / upstream; nothing is computed for it.")
        return done(view=view_name, disposition="recursion", rcode="NOERROR", rpz=rpz_rule)

    if zone.zone_type in _HELD_ELSEWHERE:
        primaries = ", ".join(str(m) for m in zone.masters)
        steps.append(
            Step(
                stage="answer",
                outcome="unknown",
                reason=f"{zone.name} is a {zone.zone_type} zone: its data comes from "
                f"{primaries} and is not held here",
            )
        )
        ctx.note("Use a live query to see what the server holds for this zone.")
        return done(
            view=view_name, disposition="unknown", rcode=UNKNOWN, zone=zone.name, rpz=rpz_rule
        )

    if zone.zone_type == "forward":
        # Forwarding is recursion: a client that may not recurse is refused.
        if not rec_ok:
            steps.append(
                Step(
                    stage="answer",
                    outcome="refused",
                    reason=f"{zone.name} is a forward zone and {rec_why}: REFUSED",
                )
            )
            return done(
                view=view_name,
                disposition="refused",
                rcode="REFUSED",
                zone=zone.name,
                rpz=rpz_rule,
            )
        fwd = [str(f) for f in (zone.forwarders or [])]
        steps.append(
            Step(
                stage="answer",
                outcome="forward",
                reason=f"{zone.name} is a forward zone: queries go to {', '.join(fwd) or 'its forwarders'}",
            )
        )
        return done(
            view=view_name, disposition="forward", rcode="NOERROR", zone=zone.name, rpz=rpz_rule
        )

    za = _answer_in_zone(zone.name, zone.ttl, zone_records, q, qtype, zone.primary_ns)
    answers = za.answers
    reason = za.reason
    disposition, rcode = za.disposition, za.rcode
    if za.disposition == "delegation" and rpz_on:
        # With recursion available named follows the referral itself instead of
        # handing it back: the answer is whatever the child servers say.
        disposition, rcode, answers = "recursion", "NOERROR", []
        reason = (
            f"{za.cut} is delegated to its own name servers; recursion is available, so the "
            "server follows the delegation itself and the answer depends on those servers"
        )
        ctx.note("The answer depends on the delegated child servers; nothing is computed for it.")
    elif za.follow is not None and not rpz_on:
        # A client that may not recurse (view recursion off, or outside
        # allow-recursion): a freshly started named answers with the CNAME alone
        # (aa, EDE 20) and does not look into the view's other zones. It only
        # sometimes adds the target, once it has done response-policy work, so
        # the simulator models the fresh-server answer and says so (#4726).
        reason = f"{reason}; {rec_why}, so the server returns the CNAME alone"
        ctx.note(
            f"The CNAME target {za.follow} is not chased because this client may not recurse. "
            "named may also include the target once it has done response-policy work, so the "
            "answer can vary."
        )
    elif za.follow is not None:
        # A client that may recurse: named follows the CNAME into any zone this
        # view serves; a target in no zone of the view is resolved by recursion.
        chased = await _chase(za.follow, qtype, find_zone, admits)
        answers = answers + chased.answers
        rcode = chased.rcode
        reason = f"{reason}; {chased.reason}" if chased.reason else reason
        if chased.unresolved:
            ctx.note(
                f"The answer for the CNAME target {za.follow} is not computed ({chased.reason}); "
                "the server looks it up and the answer also holds that data."
            )
    steps.append(Step(stage="answer", outcome=rcode, reason=reason))
    return done(
        view=view_name,
        disposition=disposition,
        rcode=rcode,
        answers=answers,
        zone=zone.name,
        rpz=rpz_rule,
    )


@dataclass
class _Chased:
    answers: list[str]
    rcode: str
    reason: str
    unresolved: bool = False


async def _chase(name: str, qtype: str, find_zone: Any, admits: Any) -> _Chased:
    """Follow a CNAME that left its zone into another zone of the same view
    (BIND chases it authoritatively), up to the hop limit."""
    answers: list[str] = []
    for _ in range(_MAX_CNAME_HOPS):
        zone, recs, _other = await find_zone(name)
        if zone is None:
            return _Chased(
                answers,
                "NOERROR",
                f"{name} is outside every zone this view serves",
                unresolved=True,
            )
        if not admits(zone):
            return _Chased(
                answers,
                "NOERROR",
                f"{zone.name} (holding {name}) does not admit the client by allow-query, "
                "so the chain is not followed",
            )
        if zone.zone_type == "forward" or zone.zone_type in _HELD_ELSEWHERE:
            return _Chased(
                answers, "NOERROR", f"{name} falls in {zone.zone_type} zone {zone.name}", True
            )
        za = _answer_in_zone(zone.name, zone.ttl, recs, name, qtype, zone.primary_ns)
        answers += za.answers
        if za.follow is None:
            return _Chased(answers, za.rcode, f"then {za.reason}")
        name = za.follow
    return _Chased(answers, "SERVFAIL", "CNAME chain longer than 8 hops")
