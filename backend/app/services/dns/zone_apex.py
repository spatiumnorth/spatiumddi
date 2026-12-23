"""The SOA and apex NS a primary zone actually serves (#3518).

The agent-managed BIND9 driver builds a zone file's opening lines from the
zone's settings, not from stored records (``_zone_apex`` in
``agent/dns/spatium_dns_agent/drivers/bind9.py``, #1153): the zone's own apex NS
records when it has any, else ``primary_ns`` when that can resolve, else the
placeholder ``ns1.<zone>`` glued to 127.0.0.1. This module is the control
plane's one copy of that rule, so the records list, the ingest mirror and the
copilot cannot disagree with what is served. The agent image cannot import
``app``, so the rule is duplicated there; ``tests/test_zone_apex_parity_3518.py``
feeds both the same zones and ``tests/test_zone_apex_bundle_parity_3518.py``
runs the agent's copy on a real config bundle; both fail when they drift.
Keep the two in step.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import MAX_NAME_LEN, admin_email_error, primary_ns_error
from app.models.dns import DNSRecord, DNSServer, DNSView, DNSZone
from app.services.dns.pool_geo import (
    build_geo_steering,
    build_view_descriptors,
    places_zone_clause,
    records_for_view,
    views_rendering_zone,
)

ApexSource = Literal["declared", "primary_ns", "placeholder"]
PlaceholderReason = Literal["primary_ns_has_no_address", "no_primary_ns"]

PLACEHOLDER_NS_LABEL = "ns1"
PLACEHOLDER_NS_ADDRESS = "127.0.0.1"
_PLACEHOLDER_RNAME_LABEL = "admin"
# A zone whose own name holds a label that is not a host name (``_msdcs.…``)
# cannot hold a name BIND's check-names accepts, so its placeholder lives
# outside it (#3003).
_PLACEHOLDER_OUTSIDE = "invalid."
_PLACEHOLDER_OUTSIDE_RNAME = "invalid."

_ZONEFILE_UNSAFE_RE = re.compile(r'[\s;$()"@\\]|[\x00-\x1f\x7f-\x9f]')
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


@dataclass(frozen=True)
class ServedApex:
    soa_mname: str
    soa_rname: str
    # The NS set the zone serves at its apex, absolute names.
    ns: tuple[str, ...]
    source: ApexSource
    # The agent writes ``ns1 IN A 127.0.0.1`` beside the placeholder NS.
    placeholder_glue: bool
    # The agent's ``unaddressed_primary_ns`` note: a Primary NS inside the zone
    # with no A/AAAA record, passed over for the placeholder (#3670).
    unaddressed_primary_ns: str | None = None
    # The agent's ``unaddressed_ns`` note: declared apex NS inside the zone, other
    # than the placeholder, that BIND finds no address for in it
    # (:func:`ns_target_has_address`), so it will not load the zone.
    unaddressed_ns: tuple[str, ...] = ()

    @property
    def placeholder_reason(self) -> PlaceholderReason | None:
        """Why the placeholder NS is served, None when it is not."""
        if self.source != "placeholder":
            return None
        return "primary_ns_has_no_address" if self.unaddressed_primary_ns else "no_primary_ns"


def _absolute_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip()
    if (
        not name
        or name == "."
        or not name.isascii()
        or name.startswith(".")
        or ".." in name
        or _ZONEFILE_UNSAFE_RE.search(name)
    ):
        return None
    return name if name.endswith(".") else name + "."


def _is_host_name(absolute: str) -> bool:
    return primary_ns_error(absolute) is None


def _is_mailbox_name(absolute: str) -> bool:
    return admin_email_error(absolute) is None


def _zone_file_name(value: str, origin: str) -> str:
    v = (value or "").strip()
    if v in ("", "@"):
        return origin
    return v if v.endswith(".") else f"{v}.{origin}"


def _inside(name: str, origin: str) -> bool:
    n, o = name.lower(), origin.lower()
    return n == o or n.endswith("." + o)


def _labels_are_host_names(origin: str) -> bool:
    body = origin.removesuffix(".")
    return not body or all(_HOST_LABEL_RE.match(label) for label in body.split("."))


def ns_target_has_address(target: str, origin: str, owners: dict[str, set[str]]) -> bool:
    """True when BIND accepts ``target``, a name inside zone ``origin``, as a
    name server at the zone's apex (#6242).

    ``owners`` maps each lowercase absolute owner name of the zone to the types
    it holds. This is the check named makes when it loads a zone and before it
    takes an update (BIND 9.20), where ``check-integrity no`` does not turn it
    off: a name below a DNAME is refused; a name at or below a delegation is
    accepted (the address is the child's business); a CNAME is refused; a name
    that exists must hold an A or AAAA itself; one that does not takes the
    wildcard of its closest existing ancestor. The agent's copy is
    ``_ns_target_has_address`` in ``drivers/bind9.py``.
    """
    target, origin = target.lower(), origin.lower()
    labels = target.removesuffix("." + origin).split(".") if target != origin else []
    # The ancestors of ``target`` inside the zone, the apex first.
    ancestors = [".".join([*labels[i:], origin]) for i in range(len(labels), 0, -1)]
    for name in ancestors:
        types = owners.get(name, set())
        if "NS" in types and name != origin:
            return True
        if "DNAME" in types:
            return False
    types = owners.get(target, set())
    if target != origin and "NS" in types:
        return True

    def _exists(name: str) -> bool:
        return name in owners or any(o.endswith("." + name) for o in owners)

    if not _exists(target):
        closest = next((n for n in reversed(ancestors) if _exists(n)), origin)
        types = owners.get(f"*.{closest}", set())
    return "CNAME" not in types and bool(types & {"A", "AAAA"})


def compute_served_apex(
    zone_name: str,
    primary_ns: str | None,
    admin_email: str | None,
    records: Iterable[tuple[str, str, str]],
) -> ServedApex:
    """What the BIND9 agent renders at the apex of primary zone ``zone_name``.

    ``records`` are ``(name, record_type, value)`` for every record that
    reaches the agent's bundle (name as stored: relative, ``@`` for the apex).
    Mirrors ``_zone_apex``; see its docstring for the order of the NS rules.
    """
    raw = str(zone_name or "")
    origin = raw if raw.endswith(".") else raw + "."

    addressed: set[str] = set()
    declared_ns: list[str] = []
    owners: dict[str, set[str]] = {}
    for name, rtype_raw, value in records:
        rtype = str(rtype_raw or "").upper()
        owner = _zone_file_name(str(name or ""), origin)
        owners.setdefault(owner.lower(), set()).add(rtype)
        if rtype in ("A", "AAAA"):
            addressed.add(owner.lower())
        elif rtype == "NS" and owner.lower() == origin.lower():
            declared_ns.append(_zone_file_name(str(value or ""), origin))

    primary = _absolute_name(primary_ns)
    if primary is not None and not _is_host_name(primary):
        primary = None
    admin = _absolute_name(admin_email)
    if admin is not None and not _is_mailbox_name(admin):
        admin = None

    if _labels_are_host_names(origin):
        placeholder = f"{PLACEHOLDER_NS_LABEL}.{origin}"
        rname_fallback = f"{_PLACEHOLDER_RNAME_LABEL}.{origin}"
    else:
        placeholder = _PLACEHOLDER_OUTSIDE
        rname_fallback = _PLACEHOLDER_OUTSIDE_RNAME

    source: ApexSource
    unaddressed_primary: str | None = None
    if declared_ns:
        source = "declared"
        ns_set = declared_ns
    elif primary is not None and (not _inside(primary, origin) or primary.lower() in addressed):
        source = "primary_ns"
        ns_set = [primary]
    else:
        source = "placeholder"
        ns_set = [placeholder]
        if primary is not None:
            unaddressed_primary = primary

    placeholder_glue = (
        _inside(placeholder, origin)
        and placeholder.lower() in {n.lower() for n in ns_set}
        and placeholder.lower() not in addressed
    )
    unaddressed_ns = tuple(
        n
        for n in declared_ns
        if _inside(n, origin)
        and n.lower() != placeholder.lower()
        and not ns_target_has_address(n, origin, owners)
    )
    mname = primary or (declared_ns[0] if declared_ns else placeholder)
    rname = admin or rname_fallback
    return ServedApex(
        mname,
        rname,
        tuple(ns_set),
        source,
        placeholder_glue,
        unaddressed_primary,
        unaddressed_ns,
    )


def apex_name_length_error(
    zone_name: str,
    primary_ns: str | None,
    admin_email: str | None,
    records: Iterable[tuple[str, str, str]] = (),
) -> str | None:
    """Why primary zone ``zone_name`` cannot be served with the apex names it
    would get, or None (#3672).

    A zone name may be 253 characters, but with no Primary NS its SOA names
    the placeholder ``ns1.<zone>``, and with no Admin Email the mailbox
    ``admin.<zone>``: four and six characters more. Past 253 those are not DNS
    names at all, so BIND refuses the zone and it is never served. The names
    an operator types are held to 253 by their own validators; this catches
    the ones the zone is given in their absence. ``records`` are the zone's
    as for :func:`compute_served_apex`: an apex NS record replaces the
    placeholder name server.
    """
    apex = compute_served_apex(zone_name, primary_ns, admin_email, records)
    zone = str(zone_name or "").rstrip(".")
    unset: list[str] = []
    served_as: list[str] = []
    room = MAX_NAME_LEN
    for served, field, what in (
        (apex.soa_mname, "Primary NS (primary_ns)", "name server"),
        (apex.soa_rname, "Admin Email (admin_email)", "mailbox"),
    ):
        body = served.rstrip(".")
        if len(body) <= MAX_NAME_LEN:
            continue
        label = body[: -len(zone) - 1] if zone else body
        unset.append(field)
        served_as.append(f"the {what} '{label}.<zone name>' ({len(body)} characters)")
        room = min(room, MAX_NAME_LEN - len(label) - 1)
    if not unset:
        return None
    return (
        f"zone name is {len(zone)} characters, so with no {' and no '.join(unset)} "
        f"set the zone would be served with {' and '.join(served_as)}, over the "
        f"{MAX_NAME_LEN}-character limit of a DNS name, and the DNS server would "
        f"refuse the zone. Set the {' and the '.join(unset)}, or shorten the zone "
        f"name to at most {room} characters"
    )


@dataclass(frozen=True)
class ZoneApexView:
    """A primary zone's :class:`ServedApex` plus whether the BIND9 rule is the
    one its group's driver follows.

    Under split-horizon the agent renders the apex once per view, from that
    view's records, so a zone whose apex NS is declared in one view only is
    served the placeholder in the others. ``by_view`` then lists every view's
    apex in render order, and ``apex`` is the worst of them (the loopback glue
    first, then any placeholder), so a summary never hides it. ``by_view`` is
    empty when every view serves the same apex, or the group has no views.
    """

    apex: ServedApex
    driver_applies: bool
    by_view: tuple[tuple[str, ServedApex], ...] = ()


def _address_candidates(zone: DNSZone) -> set[str]:
    """Lowercased stored owner spellings whose A/AAAA can change ``zone``'s
    apex: the placeholder and an in-zone Primary NS, each relative or
    absolute. A superset is harmless: other owners never decide the apex."""
    raw = str(zone.name or "")
    origin = raw if raw.endswith(".") else raw + "."
    targets = {f"{PLACEHOLDER_NS_LABEL}.{origin}".lower()}
    if (primary := _absolute_name(zone.primary_ns)) is not None:
        targets.add(primary.lower())
    out: set[str] = set()
    for t in targets:
        if not _inside(t, origin):
            continue
        out.add(t)
        if t == origin.lower():
            out.update({"@", ""})
        else:
            out.add(t[: -(len(origin) + 1)])
    return out


def stored_spellings(name: str, origin: str) -> set[str]:
    """The lowercase ways owner ``name`` of zone ``origin`` may be stored in
    ``DNSRecord.name``: relative or absolute."""
    name, origin = name.lower(), origin.lower()
    if name == origin:
        return {name, "@", ""}
    return {name, name[: -(len(origin) + 1)]}


def _ns_target_names(origin: str, target: str) -> tuple[set[str], set[str]]:
    """What :func:`ns_target_has_address` reads for ``target``, as stored owner
    names: the rows to match exactly (the name itself, its ancestors for a
    delegation or a DNAME, their wildcards), and the names whose subdomains
    matter (one of them makes a name exist that holds nothing itself)."""
    exact: set[str] = set()
    below: set[str] = set()
    name = target
    while True:
        exact |= stored_spellings(name, origin)
        if _inside(f"*.{name}", origin):
            exact |= stored_spellings(f"*.{name}", origin)
        if name == origin:
            return exact, below
        below.add(name)
        below.add(name[: -(len(origin) + 1)])
        name = name.split(".", 1)[1]


def _ns_targets(zone: DNSZone, rows: list[Any]) -> list[str]:
    """The declared apex NS of ``zone`` that lie inside it, lowercase absolute."""
    origin = _fqdn(zone).lower()
    apex = stored_spellings(origin, origin)
    targets = (
        _zone_file_name(r.value, origin).lower()
        for r in rows
        if r.record_type.upper() == "NS" and r.name.lower() in apex
    )
    return list(dict.fromkeys(t for t in targets if _inside(t, origin)))


def _fqdn(zone: DNSZone) -> str:
    raw = str(zone.name or "")
    return raw if raw.endswith(".") else raw + "."


def _worst(apexes: list[ServedApex]) -> ServedApex:
    for a in apexes:
        if a.placeholder_glue:
            return a
    for a in apexes:
        if a.source == "placeholder":
            return a
    return apexes[0]


async def served_apex_for_zones(
    db: AsyncSession, zones: Iterable[DNSZone]
) -> dict[uuid.UUID, ZoneApexView]:
    """:class:`ZoneApexView` for each primary zone of ``zones``. Other zone
    types are absent from the result: a secondary, stub or forward zone has
    no apex of ours.

    The inputs are the ones the agent's bundle carries (``agent_config``):
    every live record, ingest mirrors included (#2850), in the bundle's order,
    split per view by the bundle's own ``views_rendering_zone`` /
    ``records_for_view``. Only the rows that can decide an apex are read
    (the NS rows, the A/AAAA of the placeholder and the Primary NS, and the
    rows around each declared apex NS inside the zone), so a zone's size does
    not set the cost of a records-list page.
    """
    primaries = [z for z in zones if z.zone_type == "primary"]
    if not primaries:
        return {}
    by_zone: dict[uuid.UUID, list[Any]] = {z.id: [] for z in primaries}
    addr_names: set[str] = set()
    for z in primaries:
        addr_names |= _address_candidates(z)
    rtype = func.upper(DNSRecord.record_type)
    columns = (
        DNSRecord.zone_id,
        DNSRecord.name,
        DNSRecord.record_type,
        DNSRecord.value,
        DNSRecord.view_id,
        DNSRecord.pool_member_id,
    )
    rows = await db.execute(
        select(*columns).where(
            DNSRecord.zone_id.in_(list(by_zone)),
            DNSRecord.deleted_at.is_(None),
            or_(
                rtype == "NS",
                and_(rtype.in_(("A", "AAAA")), func.lower(DNSRecord.name).in_(addr_names)),
            ),
        )
        # The bundle's record order (``_records_query``): the first declared
        # NS is the SOA MNAME when no Primary NS is set.
        .order_by(DNSRecord.zone_id, DNSRecord.name, DNSRecord.record_type, DNSRecord.value)
    )
    for row in rows.all():
        by_zone[row.zone_id].append(row)
    # What decides whether BIND takes the declared apex NS (#6242), read once
    # their values are known. First by exact name, through the index; the names
    # below, which take a scan of the zone, only for a name server that shows
    # no address of its own.
    targets = {z.id: _ns_targets(z, by_zone[z.id]) for z in primaries}
    seen = {
        (r.zone_id, r.name, r.record_type, r.value, r.view_id)
        for recs in by_zone.values()
        for r in recs
    }

    async def _read_more(wanted: list[Any]) -> None:
        if not wanted:
            return
        extra = await db.execute(
            select(*columns).where(DNSRecord.deleted_at.is_(None), rtype != "NS", or_(*wanted))
        )
        for row in extra.all():
            key = (row.zone_id, row.name, row.record_type, row.value, row.view_id)
            if key not in seen:
                seen.add(key)
                by_zone[row.zone_id].append(row)

    lowered = func.lower(DNSRecord.name)
    wanted: list[Any] = []
    for z in primaries:
        exact: set[str] = set()
        for target in targets[z.id]:
            exact |= _ns_target_names(_fqdn(z).lower(), target)[0]
        if exact:
            wanted.append(and_(DNSRecord.zone_id == z.id, lowered.in_(exact)))
    await _read_more(wanted)
    wanted = []
    for z in primaries:
        origin = _fqdn(z).lower()
        # A view may leave a row out, so only a shared row settles it.
        addressed = {
            _zone_file_name(r.name, origin).lower()
            for r in by_zone[z.id]
            if r.record_type.upper() in ("A", "AAAA")
            and r.view_id is None
            and r.pool_member_id is None
        }
        below: set[str] = set()
        for target in targets[z.id]:
            if target not in addressed:
                below |= _ns_target_names(origin, target)[1]
        if below:
            ends = [lowered.endswith("." + n, autoescape=True) for n in sorted(below)]
            wanted.append(and_(DNSRecord.zone_id == z.id, or_(*ends)))
    await _read_more(wanted)

    group_ids = {z.group_id for z in primaries}
    drivers: dict[uuid.UUID, set[str]] = {g: set() for g in group_ids}
    for group_id, driver in (
        await db.execute(
            select(DNSServer.group_id, DNSServer.driver).where(DNSServer.group_id.in_(group_ids))
        )
    ).all():
        drivers[group_id].add(driver)
    views_by_group: dict[uuid.UUID, list[DNSView]] = {g: [] for g in group_ids}
    for v in (
        (await db.execute(select(DNSView).where(DNSView.group_id.in_(group_ids)))).scalars().all()
    ):
        views_by_group[v.group_id].append(v)
    geo_by_group = {g: await build_geo_steering(db, g) for g in group_ids}
    descs_by_group = {
        g: (
            build_view_descriptors(
                sorted(views_by_group[g], key=lambda v: (v.order, v.name)), geo_by_group[g]
            )
            if views_by_group[g] or geo_by_group[g].active
            else []
        )
        for g in group_ids
    }
    # Which views a zone lands in turns on every view-scoped record it holds,
    # not only the apex rows read above.
    viewed = [z.id for z in primaries if descs_by_group[z.group_id]]
    scoped_views: dict[uuid.UUID, set[uuid.UUID]] = {zid: set() for zid in viewed}
    if viewed:
        for zone_id, view_id in (
            await db.execute(
                select(DNSRecord.zone_id, DNSRecord.view_id)
                .where(
                    DNSRecord.zone_id.in_(viewed),
                    DNSRecord.deleted_at.is_(None),
                    DNSRecord.view_id.is_not(None),
                    places_zone_clause(),
                )
                .distinct()
            )
        ).all():
            scoped_views[zone_id].add(view_id)

    def _apex(z: DNSZone, recs: list[Any]) -> ServedApex:
        return compute_served_apex(
            z.name, z.primary_ns, z.admin_email, ((r.name, r.record_type, r.value) for r in recs)
        )

    out: dict[uuid.UUID, ZoneApexView] = {}
    for z in primaries:
        # A group with no servers yet defaults to bind9, the flagship driver.
        names = drivers[z.group_id] or {"bind9"}
        applies = names == {"bind9"}
        geo = geo_by_group[z.group_id]
        recs = by_zone[z.id]
        descs = descs_by_group[z.group_id]
        if not descs:
            flat = [
                r
                for r in recs
                if r.pool_member_id is None or str(r.pool_member_id) not in geo.unreachable_members
            ]
            out[z.id] = ZoneApexView(_apex(z, flat), applies)
            continue
        per_view = [
            (vd["name"], _apex(z, records_for_view(recs, vd, geo)))
            for vd in views_rendering_zone(descs, z.view_id, scoped_views[z.id])
        ]
        if not per_view:
            # Rendered in no view, so served nowhere; describe the shared rows.
            out[z.id] = ZoneApexView(_apex(z, [r for r in recs if r.view_id is None]), applies)
            continue
        apexes = [a for _, a in per_view]
        if all(a == apexes[0] for a in apexes):
            out[z.id] = ZoneApexView(apexes[0], applies)
        else:
            out[z.id] = ZoneApexView(_worst(apexes), applies, tuple(per_view))
    return out
