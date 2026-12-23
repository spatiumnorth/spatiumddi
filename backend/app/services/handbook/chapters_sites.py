"""Chapter "Sites": one section per site, parents before children."""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any

from app.core.content_disposition import slugify_filename_part
from app.services.custom_field_text import custom_field_text
from app.services.handbook import strings
from app.services.handbook.access import Access
from app.services.handbook.blocks import (
    Block,
    Chapter,
    Heading,
    KeyValues,
    Paragraph,
    Section,
)
from app.services.handbook.data import Data, site_tree
from app.services.handbook.tables import NOTE_CAP, capped, cut, names, one_line, plural

#: Automatic detail prints every subnet up to these sizes, and the fullest
#: :data:`FULLEST` per site above them.
AUTO_MAX_SITES = 30
AUTO_MAX_SUBNETS = 1500
FULLEST = 10
#: A site's reverse zones are named up to this many, counted above it.
REVERSE_NAMED = 2
#: Above this many sites, anything but Full detail lists them in one table.
SECTION_MAX_SITES = 100


@dataclass
class _Ctx:
    data: Data
    limit: int | None
    scopes_by_subnet: dict[uuid.UUID, list[Any]]
    zone_names: dict[uuid.UUID, str]
    #: Printed after a subnet whose network overlaps one in another IP space.
    space_marks: dict[uuid.UUID, str]


def _net(subnet: Any, ctx: _Ctx) -> str:
    mark = ctx.space_marks.get(subnet.id)
    return f"{subnet.network} ({mark})" if mark else str(subnet.network)


def _space_marks(data: Data, names_readable: bool) -> dict[uuid.UUID, str]:
    """``{subnet id: space}`` for subnets whose network overlaps a subnet of
    another space: without it two rows read as the same network."""
    spans: dict[int, list[tuple[int, int, Any]]] = {}
    for s in data.subnets or []:
        try:
            net = ipaddress.ip_network(str(s.network), strict=False)
        except ValueError:
            continue
        first = int(net.network_address)
        spans.setdefault(net.version, []).append((first, first + net.num_addresses - 1, s))
    clashing: dict[uuid.UUID, Any] = {}
    for rows in spans.values():
        # Networks either nest or are disjoint, so the open ones form a stack.
        open_: list[tuple[int, Any]] = []
        for first, last, s in sorted(rows, key=lambda r: (r[0], -r[1])):
            while open_ and open_[-1][0] < first:
                open_.pop()
            for _, outer in open_:
                if outer.space_id != s.space_id:
                    clashing[s.id] = s
                    clashing[outer.id] = outer
            open_.append((last, s))
    ids = sorted({s.space_id for s in clashing.values()}, key=str)
    letters = {i: f"space {chr(ord('A') + n % 26)}" for n, i in enumerate(ids)}
    return {
        key: (
            cut(data.spaces[s.space_id].name, 40)
            if names_readable and s.space_id in data.spaces
            else letters[s.space_id]
        )
        for key, s in clashing.items()
    }


def _fill(subnet: Any) -> float:
    return subnet.allocated_ips / subnet.total_ips if subnet.total_ips else 0.0


def _is_v4(subnet: Any) -> bool:
    return ":" not in str(subnet.network)


def _in_use(subnet: Any) -> str:
    """ "96 of 254"; an IPv6 size is not a figure anyone reads."""
    if not _is_v4(subnet):
        return f"{subnet.allocated_ips:,}"
    text = f"{subnet.allocated_ips:,} of {subnet.total_ips:,}"
    if _fill(subnet) >= 0.9:
        text += f" ({_fill(subnet):.0%})"
    return text


def _range(start: Any, end: Any) -> str:
    """ ".50 to .240" inside one IPv4 /24, the two addresses otherwise."""
    a, b = str(start).split("/")[0], str(end).split("/")[0]
    try:
        first, last = ipaddress.ip_address(a), ipaddress.ip_address(b)
    except ValueError:
        return f"{a} to {b}"
    if first.version == 4 and int(first) >> 8 == int(last) >> 8:
        return f".{int(first) & 255} to .{int(last) & 255}"
    return f"{first} to {last}"


def _dhcp_cell(subnet: Any, ctx: _Ctx) -> str:
    scopes = ctx.scopes_by_subnet.get(subnet.id)
    if not scopes:
        return "None"
    # A disabled scope serves nothing, so it is never printed as if it did.
    off = "" if any(s.is_active for s in scopes) else " (off)"
    # Stateless is SLAAC addressing with DHCPv6 for options only.
    if any(
        s.address_family == "ipv6" and s.v6_address_mode in ("slaac", "stateless") for s in scopes
    ):
        return f"SLAAC{off}"
    if ctx.data.pools is None:
        return f"Scope{off}"
    ranges = [
        _range(p.start_ip, p.end_ip)
        for s in scopes
        if s.is_active or off
        for p in sorted(ctx.data.pools.get(s.id, []), key=lambda p: (str(p.start_ip), str(p.id)))
        if p.pool_type == "dynamic"
    ]
    if not ranges:
        return f"Static only{off}"
    return names(sorted(set(ranges), key=ranges.index), 3) + off


def _shown(subnets: list[Any], ctx: _Ctx) -> list[Any]:
    """All of them, or the fullest ``ctx.limit``, still in network order."""
    if ctx.limit is None or len(subnets) <= ctx.limit:
        return subnets
    keep = {s.id for s in sorted(subnets, key=lambda s: (-_fill(s), str(s.id)))[: ctx.limit]}
    return [s for s in subnets if s.id in keep]


def _subnet_table(subnets: list[Any], ctx: _Ctx) -> list[Block]:
    shown = _shown(subnets, ctx)
    with_dhcp = ctx.data.scopes is not None
    header = ["Subnet", "Name", "VLAN", "Gateway", *(["DHCP range"] if with_dhcp else []), "In use"]
    rows = []
    for s in shown:
        vlan = ctx.data.vlans.get(s.vlan_ref_id) if s.vlan_ref_id else None
        vlan = vlan if vlan is not None else s.vlan_id
        row = [
            _net(s, ctx),
            one_line(s.name),
            "" if vlan is None else str(vlan),
            str(s.gateway).split("/")[0] if s.gateway else "",
        ]
        if with_dhcp:
            row.append(_dhcp_cell(s, ctx))
        row.append(_in_use(s))
        rows.append(row)
    # The gateway column holds "2001:db8:20:10::1" on one line, on A4 too.
    weights = [2.4, 1.85, 0.7, 2.05, *([1.6] if with_dhcp else []), 1.3]
    out = capped(header, rows, weights=weights, mono=(0, 3))
    if len(shown) < len(subnets):
        out.append(
            Paragraph(strings.MORE_ROWS.format(count=f"{len(subnets) - len(shown):,}"), muted=True)
        )
    return out


def _custom_fields(subnets: list[Any], ctx: _Ctx) -> list[Block]:
    rows = []
    for s in subnets:
        for key, value in sorted((s.custom_fields or {}).items()):
            if value in (None, "", [], {}):
                continue
            rows.append([_net(s, ctx), one_line(key, 60), one_line(custom_field_text(value))])
    if not rows:
        return []
    return [
        Heading("Custom fields", 4),
        *capped(["Subnet", "Field", "Value"], rows, weights=[2.0, 1.5, 4.0], mono=(0,)),
    ]


def _emergency_location(site_id: uuid.UUID, data: Data) -> str:
    places = sorted(
        (e for e in data.erls or [] if e.site_id == site_id and e.is_active),
        key=lambda e: (e.name.lower(), str(e.id)),
    )
    out = []
    for e in places[:3]:
        street = " ".join(x for x in (e.hno, e.rd, e.sts) if x)
        parts = [street, e.bld, e.flr and f"floor {e.flr}", e.room, e.a3, e.a1, e.pc, e.country]
        out.append(", ".join(str(p) for p in parts if p) or e.name)
    return "; ".join(out)


def _contacts(subnets: list[Any], site_circuits: list[Any], data: Data) -> str:
    if data.customers is None:
        return ""
    owners = {s.customer_id for s in subnets} | {c.customer_id for c in site_circuits}
    rows = sorted(
        (data.customers[i] for i in owners if i in data.customers),
        key=lambda c: (c.name.lower(), str(c.id)),
    )
    out = [
        ", ".join(cut(p, 80) for p in (c.name, c.contact_phone, c.contact_email) if p)
        for c in rows[:10]
    ]
    return "; ".join(out)


def _circuit_text(circuit: Any, site_id: uuid.UUID, data: Data) -> str:
    other = circuit.z_end_site_id if circuit.a_end_site_id == site_id else circuit.a_end_site_id
    text = circuit.ckt_id or circuit.name
    far = (data.sites or {}).get(other)
    if far is not None:
        text += f" to {far.code or far.name}"
    if circuit.bandwidth_mbps_down:
        text += f", {circuit.bandwidth_mbps_down:,} Mb/s"
    provider = (data.providers or {}).get(circuit.provider_id)
    if provider is not None:
        text += f", {provider.name}"
    return cut(text)


def _site_zones(subnets: list[Any], ctx: _Ctx) -> str:
    """The forward zones the subnets publish into, then the reverse zones
    linked to them: named when they are few, counted otherwise."""
    forward = sorted(
        {
            ctx.zone_names[z]
            for s in subnets
            for z in ctx.data.subnet_zones.get(s.id, [])
            if z in ctx.zone_names
        }
    )
    own = {s.id for s in subnets}
    reverse = sorted(
        {
            ctx.zone_names[z.id]
            for z in ctx.data.zones or []
            if z.kind == "reverse" and z.linked_subnet_id in own
        }
        - set(forward)
    )
    if len(reverse) > REVERSE_NAMED:
        text = names(forward)
        counted = f"{len(reverse):,} reverse zones"
        return f"{text} and {counted}" if text else counted
    return names(forward + reverse)


def _site_section(site: Any, subnets: list[Any], ctx: _Ctx) -> list[Block]:
    data = ctx.data
    heading = f"{site.code}: {site.name}" if site.code else site.name
    blocks: list[Block] = [Heading(cut(heading), 3)]
    facts = []
    if site.region:
        facts.append(f"Region {site.region}.")
    parent = (data.sites or {}).get(site.parent_site_id)
    if parent is not None:
        facts.append(f"Part of {parent.code or parent.name}.")
    used = sum(s.allocated_ips for s in subnets)
    facts.append(f"{plural(used, 'address', 'addresses')} in use.")
    where = _emergency_location(site.id, data)
    if where:
        facts.append(f"Emergency location: {where}.")
    blocks.append(Paragraph(cut(" ".join(facts), 600)))
    if site.notes.strip():
        blocks.append(Paragraph(cut(site.notes.strip(), NOTE_CAP)))
    if subnets:
        blocks.extend(_subnet_table(subnets, ctx))
    else:
        blocks.append(Paragraph(strings.NO_SUBNETS_AT_SITE, muted=True))

    facts_list: list[tuple[str, str]] = []
    devices = sorted(
        (d for d in data.devices or [] if d.site_id == site.id),
        key=lambda d: (d.name.lower(), str(d.id)),
    )
    if devices:
        facts_list.append(("Devices", names([d.name for d in devices])))
    zones = _site_zones(subnets, ctx)
    if zones:
        facts_list.append(("Zones", zones))
    circuits = sorted(
        (c for c in data.circuits or [] if site.id in (c.a_end_site_id, c.z_end_site_id)),
        key=lambda c: (c.ckt_id or c.name, str(c.id)),
    )
    if circuits:
        facts_list.append(
            ("Circuits", "; ".join(_circuit_text(c, site.id, data) for c in circuits[:10]))
        )
    contacts = _contacts(subnets, circuits, data)
    if contacts:
        facts_list.append(("Contacts", contacts))
    if facts_list:
        blocks.append(KeyValues(facts_list))
    blocks.extend(_custom_fields(_shown(subnets, ctx), ctx))
    return blocks


def _slugs(used: set[str], wanted: str, ident: uuid.UUID) -> str:
    """A file name for the zip export: unique, and never empty (a name in
    another script slugifies to nothing)."""
    base = slugify_filename_part(wanted)
    if not base or base == "download":
        base = str(ident)[:8]
    slug, n = base, 1
    while slug.lower() in used:
        n += 1
        slug = f"{base}-{n}"
    used.add(slug.lower())
    return slug


def sites_chapter(data: Data, access: Access, detail: str) -> Chapter:
    chapter = Chapter(key="sites", title=strings.CHAPTERS["sites"])
    if data.subnets is None:
        chapter.state = "no_permission"
        chapter.reason = "needs read on subnet"
        return chapter
    omitted = chapter.omitted
    if access.module("network.site") and data.sites is None:
        access.part(omitted, "sites", "site")
    access.part(omitted, "DHCP scopes", "dhcp_scope", "core.dhcp")
    if data.scopes is not None:
        access.part(omitted, "DHCP ranges", "dhcp_pool")
    access.part(omitted, "DNS zones", "dns_zone", "core.dns")
    access.part(omitted, "network devices", "manage_network_devices", "network.device")
    access.part(omitted, "circuits", "circuit", "network.circuit")
    access.part(omitted, "emergency locations", "e911_location", "network.e911")
    access.part(omitted, "contacts", "customer", "network.customer")

    subnets = data.subnets
    sites = data.sites or {}
    full = detail == "full"
    large = len(sites) > AUTO_MAX_SITES or len(subnets) > AUTO_MAX_SUBNETS
    limit = None if full or (detail == "auto" and not large) else FULLEST
    scopes_by_subnet: dict[uuid.UUID, list[Any]] = {}
    for scope in sorted(data.scopes or [], key=lambda s: str(s.id)):
        scopes_by_subnet.setdefault(scope.subnet_id, []).append(scope)
    ctx = _Ctx(
        data=data,
        limit=limit,
        scopes_by_subnet=scopes_by_subnet,
        zone_names={z.id: z.name.rstrip(".") for z in data.zones or []},
        space_marks=_space_marks(data, access.can("ip_space")),
    )

    chapter.count_label = plural(len(sites), "site") if sites else plural(len(subnets), "subnet")
    if not sites and not subnets:
        chapter.state = "empty"
        text = strings.EMPTY_SITES if data.scope == "all" else strings.NOTHING_IN_SCOPE
        if data.scope == "all" and access.module("network.site"):
            text += f" {strings.ADD_SITES}"
        chapter.blocks.append(Paragraph(text))
        return chapter

    if not sites:
        # "None defined" only where the whole list was read and is empty.
        none_defined = data.scope == "all" and data.sites is not None
        chapter.blocks.append(Paragraph(strings.NO_SITES if none_defined else strings.BY_SPACE))
        by_space: dict[uuid.UUID, list[Any]] = {}
        for s in subnets:
            by_space.setdefault(s.space_id, []).append(s)
        names_readable = access.can("ip_space")
        order = sorted(
            by_space,
            key=lambda i: (data.spaces[i].name.lower() if i in data.spaces else "", str(i)),
        )
        used: set[str] = set()
        for space_id in order:
            space = data.spaces.get(space_id)
            label = space.name if space is not None and names_readable else "Subnets"
            blocks: list[Block] = [
                Heading(cut(f"IP space {label}") if names_readable else label, 3)
            ]
            blocks.extend(_subnet_table(by_space[space_id], ctx))
            chapter.sections.append(Section(_slugs(used, label, space_id), blocks))
        return chapter

    table_only = not full and len(sites) > SECTION_MAX_SITES
    if limit is not None and not table_only:
        chapter.blocks.append(Paragraph(strings.SITES_SUMMARISED, muted=True))
    by_site: dict[uuid.UUID | None, list[Any]] = {}
    for s in subnets:
        by_site.setdefault(s.site_id if s.site_id in sites else None, []).append(s)
    tree = site_tree(sites)
    used = {"unassigned"}
    if table_only:
        chapter.blocks.append(
            Paragraph(strings.SITES_TABLE_ONLY.format(count=f"{len(sites):,}"), muted=True)
        )
        rows = []
        for _, site in tree:
            own = by_site.get(site.id, [])
            parent = sites.get(site.parent_site_id)
            rows.append(
                [
                    one_line(site.name),
                    one_line(site.code),
                    one_line(site.region),
                    one_line(parent.name) if parent is not None else "",
                    f"{len(own):,}",
                    f"{sum(s.allocated_ips for s in own):,}",
                ]
            )
        chapter.blocks.extend(
            capped(
                ["Site", "Code", "Region", "Part of", "Subnets", "Addresses in use"],
                rows,
                weights=[2.5, 1.2, 1.3, 2.0, 0.9, 1.1],
            )
        )
    else:
        for _, site in tree:
            chapter.sections.append(
                Section(
                    _slugs(used, site.code or site.name, site.id),
                    _site_section(site, by_site.get(site.id, []), ctx),
                )
            )
    rest = by_site.get(None, [])
    if rest:
        blocks = [
            Heading(strings.UNASSIGNED, 3),
            Paragraph(
                f"{plural(len(rest), 'subnet')}, "
                f"{plural(sum(s.allocated_ips for s in rest), 'address', 'addresses')} in use."
            ),
            *_subnet_table(rest, ctx),
        ]
        chapter.sections.append(Section("unassigned", blocks))
    return chapter
