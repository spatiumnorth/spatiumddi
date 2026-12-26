"""The chapters after Sites: customers and contacts, DNS, DHCP, services."""

from __future__ import annotations

import ipaddress
import uuid
from collections import Counter
from typing import Any

from app.services.custom_field_text import custom_field_text
from app.services.dhcp.ha_members import kea_ha_members
from app.services.handbook import strings
from app.services.handbook.access import Access
from app.services.handbook.blocks import (
    Block,
    Chapter,
    Heading,
    KeyValues,
    Paragraph,
)
from app.services.handbook.data import Data
from app.services.handbook.tables import CELL_CAP, NOTE_CAP, capped, cut, names, one_line, plural

#: Customers and services listed, then "and N more".
LIST_CAP = 200
#: Zones and scopes named one by one; above that, counts.
ZONE_CAP = 500
SCOPE_CAP = 500
#: Reverse zones collapse to one row per group above this, outside Full detail.
REVERSE_COLLAPSE = 5

DRIVERS = {
    "bind9": "BIND 9",
    "powerdns": "PowerDNS",
    "technitium": "Technitium",
    "technitium_api": "Technitium",
    "windows_dns": "Windows DNS",
    "kea": "Kea",
    "windows_dhcp": "Windows DHCP",
}


def _by_name(rows: Any) -> list[Any]:
    return sorted(rows, key=lambda r: (r.name.lower(), str(r.id)))


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def server_ip(server: Any) -> str:
    """The server's address: its stored host when that is one, else the address
    its agent last connected from. An agent that registers itself stores its
    NAME as the host, which says nothing about where the server is."""
    host = str(server.host or "")
    if _is_address(host):
        return host
    return str(server.last_seen_ip or "")


def server_address(server: Any) -> str:
    """What the "Address" column prints."""
    host = one_line(server.host)
    ip = server_ip(server)
    if not ip or ip == host:
        return host
    if host.lower().rstrip(".") == server.name.lower().rstrip("."):
        return ip
    return f"{host} ({ip})"


def _named(server: Any) -> str:
    """ "dhcp2 (10.20.16.67)", or the name alone when no address is known."""
    ip = server_ip(server)
    return server.name if not ip or ip == server.name else f"{server.name} ({ip})"


def _software(driver: str) -> str:
    return DRIVERS.get(driver, driver)


def _empty(data: Data, otherwise: str) -> str:
    """What an empty chapter says. A narrowed handbook must not say the install
    holds nothing."""
    return otherwise if data.scope == "all" else strings.NOTHING_IN_SCOPE


def _unavailable(chapter: Chapter, state: str, reason: str) -> Chapter:
    chapter.state = state  # type: ignore[assignment]
    chapter.reason = reason
    return chapter


# ── Customers and contacts ──────────────────────────────────────────────


def _owned(data: Data) -> dict[uuid.UUID, str]:
    """``{customer id: "14 subnets, 19 zones"}``, counted in one pass."""
    out: dict[uuid.UUID, list[str]] = {}
    for rows, noun in (
        (data.subnets, "subnet"),
        (data.zones, "zone"),
        (data.circuits, "circuit"),
        (data.services, "service"),
    ):
        for owner, count in Counter(r.customer_id for r in rows or [] if r.customer_id).items():
            out.setdefault(owner, []).append(plural(count, noun))
    return {owner: ", ".join(parts) for owner, parts in out.items()}


def customers_chapter(data: Data, access: Access, *, include_notes: bool) -> Chapter:
    chapter = Chapter(key="customers", title=strings.CHAPTERS["customers"])
    enabled = [
        rtype
        for module, rtype in (("network.customer", "customer"), ("network.provider", "provider"))
        if access.module(module)
    ]
    if not enabled:
        return _unavailable(chapter, "module_off", "Customers and Providers are off")
    if data.customers is None and data.providers is None:
        return _unavailable(chapter, "no_permission", f"needs read on {' or '.join(enabled)}")
    access.part(chapter.omitted, "customers", "customer", "network.customer")
    access.part(chapter.omitted, "providers", "provider", "network.provider")

    customers = _by_name((data.customers or {}).values())
    providers = _by_name((data.providers or {}).values())
    chapter.count_label = plural(len(customers), "customer")
    if not customers and not providers:
        chapter.state = "empty"
        chapter.blocks.append(Paragraph(_empty(data, strings.EMPTY_CUSTOMERS)))
        return chapter

    if customers:
        owned = _owned(data)
        rows = [
            [
                one_line(c.name),
                one_line(c.account_number),
                one_line(c.contact_email),
                one_line(c.contact_phone),
                owned.get(c.id, ""),
            ]
            for c in customers
        ]
        chapter.blocks.extend(
            capped(
                ["Customer", "Account", "Email", "Phone", "Owns"],
                rows,
                weights=[2.0, 1.2, 2.4, 1.4, 2.0],
                cap=LIST_CAP,
            )
        )
        fields = []
        for c in customers[:LIST_CAP]:
            for key, value in sorted((c.custom_fields or {}).items()):
                if value in (None, "", [], {}):
                    continue
                text = one_line(custom_field_text(value))
                fields.append([one_line(c.name), one_line(key, 60), text])
        if fields:
            chapter.blocks.append(Heading("Custom fields", 4))
            chapter.blocks.extend(
                capped(["Customer", "Field", "Value"], fields, weights=[2.0, 1.5, 4.0])
            )
        if include_notes:
            for c in customers[:LIST_CAP]:
                if c.notes.strip():
                    chapter.blocks.append(Heading(cut(f"Notes: {c.name}"), 4))
                    chapter.blocks.append(Paragraph(cut(c.notes.strip(), NOTE_CAP)))
    if providers:
        rows = []
        for p in providers:
            supplies = sorted(
                c.ckt_id or c.name for c in data.circuits or [] if c.provider_id == p.id
            )
            rows.append(
                [
                    one_line(p.name),
                    one_line(p.account_number),
                    one_line(p.contact_email),
                    one_line(p.contact_phone),
                    names(supplies, 8),
                ]
            )
        chapter.blocks.extend(
            capped(
                ["Provider", "Account", "Email", "Phone", "Supplies"],
                rows,
                weights=[2.0, 1.2, 2.4, 1.4, 2.0],
                cap=LIST_CAP,
            )
        )
    return chapter


# ── DNS ─────────────────────────────────────────────────────────────────


def dns_server_role(server: Any) -> str:
    role = "primary" if server.is_primary else "secondary"
    return role if server.is_enabled else f"{role}, disabled"


def dns_server_version(server: Any) -> str:
    return one_line(server.daemon_version, 40)


def _zone_rows(data: Data, detail: str) -> list[list[str]]:
    groups = data.dns_groups or {}
    counts = data.record_counts

    def records(zones: list[Any]) -> list[str]:
        if counts is None:
            return []
        return [f"{sum(counts.get(z.id, 0) for z in zones):,}"]

    def row(label: str, group_id: uuid.UUID, zones: list[Any], signed: str) -> list[str]:
        group = groups.get(group_id)
        return [label, one_line(group.name) if group else "", *records(zones), signed]

    zones = sorted(data.zones or [], key=lambda z: (z.name.lower(), str(z.id)))
    collapse: dict[uuid.UUID, list[Any]] = {}
    if detail != "full":
        for z in zones:
            if z.kind == "reverse":
                collapse.setdefault(z.group_id, []).append(z)
        collapse = {k: v for k, v in collapse.items() if len(v) > REVERSE_COLLAPSE}
    views = {v.id: v.name for v in data.views or []}
    rows = []
    for z in zones:
        if z.kind == "reverse" and z.group_id in collapse:
            continue
        label = z.name.rstrip(".") or "."
        if z.view_id in views:
            label += f" (view {views[z.view_id]})"
        if z.zone_type != "primary":
            label += f" ({z.zone_type})"
        rows.append(row(label, z.group_id, [z], "Signed" if z.dnssec_enabled else "No"))
    for group_id, reverse in sorted(collapse.items(), key=lambda kv: str(kv[0])):
        signed = sum(1 for z in reverse if z.dnssec_enabled)
        # "No" / "Signed" as the other rows read; a count only for a mix.
        state = "No" if not signed else "Signed" if signed == len(reverse) else f"{signed} signed"
        rows.append(row(f"{len(reverse)} reverse zones", group_id, reverse, state))
    return rows


def dns_chapter(data: Data, access: Access, detail: str) -> Chapter:
    chapter = Chapter(key="dns", title=strings.CHAPTERS["dns"])
    if not access.module("core.dns"):
        return _unavailable(chapter, "module_off", "DNS is off")
    if data.dns_groups is None or data.zones is None:
        missing = "dns_group" if data.dns_groups is None else "dns_zone"
        return _unavailable(chapter, "no_permission", f"needs read on {missing}")
    access.part(chapter.omitted, "record counts", "dns_record")
    access.part(chapter.omitted, "DNS pools", "manage_dns_pools")

    servers = _by_name(data.dns_servers or [])
    chapter.count_label = plural(len(servers), "server")
    if not servers and not data.zones:
        chapter.state = "empty"
        chapter.blocks.append(Paragraph(_empty(data, strings.EMPTY_DNS)))
        return chapter
    if not servers:
        chapter.blocks.append(Paragraph(_empty(data, strings.EMPTY_DNS)))

    for group in _by_name(data.dns_groups.values()):
        members = [s for s in servers if s.group_id == group.id]
        chapter.blocks.append(Heading(cut(f"Group {group.name}"), 3))
        options = data.dns_options.get(group.id)
        facts = []
        if options is not None and options.forwarders:
            forwarders = [str(f) for f in options.forwarders]
            facts.append(f"Forwards to {names(forwarders, 8)} (forward {options.forward_policy}).")
        if not group.is_recursive:
            facts.append("Answers for its own zones only.")
        views = sorted(
            (v for v in data.views or [] if v.group_id == group.id),
            key=lambda v: (v.order, v.name, str(v.id)),
        )
        if views:
            facts.append(f"Views, in order: {names([v.name for v in views])}.")
        if facts:
            chapter.blocks.append(Paragraph(cut(" ".join(facts), 800)))
        if not members:
            chapter.blocks.append(Paragraph("No servers in this group.", muted=True))
            continue
        chapter.blocks.extend(
            capped(
                ["Server", "Address", "Role", "Software", "Version"],
                [
                    [
                        one_line(s.name),
                        server_address(s),
                        dns_server_role(s),
                        _software(s.driver),
                        dns_server_version(s),
                    ]
                    for s in members
                ],
                weights=[2.6, 2.0, 1.4, 1.2, 1.0],
                mono=(1,),
            )
        )

    if data.zones:
        chapter.blocks.append(Heading("Zones", 3))
        counts = data.record_counts
        if len(data.zones) > ZONE_CAP:
            chapter.blocks.append(
                Paragraph(strings.ZONES_OVER_LIMIT.format(count=f"{len(data.zones):,}"))
            )
            rows = []
            for group in _by_name(data.dns_groups.values()):
                own = [z for z in data.zones if z.group_id == group.id]
                row = [one_line(group.name), f"{len(own):,}"]
                if counts is not None:
                    row.append(f"{sum(counts.get(z.id, 0) for z in own):,}")
                rows.append(row)
            header = ["Group", "Zones", *(["Records"] if counts is not None else [])]
            chapter.blocks.extend(capped(header, rows))
        else:
            header = ["Zone", "Group", *(["Records"] if counts is not None else []), "DNSSEC"]
            weights = [4.0, 1.6, *([1.0] if counts is not None else []), 1.0]
            chapter.blocks.extend(capped(header, _zone_rows(data, detail), weights=weights))
        chapter.blocks.append(Paragraph(strings.RECORDS_NOT_LISTED, muted=True))

    zone_names = {z.id: z.name.rstrip(".") for z in data.zones}
    pools = [p for p in data.dns_pools or [] if p.zone_id in zone_names]
    if pools:
        rows = []
        for p in _by_name(pools):
            members = sorted(data.pool_members.get(p.id, []), key=lambda m: (m.address, str(m.id)))
            owner = zone_names[p.zone_id]
            if p.record_name not in ("", "@"):
                owner = f"{p.record_name}.{owner}"
            listed = [
                f"{m.address} (weight {m.weight}{'' if m.enabled else ', off'})" for m in members
            ]
            rows.append(
                [
                    one_line(p.name) + ("" if p.enabled else " (off)"),
                    owner,
                    p.record_type,
                    names(listed, 8),
                ]
            )
        chapter.blocks.append(Heading("DNS pools", 3))
        chapter.blocks.extend(
            capped(["Pool", "Name", "Type", "Members"], rows, weights=[1.6, 2.4, 0.7, 3.5])
        )
    return chapter


# ── DHCP ────────────────────────────────────────────────────────────────


def dhcp_server_roles(data: Data) -> dict[uuid.UUID, str]:
    """``{server id: HA role}`` for the members of a Kea HA pair, the same
    order the config bundle gives them."""
    roles: dict[uuid.UUID, str] = {}
    for group in (data.dhcp_groups or {}).values():
        members = [s for s in data.dhcp_servers or [] if s.server_group_id == group.id]
        second = "standby" if group.mode == "hot-standby" else "secondary"
        for index, server in enumerate(kea_ha_members(group.mode, members).participants):
            roles[server.id] = "primary" if index == 0 else second if index == 1 else "backup"
    return roles


def dhcp_server_version(server: Any) -> str:
    return one_line(server.kea_version or server.agent_version, 40)


def _dhcp_group(group: Any, members: list[Any], roles: dict[uuid.UUID, str]) -> list[Block]:
    blocks: list[Block] = [Heading(cut(f"Group {group.name}"), 3)]
    pair = {roles[s.id]: s for s in members if s.id in roles}
    standby = pair.get("standby") or pair.get("secondary")
    if "primary" in pair and standby is not None:
        first, other = pair["primary"], standby
        text = f"{group.mode.capitalize()} high availability between {first.name} and {other.name}."
        if group.mode == "hot-standby" and group.auto_failover:
            text += f" {_named(other)} takes over by itself when {_named(first)} fails."
        blocks.append(Paragraph(cut(text, 600)))
    if not members:
        blocks.append(Paragraph("No servers in this group.", muted=True))
        return blocks
    blocks.extend(
        capped(
            ["Server", "Address", "Role", "Software", "Version"],
            [
                [
                    one_line(s.name),
                    server_address(s),
                    roles.get(s.id, ""),
                    _software(s.driver),
                    dhcp_server_version(s),
                ]
                for s in members
            ],
            weights=[2.6, 2.0, 1.4, 1.2, 1.0],
            mono=(1,),
        )
    )
    return blocks


def _scope_table(data: Data) -> list[Block]:
    """Scope names and reservation counts per site (per group where sites
    cannot be read)."""
    scopes = data.scopes or []
    sites = data.sites or {}
    subnets = {s.id: s for s in data.subnets or []}

    def site_label(scope: Any) -> str:
        subnet = subnets.get(scope.subnet_id)
        site = sites.get(subnet.site_id) if subnet is not None else None
        if site is None:
            return strings.UNASSIGNED if sites else "All scopes"
        return str(site.code or site.name)

    by_site: dict[str, list[Any]] = {}
    for scope in scopes:
        by_site.setdefault(site_label(scope), []).append(scope)
    listed = len(scopes) <= SCOPE_CAP
    statics = data.statics

    def label(scope: Any) -> str:
        subnet = subnets.get(scope.subnet_id)
        text = (
            scope.name
            or (subnet.name if subnet else "")
            or (str(subnet.network) if subnet else "unnamed")
        )
        return text if scope.is_active else f"{text} (off)"

    rows = []
    for site in sorted(by_site, key=lambda s: (s == strings.UNASSIGNED, s.lower())):
        own = by_site[site]
        row = [
            site,
            names(sorted(label(s) for s in own), 30, CELL_CAP) if listed else f"{len(own):,}",
        ]
        if statics is not None:
            row.append(f"{sum(statics.get(s.id, 0) for s in own):,}")
        rows.append(row)
    total = ["Total", plural(len(scopes), "scope")]
    if statics is not None:
        total.append(f"{sum(statics.get(s.id, 0) for s in scopes):,}")
    header = ["Site", "Scopes", *(["Reservations"] if statics is not None else [])]
    weights = [1.6, 5.0, *([1.2] if statics is not None else [])]
    out: list[Block] = []
    if not listed:
        out.append(Paragraph(strings.SCOPES_OVER_LIMIT.format(count=f"{len(scopes):,}")))
    out.extend(capped(header, [*rows, total], weights=weights))
    return out


def dhcp_chapter(data: Data, access: Access) -> Chapter:
    chapter = Chapter(key="dhcp", title=strings.CHAPTERS["dhcp"])
    if not access.module("core.dhcp"):
        return _unavailable(chapter, "module_off", "DHCP is off")
    if data.dhcp_groups is None:
        return _unavailable(chapter, "no_permission", "needs read on dhcp_server")
    # A site or customer reaches a server only through its scopes.
    if data.scope != "all" and data.scopes is None:
        return _unavailable(chapter, "no_permission", "needs read on dhcp_scope")
    access.part(chapter.omitted, "scopes", "dhcp_scope")
    access.part(chapter.omitted, "reservation counts", "dhcp_static")
    access.part(chapter.omitted, "option templates", "dhcp_option_template")

    servers = _by_name(data.dhcp_servers or [])
    chapter.count_label = plural(len(servers), "server")
    if not servers and not data.scopes:
        chapter.state = "empty"
        chapter.blocks.append(Paragraph(_empty(data, strings.EMPTY_DHCP)))
        return chapter
    if not servers:
        chapter.blocks.append(Paragraph(_empty(data, strings.EMPTY_DHCP)))

    roles = dhcp_server_roles(data)
    for group in _by_name(data.dhcp_groups.values()):
        members = [s for s in servers if s.server_group_id == group.id]
        chapter.blocks.extend(_dhcp_group(group, members, roles))
    ungrouped = [s for s in servers if s.server_group_id not in data.dhcp_groups]
    if ungrouped:
        chapter.blocks.append(
            KeyValues([("Servers in no group", names([s.name for s in ungrouped]))])
        )

    by_server = {s.id: s.name for s in servers}
    failovers: dict[str, list[Any]] = {}
    for f in sorted(data.failovers or [], key=lambda f: (f.name.lower(), str(f.id))):
        if f.server_id in by_server:
            failovers.setdefault(f.name, []).append(f)
    if failovers:
        chapter.blocks.append(Heading("Windows failover relationships", 3))
        chapter.blocks.extend(
            capped(
                ["Relationship", "Reported by", "Partner", "Mode"],
                [
                    [
                        one_line(name),
                        names(sorted(by_server[f.server_id] for f in rows)),
                        names(sorted({f.partner_server for f in rows})),
                        one_line(rows[0].mode),
                    ]
                    for name, rows in failovers.items()
                ],
                weights=[2.0, 2.4, 2.4, 1.2],
            )
        )
    if data.scopes:
        chapter.blocks.append(Heading("Scopes", 3))
        chapter.blocks.extend(_scope_table(data))
    if data.templates:
        templates = sorted({t.name for t in data.templates}, key=str.lower)
        chapter.blocks.append(KeyValues([("Option templates", names(templates, 50))]))
    chapter.blocks.append(Paragraph(strings.LEASES_NOT_LISTED, muted=True))
    return chapter


# ── Services ────────────────────────────────────────────────────────────


def services_chapter(data: Data, access: Access, *, include_costs: bool) -> Chapter:
    chapter = Chapter(key="services", title=strings.CHAPTERS["services"])
    if not access.module("network.service"):
        return _unavailable(chapter, "module_off", "Services is off")
    if data.services is None:
        return _unavailable(chapter, "no_permission", "needs read on network_service")
    access.part(chapter.omitted, "customer names", "customer", "network.customer")
    services = _by_name(data.services)
    chapter.count_label = plural(len(services), "service")
    if not services:
        chapter.state = "empty"
        chapter.blocks.append(Paragraph(_empty(data, strings.EMPTY_SERVICES)))
        return chapter
    rows = []
    for s in services:
        customer = (data.customers or {}).get(s.customer_id)
        term = " to ".join(str(d) for d in (s.term_start_date, s.term_end_date) if d)
        bound = ", ".join(
            f"{count} {kind.replace('_', ' ')}"
            for kind, count in sorted(data.service_resources.get(s.id, {}).items())
        )
        row = [
            one_line(s.name),
            one_line(s.kind),
            one_line(customer.name) if customer is not None else "",
            one_line(s.sla_tier),
            term,
            bound,
        ]
        if include_costs:
            cost = s.monthly_cost_usd
            row.append("" if cost is None else f"{cost:,.2f} {s.currency}")
        rows.append(row)
    header = ["Service", "Kind", "Customer", "SLA", "Term", "Bound to"]
    weights = [2.0, 1.3, 1.5, 0.8, 1.6, 1.8]
    if include_costs:
        header.append("Monthly cost")
        weights.append(1.2)
    chapter.blocks.extend(capped(header, rows, weights=weights, cap=LIST_CAP))
    return chapter
