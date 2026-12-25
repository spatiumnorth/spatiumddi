"""Put a handbook together: load, narrow to the scope, build the chapters,
redact, and write the cover. Both exports, the outline and the Copilot tools
all come through :func:`build`, so they cannot disagree."""

from __future__ import annotations

import asyncio
import ipaddress
import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.auth import User
from app.services.feature_modules import get_enabled_modules
from app.services.handbook import strings
from app.services.handbook.access import Access, refuse_narrowed_caller
from app.services.handbook.blocks import (
    Block,
    Callout,
    Chapter,
    Document,
    KeyValues,
    Paragraph,
    Stats,
    Table,
)
from app.services.handbook.chapters_services import (
    customers_chapter,
    dhcp_chapter,
    dhcp_server_roles,
    dns_chapter,
    dns_server_role,
    server_address,
    server_ip,
    services_chapter,
)
from app.services.handbook.chapters_sites import sites_chapter
from app.services.handbook.data import Data, ScopeKind, load, narrow
from app.services.handbook.redact import Redactor
from app.services.handbook.tables import capped, names, one_line, plural

CHAPTER_KEYS: tuple[str, ...] = tuple(strings.CHAPTERS)

Detail = Literal["auto", "summary", "full"]


@dataclass(frozen=True)
class Options:
    scope: ScopeKind = "all"
    site_id: uuid.UUID | None = None
    customer_id: uuid.UUID | None = None
    include_child_sites: bool = True
    #: ``None`` is every chapter.
    chapters: tuple[str, ...] | None = None
    detail: Detail = "auto"
    include_customer_notes: bool = False
    include_costs: bool = False


# ── Overview ────────────────────────────────────────────────────────────


class _SiteIndex:
    """Which site an address is at, from the subnets that have one."""

    def __init__(self, data: Data) -> None:
        self.sites = data.sites or {}
        self.by_length: dict[tuple[int, int], dict[int, set[uuid.UUID]]] = {}
        for s in data.subnets or []:
            if s.site_id not in self.sites:
                continue
            try:
                net = ipaddress.ip_network(str(s.network), strict=False)
            except ValueError:
                continue
            bucket = self.by_length.setdefault((net.version, net.prefixlen), {})
            bucket.setdefault(int(net.network_address), set()).add(s.site_id)

    def label(self, host: str) -> str:
        """The site of the longest subnet holding ``host``; blank for a name,
        for an address in no sited subnet, and when two sites hold it."""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return ""
        for (version, length), bucket in sorted(self.by_length.items(), reverse=True):
            if version != address.version:
                continue
            shift = address.max_prefixlen - length
            found = bucket.get((int(address) >> shift) << shift)
            if found:
                if len(found) > 1:
                    return ""
                site = self.sites[next(iter(found))]
                return str(site.code or site.name)
        return ""


def _totals(data: Data) -> dict[str, int | None]:
    servers: int | None = None
    if data.dns_servers is not None and data.dhcp_servers is not None:
        servers = len(data.dns_servers) + len(data.dhcp_servers)
    subnets = data.subnets
    return {
        "sites": None if data.sites is None else len(data.sites),
        "subnets": None if subnets is None else len(subnets),
        "addresses": None if subnets is None else sum(s.allocated_ips for s in subnets),
        "zones": None if data.zones is None else len(data.zones),
        "scopes": None if data.scopes is None else len(data.scopes),
        "servers": servers,
        "devices": None if data.devices is None else len(data.devices),
    }


_STAT_LABELS = (
    ("sites", "sites"),
    ("subnets", "subnets"),
    ("addresses", "addresses in use"),
    ("zones", "DNS zones"),
    ("scopes", "DHCP scopes"),
    ("servers", "DNS and DHCP servers"),
    ("devices", "devices"),
)


def _who_serves_what(data: Data) -> list[list[str]]:
    index = _SiteIndex(data)
    groups = data.dns_groups or {}
    rows = []
    zones_by_group: dict[uuid.UUID, list[str]] = {}
    for z in data.zones or []:
        zones_by_group.setdefault(z.group_id, []).append(z.name.rstrip(".") or ".")
    for s in sorted(data.dns_servers or [], key=lambda s: (s.name.lower(), str(s.id))):
        group = groups.get(s.group_id)
        zones = sorted(zones_by_group.get(s.group_id, []))
        if data.zones is None:
            serves = ""
        elif not zones:
            serves = "No zones yet"
        elif len(zones) <= 3:
            serves = ", ".join(zones)
        else:
            serves = plural(len(zones), "zone")
        role = f"DNS {dns_server_role(s)}" + (f", {group.name}" if group else "")
        rows.append(
            [
                one_line(s.name),
                server_address(s),
                index.label(server_ip(s)),
                one_line(role),
                serves,
            ]
        )
    roles = dhcp_server_roles(data)
    scopes_by_group: dict[uuid.UUID, int] = {}
    for scope in data.scopes or []:
        scopes_by_group[scope.group_id] = scopes_by_group.get(scope.group_id, 0) + 1
    for s in sorted(data.dhcp_servers or [], key=lambda s: (s.name.lower(), str(s.id))):
        role = f"DHCP {roles.get(s.id, 'server')}"
        count = scopes_by_group.get(s.server_group_id, 0) if s.server_group_id else 0
        serves = "" if data.scopes is None else plural(count, "scope")
        if serves and roles.get(s.id) in ("standby", "backup"):
            serves += " when the primary is down"
        rows.append([one_line(s.name), server_address(s), index.label(server_ip(s)), role, serves])
    return rows


def _overview_chapter(data: Data, access: Access) -> Chapter:
    chapter = Chapter(key="overview", title=strings.CHAPTERS["overview"])
    totals = _totals(data)
    if all(v is None for v in totals.values()):
        chapter.state = "no_permission"
        chapter.reason = "needs read on subnets, DNS, DHCP or sites"
        return chapter
    omitted = chapter.omitted
    if access.module("network.site"):
        access.part(omitted, "sites", "site")
    access.part(omitted, "subnets", "subnet")
    access.part(omitted, "DNS servers", "dns_group", "core.dns")
    access.part(omitted, "DNS zones", "dns_zone", "core.dns")
    access.part(omitted, "DHCP servers", "dhcp_server", "core.dhcp")
    access.part(omitted, "DHCP scopes", "dhcp_scope", "core.dhcp")
    access.part(omitted, "network devices", "manage_network_devices", "network.device")
    if data.scope == "all" and data.appliances is None:
        omitted.append("appliances (superadmin only)")
    chapter.count_label = "ready"

    if not any(totals.values()):
        chapter.state = "empty"
        text = strings.EMPTY_OVERVIEW if data.scope == "all" else strings.NOTHING_IN_SCOPE
        chapter.blocks.append(Paragraph(text))
        return chapter

    parts = [
        plural(totals[key] or 0, noun)
        for key, noun in (("sites", "site"), ("subnets", "subnet"), ("zones", "DNS zone"))
        if totals[key] is not None
    ]
    if parts:
        listed = ", ".join(parts[:-1])
        listed = f"{listed} and {parts[-1]}" if listed else parts[-1]
        # "site HQ-01", "customer Fleet Telematics": the name keeps its case.
        scope = data.scope_label[:1].lower() + data.scope_label[1:]
        chapter.blocks.append(Paragraph(f"This handbook covers {listed} ({scope})."))
    if data.scope == "all" and data.sites is not None and not data.sites and data.subnets:
        chapter.blocks.append(Paragraph(strings.NO_SITES))
    rows = _who_serves_what(data)
    if rows:
        chapter.blocks.append(Paragraph("Who serves what:"))
        chapter.blocks.extend(
            capped(
                ["Server", "Address", "Site", "Role", "Serves"],
                rows,
                weights=[2.4, 1.6, 0.8, 1.8, 2.2],
                mono=(1,),
            )
        )
    groups: list[tuple[str, str]] = []
    if data.dns_groups:
        groups.append(
            ("DNS server groups", names(sorted(g.name for g in data.dns_groups.values())))
        )
    if data.dhcp_groups:
        groups.append(
            ("DHCP server groups", names(sorted(g.name for g in data.dhcp_groups.values())))
        )
    if data.appliances:
        appliances = sorted(data.appliances, key=lambda a: (a.hostname.lower(), str(a.id)))
        versions = sorted(
            {a.installed_appliance_version for a in appliances if a.installed_appliance_version}
        )
        groups.append(("Appliances", names([a.hostname for a in appliances])))
        if versions:
            groups.append(("Appliance versions", names(versions)))
    if groups:
        chapter.blocks.append(KeyValues(groups))
    return chapter


# ── Cover and document ──────────────────────────────────────────────────


def _chapter_state(chapter: Chapter) -> str:
    text = strings.STATE_LABELS[chapter.state]
    # "the feature is off" already is the reason; do not say it twice.
    if chapter.reason and chapter.state != "module_off":
        text += f" ({chapter.reason})"
    if chapter.printed and chapter.omitted:
        text += f". Without: {'; '.join(chapter.omitted)}"
    return text


def _cover(document: Document, options: Options, user: User, generated: datetime) -> list[Block]:
    when = f"{generated:%A} {generated.day} {generated:%B %Y, %H:%M} UTC"
    blocks: list[Block] = [
        Paragraph(
            f"{document.scope_label}. Generated {when}, by {user.display_name}. "
            f"SpatiumDDI {settings.version}. Detail: {strings.DETAIL_LABELS[options.detail]}."
        )
    ]
    stats = [
        (f"{document.totals[key]:,}", label)
        for key, label in _STAT_LABELS
        if document.totals[key] is not None and key != "scopes"
    ]
    if stats:
        blocks.append(Stats(stats))
    blocks.append(Callout(strings.SENSITIVE_NOTE))
    if document.redacted:
        blocks.append(Callout(strings.REDACTED_NOTE.format(count=document.redacted), "danger"))
    blocks.append(
        Table(
            ["Chapter", "State"],
            [[c.title, _chapter_state(c)] for c in document.chapters],
            weights=[1.2, 3.0],
        )
    )
    return blocks


def _assemble(
    data: Data, access: Access, options: Options, user: User, generated: datetime
) -> Document:
    """Pure CPU work over rows already loaded; runs on a worker thread."""
    builders: dict[str, Any] = {
        "overview": lambda: _overview_chapter(data, access),
        "sites": lambda: sites_chapter(data, access, options.detail),
        "customers": lambda: customers_chapter(
            data, access, include_notes=options.include_customer_notes
        ),
        "dns": lambda: dns_chapter(data, access, options.detail),
        "dhcp": lambda: dhcp_chapter(data, access),
        "services": lambda: services_chapter(data, access, include_costs=options.include_costs),
    }
    redactor = Redactor()
    chapters = []
    for key in CHAPTER_KEYS:
        if options.chapters is not None and key not in options.chapters:
            chapters.append(Chapter(key, strings.CHAPTERS[key], state="not_selected"))
            continue
        chapter = builders[key]()
        redactor.blocks(chapter.blocks)
        for section in chapter.sections:
            redactor.blocks(section.blocks)
        chapter.count_label = redactor.text(chapter.count_label)
        chapters.append(chapter)

    title = strings.TITLE
    if data.app_title != strings.DEFAULT_APP_TITLE:
        # The title is also the page footer, which is one line.
        title = f"{one_line(data.app_title, 60)}: {strings.TITLE.lower()}"
    title = redactor.text(title)
    document = Document(
        title=title,
        footer=strings.INTERNAL_FOOTER.format(title=title),
        scope_label=redactor.text(data.scope_label),
        cover=[],
        chapters=chapters,
        totals=_totals(data),
    )
    document.redacted = redactor.count
    document.cover = _cover(document, options, user, generated)
    redactor.blocks(document.cover)
    return document


async def build(
    db: AsyncSession,
    user: User,
    options: Options,
    *,
    generated: datetime | None = None,
) -> tuple[Document, str]:
    """The handbook ``user`` may see, and the slug of its scope for a file
    name. ``generated`` is the only thing that differs between two runs over
    the same data."""
    refuse_narrowed_caller(user)
    access = Access(user, frozenset(await get_enabled_modules(db)))
    data = await load(db, access)
    narrow(
        data,
        access,
        options.scope,
        site_id=options.site_id,
        customer_id=options.customer_id,
        include_child_sites=options.include_child_sites,
    )
    document = await asyncio.to_thread(
        _assemble, data, access, options, user, generated or datetime.now(UTC)
    )
    return document, data.scope_slug


def chapter_pages(chapter: Chapter) -> int:
    """A rough page count of one chapter, at about 40 table rows a page."""
    if not chapter.printed:
        return 0
    lines = 3
    for block in chapter.all_blocks():
        lines += len(block.rows) + 2 if isinstance(block, Table) else 2
    return max(1, math.ceil(lines / 42))


def estimated_pages(document: Document) -> int:
    """The cover and every printed chapter."""
    return 1 + sum(chapter_pages(c) for c in document.chapters)
