"""Load what the caller may read, then narrow it to the requested scope.

One query per table, whatever the size of the install: nothing here is read
row by row (``tests/test_handbook.py`` holds a ceiling on the count).
A table the caller may not read is never queried, so it cannot be printed by
mistake; its attribute stays ``None``.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.circuit import Circuit
from app.models.dhcp import (
    DHCPFailoverRelationship,
    DHCPOptionTemplate,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.dns import (
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSView,
    DNSZone,
)
from app.models.e911 import EmergencyResponseLocation
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.network import NetworkDevice
from app.models.network_service import NetworkService, NetworkServiceResource
from app.models.ownership import Customer, Provider, Site
from app.models.settings import PlatformSettings
from app.models.vlans import VLAN
from app.services.handbook import strings
from app.services.handbook.access import Access
from app.services.handbook.collect import count_by, fetch

ScopeKind = Literal["all", "site", "customer"]


@dataclass
class Data:
    """Every attribute is ``None`` when the caller may not read the table or
    its feature is off, and a (possibly empty) collection otherwise."""

    app_title: str = strings.DEFAULT_APP_TITLE
    scope: ScopeKind = "all"
    scope_label: str = strings.SCOPE_WHOLE
    scope_slug: str = "install"
    sites: dict[uuid.UUID, Any] | None = None
    spaces: dict[uuid.UUID, Any] = field(default_factory=dict)
    blocks: dict[uuid.UUID, Any] = field(default_factory=dict)
    subnets: list[Any] | None = None
    vlans: dict[uuid.UUID, int] = field(default_factory=dict)
    scopes: list[Any] | None = None
    pools: dict[uuid.UUID, list[Any]] | None = None
    statics: dict[uuid.UUID, int] | None = None
    dhcp_groups: dict[uuid.UUID, Any] | None = None
    dhcp_servers: list[Any] | None = None
    failovers: list[Any] | None = None
    templates: list[Any] | None = None
    dns_groups: dict[uuid.UUID, Any] | None = None
    dns_options: dict[uuid.UUID, Any] = field(default_factory=dict)
    dns_servers: list[Any] | None = None
    views: list[Any] | None = None
    zones: list[Any] | None = None
    record_counts: dict[uuid.UUID, int] | None = None
    dns_pools: list[Any] | None = None
    pool_members: dict[uuid.UUID, list[Any]] = field(default_factory=dict)
    devices: list[Any] | None = None
    circuits: list[Any] | None = None
    customers: dict[uuid.UUID, Any] | None = None
    providers: dict[uuid.UUID, Any] | None = None
    erls: list[Any] | None = None
    services: list[Any] | None = None
    service_resources: dict[uuid.UUID, dict[str, int]] = field(default_factory=dict)
    appliances: list[Any] | None = None
    #: Forward zone ids a subnet publishes into, after inheritance.
    subnet_zones: dict[uuid.UUID, list[uuid.UUID]] = field(default_factory=dict)


def _by_id(rows: list[Any]) -> dict[uuid.UUID, Any]:
    return {r.id: r for r in rows}


def _group(rows: list[Any], attr: str) -> dict[uuid.UUID, list[Any]]:
    out: dict[uuid.UUID, list[Any]] = {}
    for r in rows:
        out.setdefault(getattr(r, attr), []).append(r)
    return out


def _uuids(*values: Any) -> list[uuid.UUID]:
    """The ids among ``values`` (a stored string, or a JSONB list of them),
    in order and without repeats. A malformed stored value is skipped."""
    out: list[uuid.UUID] = []
    for value in values:
        for item in value if isinstance(value, list) else [value]:
            try:
                parsed = uuid.UUID(str(item))
            except (TypeError, ValueError):
                continue
            if parsed not in out:
                out.append(parsed)
    return out


def _effective_zones(subnet: Any, data: Data) -> list[uuid.UUID]:
    """The zone walk of ``services.dns.reverse_zone._effective_dns`` (subnet,
    block ancestors, space) over rows already loaded."""
    node = subnet
    if node.dns_inherit_settings:
        node = data.blocks.get(subnet.block_id)
        seen: set[uuid.UUID] = set()
        while node is not None and node.dns_inherit_settings and node.id not in seen:
            seen.add(node.id)
            if node.parent_block_id:
                node = data.blocks.get(node.parent_block_id)
            else:
                node = data.spaces.get(node.space_id)
                break
        if node is None:
            return []
    return _uuids(node.dns_zone_id, node.dns_additional_zone_ids)


def site_tree(sites: dict[uuid.UUID, Any]) -> list[tuple[int, Any]]:
    """Sites parents first, each with its depth; siblings by name. A parent
    outside ``sites`` makes its child a root; a parent cycle drops nothing."""
    children: dict[uuid.UUID | None, list[Any]] = {}
    for s in sites.values():
        key = s.parent_site_id if s.parent_site_id in sites else None
        children.setdefault(key, []).append(s)
    out: list[tuple[int, Any]] = []
    seen: set[uuid.UUID] = set()

    def walk(parent: uuid.UUID | None, depth: int) -> None:
        for s in sorted(children.get(parent, []), key=lambda r: (r.name.lower(), str(r.id))):
            if s.id in seen:
                continue
            seen.add(s.id)
            out.append((depth, s))
            walk(s.id, depth + 1)

    walk(None, 0)
    for s in sorted(sites.values(), key=lambda r: (r.name.lower(), str(r.id))):
        if s.id not in seen:
            seen.add(s.id)
            out.append((0, s))
    return out


def net_key(network: Any) -> tuple[int, int, int, str]:
    text = str(network)
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return (99, 0, 0, text)
    return (net.version, int(net.network_address), net.prefixlen, text)


async def load(db: AsyncSession, access: Access) -> Data:
    """Every table the caller may read, unnarrowed."""
    data = Data()
    can, on = access.can, access.module

    settings_rows = await fetch(db, PlatformSettings)
    if settings_rows and settings_rows[0].app_title:
        data.app_title = settings_rows[0].app_title

    if on("network.site") and can("site"):
        data.sites = _by_id(await fetch(db, Site))
    if can("subnet"):
        data.subnets = sorted(
            await fetch(db, Subnet), key=lambda s: (net_key(s.network), str(s.id))
        )
        # Spaces and blocks are read to resolve the zone a subnet inherits.
        # A space's NAME is printed only for a caller who may read spaces.
        data.spaces = _by_id(await fetch(db, IPSpace))
        data.blocks = _by_id(await fetch(db, IPBlock))
    if on("network.vlan") and can("vlan"):
        data.vlans = {v.id: v.vlan_id for v in await fetch(db, VLAN)}

    if on("core.dhcp"):
        if can("dhcp_server"):
            data.dhcp_groups = _by_id(await fetch(db, DHCPServerGroup))
            data.dhcp_servers = await fetch(db, DHCPServer)
            data.failovers = await fetch(db, DHCPFailoverRelationship)
        if can("dhcp_scope"):
            data.scopes = await fetch(db, DHCPScope)
        if can("dhcp_pool"):
            data.pools = _group(await fetch(db, DHCPPool), "scope_id")
        if can("dhcp_static"):
            data.statics = await count_by(db, DHCPStaticAssignment, "scope_id")
        if can("dhcp_option_template"):
            data.templates = await fetch(db, DHCPOptionTemplate)

    # A service that is switched off has no servers; only a list the caller
    # may not read stays ``None``, so the server count is never a partial one.
    if not on("core.dns"):
        data.dns_servers = []
    if not on("core.dhcp"):
        data.dhcp_servers = []

    if on("core.dns"):
        if can("dns_group"):
            data.dns_groups = _by_id(await fetch(db, DNSServerGroup))
            data.dns_options = {o.group_id: o for o in await fetch(db, DNSServerOptions)}
            data.dns_servers = await fetch(db, DNSServer)
            data.views = await fetch(db, DNSView)
        if can("dns_zone"):
            data.zones = await fetch(db, DNSZone)
        if can("dns_record"):
            data.record_counts = await count_by(db, DNSRecord, "zone_id")
        if can("manage_dns_pools"):
            data.dns_pools = await fetch(db, DNSPool)
            data.pool_members = _group(await fetch(db, DNSPoolMember), "pool_id")

    if on("network.device") and can("manage_network_devices"):
        data.devices = await fetch(db, NetworkDevice)
    if on("network.circuit") and can("circuit"):
        data.circuits = await fetch(db, Circuit)
    if on("network.customer") and can("customer"):
        data.customers = _by_id(await fetch(db, Customer))
    if on("network.provider") and can("provider"):
        data.providers = _by_id(await fetch(db, Provider))
    if on("network.e911") and can("e911_location"):
        data.erls = await fetch(db, EmergencyResponseLocation)
    if on("network.service") and can("network_service"):
        data.services = await fetch(db, NetworkService)
        for r in await fetch(db, NetworkServiceResource):
            kinds = data.service_resources.setdefault(r.service_id, {})
            kinds[r.resource_kind] = kinds.get(r.resource_kind, 0) + 1
    # The fleet list is superadmin-only over REST, so it is here too.
    if access.superadmin():
        data.appliances = await fetch(db, Appliance, Appliance.state == APPLIANCE_STATE_APPROVED)

    for s in data.subnets or []:
        data.subnet_zones[s.id] = _effective_zones(s, data)
    return data


def _need(data: Data, access: Access, kind: str, module: str, rows: Any) -> None:
    if not access.module(module):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"The {kind} feature is off on this install"
        )
    if rows is None or not access.can("subnet"):
        missing = kind if rows is None else "subnet"
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, f"A {kind} handbook needs read on '{missing}'"
        )


def narrow(
    data: Data,
    access: Access,
    scope: ScopeKind,
    *,
    site_id: uuid.UUID | None = None,
    customer_id: uuid.UUID | None = None,
    include_child_sites: bool = True,
) -> None:
    """Cut ``data`` down to one site (with or without its children) or one
    customer. What a scope does not reach is dropped, not kept."""
    if scope == "all":
        return
    data.scope = scope
    circuits = data.circuits or []
    if scope == "site":
        _need(data, access, "site", "network.site", data.sites)
        assert data.sites is not None
        root = data.sites.get(site_id) if site_id else None
        if root is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
        wanted = {root.id}
        if include_child_sites:
            added = True
            while added:
                added = False
                for s in data.sites.values():
                    if s.id not in wanted and s.parent_site_id in wanted:
                        wanted.add(s.id)
                        added = True
        data.scope_label = f"Site {root.code or root.name}"
        data.scope_slug = f"site-{root.code or root.name}"
        data.sites = {k: v for k, v in data.sites.items() if k in wanted}
        data.subnets = [s for s in data.subnets or [] if s.site_id in wanted]
        circuits = [c for c in circuits if c.a_end_site_id in wanted or c.z_end_site_id in wanted]
    else:
        _need(data, access, "customer", "network.customer", data.customers)
        assert data.customers is not None
        customer = data.customers.get(customer_id) if customer_id else None
        if customer is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Customer not found")
        data.scope_label = f"Customer {customer.name}"
        data.scope_slug = f"customer-{customer.name}"
        data.subnets = [s for s in data.subnets or [] if s.customer_id == customer.id]
        circuits = [c for c in circuits if c.customer_id == customer.id]
        wanted = {s.site_id for s in data.subnets}
        wanted |= {c.a_end_site_id for c in circuits} | {c.z_end_site_id for c in circuits}
        if data.sites is not None:
            data.sites = {k: v for k, v in data.sites.items() if k in wanted}
    if data.circuits is not None:
        data.circuits = circuits
    _narrow_to_subnets(data, scope, customer_id)


def _narrow_to_subnets(data: Data, scope: ScopeKind, customer_id: uuid.UUID | None) -> None:
    subnets = data.subnets or []
    subnet_ids = {s.id for s in subnets}
    if data.scopes is not None:
        data.scopes = [s for s in data.scopes if s.subnet_id in subnet_ids]
    scope_groups = {s.group_id for s in data.scopes or []}
    if data.dhcp_groups is not None:
        data.dhcp_groups = {k: v for k, v in data.dhcp_groups.items() if k in scope_groups}
        data.dhcp_servers = [
            s for s in data.dhcp_servers or [] if s.server_group_id in scope_groups
        ]
        server_ids = {s.id for s in data.dhcp_servers}
        data.failovers = [f for f in data.failovers or [] if f.server_id in server_ids]
    if data.templates is not None:
        data.templates = [t for t in data.templates if t.group_id in scope_groups]

    wanted_zones = {z for s in subnets for z in data.subnet_zones.get(s.id, [])}
    if data.zones is not None:
        data.zones = [
            z
            for z in data.zones
            if z.id in wanted_zones
            or z.linked_subnet_id in subnet_ids
            or (scope == "customer" and z.customer_id == customer_id)
        ]
    zone_ids = {z.id for z in data.zones or []}
    group_ids = {z.group_id for z in data.zones or []}
    if data.dns_groups is not None:
        data.dns_groups = {k: v for k, v in data.dns_groups.items() if k in group_ids}
        data.dns_servers = [s for s in data.dns_servers or [] if s.group_id in group_ids]
        data.views = [v for v in data.views or [] if v.group_id in group_ids]
    if data.dns_pools is not None:
        data.dns_pools = [p for p in data.dns_pools if p.zone_id in zone_ids]

    site_ids = set(data.sites or {})
    if data.devices is not None:
        # A customer's handover must not list the equipment of a site other
        # customers share, so devices are left out of that scope.
        data.devices = [d for d in data.devices if d.site_id in site_ids] if scope == "site" else []
    if data.erls is not None:
        data.erls = [e for e in data.erls if e.site_id in site_ids]

    owners = {s.customer_id for s in subnets} | {z.customer_id for z in data.zones or []}
    owners |= {c.customer_id for c in data.circuits or []}
    if scope == "customer":
        owners = {customer_id}
    if data.customers is not None:
        data.customers = {k: v for k, v in data.customers.items() if k in owners}
    if data.providers is not None:
        used = {c.provider_id for c in data.circuits or []}
        data.providers = {k: v for k, v in data.providers.items() if k in used}
    if data.services is not None:
        data.services = (
            [s for s in data.services if s.customer_id == customer_id]
            if scope == "customer"
            else [s for s in data.services if s.customer_id in owners]
        )
    data.appliances = None
