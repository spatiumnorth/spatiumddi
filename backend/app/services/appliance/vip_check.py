"""Addresses that cannot be a virtual address of the cluster (#7377).

MetalLB announces a VIP from a node whether or not something else already
holds it. With the gateway's address, the hosts on the segment send their
routed traffic to the node; with a node's, two machines answer for one
address. Both can cut off the Web UI and SSH.

What the nodes hold comes from their own reports (addresses and, from a
supervisor that reports its network inventory, subnets and gateways). An
address nothing has reported is not refused: a device this install does not
know about cannot be seen from here.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.services.appliance import netif
from app.services.appliance.ca_regenerate import is_control_plane_node

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _address(text: object) -> _Address | None:
    try:
        return ipaddress.ip_interface(str(text).strip()).ip
    except ValueError:
        return None


def _reported_addresses(row: Appliance) -> list[_Address]:
    texts = [*(row.node_ips or []), *([row.node_ip] if row.node_ip else [])]
    texts += [a for nic in netif.inventory_nics(row.cluster_health) for a in nic["addresses"]]
    return [a for t in texts if (a := _address(t)) is not None]


def _subnets(row: Appliance) -> list[_Network]:
    out: list[_Network] = []
    for nic in netif.inventory_nics(row.cluster_health):
        for text in nic["addresses"]:
            try:
                iface = ipaddress.ip_interface(text)
            except ValueError:
                continue
            # A host or point-to-point prefix says nothing about a segment.
            if not iface.ip.is_link_local and not iface.ip.is_loopback:
                if iface.network.prefixlen < iface.max_prefixlen - 1:
                    out.append(iface.network)
    return out


def _unusable_kind(address: _Address) -> str | None:
    if address.is_unspecified:
        return "the unspecified address"
    if address.is_loopback:
        return "a loopback address"
    if address.is_multicast:
        return "a multicast address"
    if address.is_link_local:
        return "a link-local address"
    if isinstance(address, ipaddress.IPv4Address) and address.is_reserved:
        return "a reserved address"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return "an IPv4-mapped address"
    return None


def _refuse_reason(address: _Address, rows: Sequence[Appliance]) -> str | None:
    if kind := _unusable_kind(address):
        return f"it is {kind}"

    cluster = [r for r in rows if is_control_plane_node(r.cluster_role, r.appliance_variant)]
    # Whose own address it is comes first: a node is also the gateway of the
    # others' routes to its pod network.
    for row in cluster:
        if address in _reported_addresses(row):
            return f"it is an address of the node {row.hostname}"
    for row in cluster:
        for route in netif.inventory_routes(row.cluster_health):
            if route["gateway"] and _address(route["gateway"]) == address:
                return f"it is a gateway of {row.hostname}"

    segments = [n for r in cluster for n in _subnets(r)]
    for network in segments:
        if address == network.network_address:
            return f"it is the network address of {network}"
        if network.version == 4 and address == network.broadcast_address:
            return f"it is the broadcast address of {network}"

    # An appliance that is not a cluster node counts only on the cluster's own
    # segments: another site may use the same private addresses.
    if any(address in n for n in segments):
        for row in rows:
            if row not in cluster and address in _reported_addresses(row):
                return f"it is an address of the appliance {row.hostname}"

    for label, attribute, default in (
        ("pod", "pod_cidr", netif.DEFAULT_POD_CIDR),
        ("service", "service_cidr", netif.DEFAULT_SERVICE_CIDR),
    ):
        reported = [c for r in cluster for c in (getattr(r, attribute) or "").split(",")]
        for text in [c.strip() for c in reported if c.strip()] or [default]:
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                continue
            if address.version == network.version and address in network:
                return f"it is inside the cluster's {label} network {network}"
    return None


async def vip_refusal(db: AsyncSession, vips: dict[str, str]) -> str | None:
    """Why one of ``vips`` (label -> address) cannot be used, or None."""
    rows = (
        (
            await db.execute(
                select(Appliance)
                .where(Appliance.state == APPLIANCE_STATE_APPROVED, Appliance.revoked_at.is_(None))
                .order_by(Appliance.hostname)
            )
        )
        .scalars()
        .all()
    )
    for label, vip in vips.items():
        address = _address(vip)
        if address is not None and (reason := _refuse_reason(address, rows)):
            return (
                f"The {label} {vip} cannot be used: {reason}. Choose an address on the "
                "nodes' network that nothing else holds."
            )
    return None
