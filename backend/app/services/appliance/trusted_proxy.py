"""The appliance's trusted reverse proxy (#6129).

``platform_settings.trusted_proxy_cidrs`` names the proxy (or chain of
proxies) in front of the appliance's frontend nginx. The nginx then takes the
client address from their ``X-Forwarded-For`` (``set_real_ip_from`` +
``real_ip_recursive``, see ``frontend/16-trusted-proxies.envsh``), so the
audit log, the events forwarded to syslog and webhooks and the per-address
limits see the real client. The seed supervisor writes the list into the
spatium-control HelmChartConfig as ``frontend.trustedProxyCidrs``.

The entries reach an nginx config, and an entry nginx refuses would stop the
frontend from starting, so what is stored is always the canonical form
:func:`parse_entries` produced, and :func:`usable_entries` drops anything else
(a row edited by hand) before it leaves the control plane.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    CLUSTER_ROLE_MEMBER,
    CLUSTER_ROLE_PRIMARY,
    Appliance,
)
from app.services.appliance.netif import inventory_nics

#: More than a chain of proxies needs. Every entry is a directive in the
#: frontend's nginx config.
MAX_ENTRIES = 32

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_entry(raw: str) -> _Network:
    text = raw.strip()
    if "%" in text:
        raise ValueError(f"{raw!r}: leave out the zone id (%...); nginx matches the address only")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValueError(f"{raw!r} is not an IP address or CIDR range") from exc
    # Host bits are refused rather than masked off: "192.168.1.5/24" would
    # silently trust 254 other hosts.
    if "/" in text and ipaddress.ip_interface(text).ip != net.network_address:
        ip = ipaddress.ip_interface(text).ip
        raise ValueError(
            f"{raw!r} has host bits set: write {ip}/{ip.max_prefixlen} for that one "
            f"host, or {net} for the whole network"
        )
    if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped:
        raise ValueError(
            f"{raw!r} is an IPv4-mapped IPv6 address, which never matches an IPv4 "
            f"connection: write {net.network_address.ipv4_mapped} instead"
        )
    return net


def parse_entries(entries: Iterable[str]) -> list[str]:
    """Canonical, de-duplicated CIDRs, in the operator's order.

    Raises ``ValueError`` naming the first entry that is not usable. Blank
    entries are ignored."""
    out: list[str] = []
    for raw in entries:
        if not raw or not raw.strip():
            continue
        canon = str(_parse_entry(raw))
        if canon not in out:
            out.append(canon)
    if len(out) > MAX_ENTRIES:
        raise ValueError(f"at most {MAX_ENTRIES} entries (got {len(out)})")
    return out


def usable_entries(stored: Any) -> list[str]:
    """What may be handed to a supervisor: the entries of the stored list that
    still parse, canonical. Never raises."""
    out: list[str] = []
    for raw in stored if isinstance(stored, list) else []:
        try:
            canon = str(_parse_entry(str(raw)))
        except ValueError:
            continue
        if canon not in out:
            out.append(canon)
    return out[:MAX_ENTRIES]


#: A proxy, or a chain of them, is a few addresses. A range wider than this
#: holds ordinary clients, so it needs the acknowledgement even when it holds
#: no node: that is also what stops a list such as ``0.0.0.0/1`` +
#: ``128.0.0.0/1`` from trusting everyone unasked.
_NARROW_PREFIX = {4: 24, 6: 64}

#: Interfaces that carry the cluster's own traffic; their ranges are checked
#: as the pod and service networks, not as a node's LAN.
_CLUSTER_IFACE_PREFIXES = ("cni", "flannel", "kube", "docker", "veth")

#: k3s' defaults, used while no node has reported its own.
_DEFAULT_CLUSTER_NETWORKS = ("10.42.0.0/16", "10.43.0.0/16")


@dataclass(frozen=True)
class NodeSubnet:
    node: str
    network: _Network
    #: The node's own address in that network, when it is known.
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None


async def _control_plane_nodes(db: AsyncSession) -> list[Appliance]:
    rows = await db.execute(
        select(Appliance).where(
            Appliance.state == APPLIANCE_STATE_APPROVED,
            or_(
                Appliance.cluster_role.in_((CLUSTER_ROLE_PRIMARY, CLUSTER_ROLE_MEMBER)),
                Appliance.appliance_variant == "control-plane",
            ),
        )
    )
    return list(rows.scalars())


async def node_subnets(db: AsyncSession) -> list[NodeSubnet]:
    """The networks each control-plane node's addresses sit in.

    Taken from the node's reported interfaces (the #4428 inventory), every
    address of them: k3s reports only its own family as the node IP, and the
    web UI answers on the node's other addresses too (IPv6 on an IPv4
    cluster). A node that has not reported its interfaces counts as its bare
    addresses, so only a range that holds one is recognised."""
    out: list[NodeSubnet] = []
    for row in await _control_plane_nodes(db):
        ips = set()
        for raw in [*(row.node_ips or []), row.node_ip]:
            try:
                ips.add(ipaddress.ip_address(str(raw).strip()))
            except ValueError:
                continue
        found: dict[Any, _Network] = {}
        for nic in inventory_nics(row.cluster_health):
            cluster_iface = nic["name"].startswith(_CLUSTER_IFACE_PREFIXES)
            for addr in nic["addresses"]:
                try:
                    iface = ipaddress.ip_interface(addr)
                except ValueError:
                    continue
                if iface.ip in ips:
                    found[iface.ip] = iface.network
                elif not (cluster_iface or iface.ip.is_link_local or iface.ip.is_loopback):
                    found[iface.ip] = iface.network
        for ip in ips | set(found):
            net = found.get(ip) or ipaddress.ip_network(ip)
            out.append(NodeSubnet(row.hostname, net, ip))
    return sorted(out, key=lambda s: (s.node, s.network.version, str(s.network), str(s.address)))


async def cluster_networks(db: AsyncSession) -> list[_Network]:
    """The pod and service networks of the appliance's cluster."""
    raw: list[str] = []
    for row in await _control_plane_nodes(db):
        for value in (row.pod_cidr, row.service_cidr):
            raw.extend((value or "").split(","))
    out: list[_Network] = []
    for text in raw if any(r.strip() for r in raw) else _DEFAULT_CLUSTER_NETWORKS:
        try:
            net = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            continue
        if net not in out:
            out.append(net)
    return out


def _broad_reason(net: _Network, subnets: list[NodeSubnet], cluster: list[_Network]) -> str | None:
    cidr = str(net)
    if net.prefixlen == 0:
        return (
            f"{cidr} is every IPv{net.version} address: any client could then choose "
            "the address the audit log records for it."
        )
    for s in subnets:
        # A node whose prefix is unknown is a single address; that case is
        # the node-address one below.
        if s.network.prefixlen == s.network.max_prefixlen:
            continue
        if net.version == s.network.version and net.supernet_of(s.network):  # type: ignore[arg-type]
            return (
                f"{cidr} contains the network of node {s.node} ({s.network}): every host "
                "in it could choose the address the audit log records for it."
            )
    for s in subnets:
        if s.address is not None and net.version == s.address.version and s.address in net:
            return (
                f"{cidr} includes the address of node {s.node} ({s.address}): what connects "
                "from there is the appliance itself or traffic it forwards for any client, "
                "not your proxy."
            )
    for c in cluster:
        if net.version == c.version and net.overlaps(c):
            return (
                f"{cidr} overlaps the cluster's own network {c}: an address from it "
                "stands for traffic of any client, not for your proxy."
            )
    if net.prefixlen < _NARROW_PREFIX[net.version]:
        return (
            f"{cidr} is wider than a /{_NARROW_PREFIX[net.version]}: every host in it "
            "could choose the address the audit log records for it."
        )
    return None


def broad_reasons(
    cidrs: Iterable[str],
    subnets: Iterable[NodeSubnet],
    cluster: Iterable[_Network] = (),
) -> list[str]:
    """Why an entry trusts more than a proxy. Empty when none does."""
    subnets, cluster = list(subnets), list(cluster)
    reasons = (_broad_reason(ipaddress.ip_network(c), subnets, cluster) for c in cidrs)
    return [r for r in reasons if r]


def not_admitted(proxies: Iterable[str], web_ui_allowed: Iterable[str]) -> list[str]:
    """Trusted proxies the Web UI allow-list does not admit in full.

    The allow-list is judged by nftables and the VIP's source ranges on the
    address that CONNECTS, which behind a proxy is the proxy's, not the
    client's. An empty allow-list admits everyone."""
    allowed: list[_Network] = []
    for c in web_ui_allowed:
        try:
            allowed.append(ipaddress.ip_network(str(c), strict=False))
        except ValueError:
            continue
    if not allowed:
        return []
    out: list[str] = []
    for p in proxies:
        net = ipaddress.ip_network(p)
        if not any(
            net.version == a.version and net.subnet_of(a) for a in allowed  # type: ignore[arg-type]
        ):
            out.append(p)
    return out


__all__ = [
    "MAX_ENTRIES",
    "NodeSubnet",
    "broad_reasons",
    "cluster_networks",
    "node_subnets",
    "not_admitted",
    "parse_entries",
    "usable_entries",
]
