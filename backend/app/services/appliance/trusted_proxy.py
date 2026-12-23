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


@dataclass(frozen=True)
class NodeSubnet:
    node: str
    network: _Network


async def node_subnets(db: AsyncSession) -> list[NodeSubnet]:
    """The subnet each control-plane node's address sits in.

    The prefix comes from the node's reported interfaces (the #4428
    inventory). A node that has not reported them counts as its bare address,
    so only a range that holds the address itself is recognised."""
    rows = (
        await db.execute(
            select(Appliance).where(
                Appliance.state == APPLIANCE_STATE_APPROVED,
                or_(
                    Appliance.cluster_role.in_((CLUSTER_ROLE_PRIMARY, CLUSTER_ROLE_MEMBER)),
                    Appliance.appliance_variant == "control-plane",
                ),
            )
        )
    ).scalars()
    out: list[NodeSubnet] = []
    for row in rows:
        ips = set()
        for raw in [*(row.node_ips or []), row.node_ip]:
            try:
                ips.add(ipaddress.ip_address(str(raw).strip()))
            except ValueError:
                continue
        found: dict[Any, _Network] = {}
        for nic in inventory_nics(row.cluster_health):
            for addr in nic["addresses"]:
                try:
                    iface = ipaddress.ip_interface(addr)
                except ValueError:
                    continue
                if iface.ip in ips:
                    found[iface.ip] = iface.network
        for ip in ips:
            net = found.get(ip) or ipaddress.ip_network(ip)
            out.append(NodeSubnet(row.hostname, net))
    return sorted(out, key=lambda s: (s.node, s.network.version, str(s.network)))


def broad_reasons(cidrs: Iterable[str], subnets: Iterable[NodeSubnet]) -> list[str]:
    """Why an entry trusts more than a proxy. Empty when none does."""
    subnets = list(subnets)
    out: list[str] = []
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr)
        if net.prefixlen == 0:
            out.append(
                f"{cidr} is every IPv{net.version} address: any client could then choose "
                "the address the audit log records for it."
            )
            continue
        for s in subnets:
            if net.version != s.network.version or not net.supernet_of(s.network):  # type: ignore[arg-type]
                continue
            # A node whose prefix is unknown is a single address; an entry
            # naming exactly that address is not "a whole network".
            if s.network.prefixlen == s.network.max_prefixlen and net == s.network:
                continue
            out.append(
                f"{cidr} contains the network of node {s.node} ({s.network}): every host "
                "in it could choose the address the audit log records for it."
            )
            break
    return out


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
    "node_subnets",
    "not_admitted",
    "parse_entries",
    "usable_entries",
]
