"""What a Proxmox sync could not read, and what therefore stays (#6989, #7009, #7010).

Unknown is not gone. Three reads can be missing while the sync as a whole
succeeds: a running guest's agent / interfaces question, everything on a node
that is not online, and the SDN questions. For each, what was mirrored before
is kept and the rest of the sync goes on.

``last_discovery["read"]`` remembers what the last sync got from each node,
guest and VNet. A row's own description and MAC are not enough: a row the
operator made and the mirror adopted carries neither. The descriptions the
sync writes are read as well, for the first sync after an upgrade.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress, Subnet
from app.models.proxmox import ProxmoxNode
from app.services.proxmox.client import SDN_VNET_LIST, _normalise_mac

#: The zone in the description ``_compute_desired`` writes on a VNet's subnet.
_ZONE = re.compile(r" — zone (\S+)")

#: The description ``_compute_desired`` writes on a guest's address.
_GUEST_DESCRIPTION = re.compile(r"^(qemu|lxc) (\d+) on (\S+) \(")


@dataclass
class Held:
    #: Addresses whose rows stay although the sync does not report them.
    addresses: set[str] = field(default_factory=set)
    #: CIDRs whose mirrored subnets stay, likewise.
    networks: set[str] = field(default_factory=set)
    #: Running guests whose addresses could not be read.
    silent_guests: list[str] = field(default_factory=list)
    #: ``(address, "node/iface")`` of the own addresses of nodes that are not
    #: online. Wanted as before, so a resized network gets its row again.
    hosts: list[tuple[str, str]] = field(default_factory=list)
    #: The new ``last_discovery["read"]``.
    read: dict[str, Any] = field(default_factory=dict)
    #: The names withdrawn from DNS until now (``services.withdrawn_names``).
    names: dict[str, dict[str, Any]] = field(default_factory=dict)


def _address(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value).split("/")[0]))
    except ValueError:
        return str(value)


async def remembered_vnets(db: AsyncSession, target: ProxmoxNode) -> dict[str, str]:
    """The VNets this mirror has rows from, each with its zone ("" if unknown)."""
    before = ((target.last_discovery or {}).get("read") or {}).get("sdn") or {}
    found: dict[str, str] = {name: entry.get("zone") or "" for name, entry in before.items()}
    for name, description in await db.execute(
        select(Subnet.name, Subnet.description).where(
            Subnet.proxmox_node_id == target.id, Subnet.name.startswith("vnet:")
        )
    ):
        zone = _ZONE.search(description or "")
        if not found.get(name[len("vnet:") :]):
            found[name[len("vnet:") :]] = zone[1] if zone else ""
    return found


async def hold_unread(
    db: AsyncSession,
    target: ProxmoxNode,
    *,
    offline_nodes: Sequence[str],
    networks: Sequence[Any],
    guests: Sequence[Any],
    unreadable_guests: Sequence[str],
    unreadable_sdn: set[str],
    desired_subnets: Sequence[Any],
    desired_addresses: Sequence[Any],
) -> Held:
    before = (target.last_discovery or {}).get("read") or {}
    old_nodes: dict[str, Any] = before.get("nodes") or {}
    old_guests: dict[str, Any] = before.get("guests") or {}
    old_sdn: dict[str, Any] = before.get("sdn") or {}

    rows = (
        await db.execute(
            select(
                IPAddress.address,
                IPAddress.description,
                IPAddress.mac_address,
                IPAddress.subnet_id,
            ).where(IPAddress.proxmox_node_id == target.id)
        )
    ).all()
    subnets = (
        await db.execute(
            select(Subnet.id, Subnet.name, Subnet.network).where(
                Subnet.proxmox_node_id == target.id
            )
        )
    ).all()

    by_mac: dict[str, list[str]] = {}
    for row in rows:
        if row.mac_address:
            mac = _normalise_mac(str(row.mac_address))
            by_mac.setdefault(mac, []).append(_address(row.address))

    held = Held()
    nodes: dict[str, Any] = {}
    machines: dict[str, Any] = {}
    sdn: dict[str, Any] = {}

    # ── Nodes that are online: what their bridges said ───────────────
    for iface in networks:
        entry = nodes.setdefault(iface.node, {"hosts": [], "networks": []})
        if not iface.cidr or not iface.active:
            continue
        try:
            parsed = ipaddress.ip_interface(iface.cidr)
        except ValueError:
            continue
        entry["hosts"].append([str(parsed.ip), iface.iface])
        entry["networks"].append(str(parsed.network))

    # ── Guests that were read ────────────────────────────────────────
    wanted: dict[int, list[str]] = {}
    for d in desired_addresses:
        match = _GUEST_DESCRIPTION.match(d.description)
        if match:
            wanted.setdefault(int(match[2]), []).append(_address(d.address))
    claimed = {_address(d.address) for d in desired_addresses}
    for g in guests:
        macs = {_normalise_mac(n.mac) for n in g.nics if n.mac}
        cards: dict[str, list[str]] = {}
        if not g.runtime_unknown:
            for mac in macs:
                if g.runtime_ips_by_mac.get(mac):
                    cards[mac] = [_address(ip) for ip in g.runtime_ips_by_mac[mac]]
        else:
            held.silent_guests.append(f"{g.node}/{g.kind}/{g.vmid}")
            old = old_guests.get(str(g.vmid))
            known = by_mac if old is None else old.get("cards") or {}
            # A card that is gone from the configuration takes its addresses
            # with it, and an address this sync wants anyway (another guest
            # reports it, say) is no longer remembered as this one's.
            for mac in macs:
                kept = [ip for ip in known.get(mac, []) if ip not in claimed]
                if kept:
                    cards[mac] = kept
                    held.addresses.update(kept)
        addresses = [*wanted.get(g.vmid, []), *(ip for ips in cards.values() for ip in ips)]
        machines[str(g.vmid)] = {
            "node": g.node,
            "kind": g.kind,
            "cards": cards,
            "addresses": list(dict.fromkeys(addresses)),
        }

    # A guest whose configuration was not read skips the address pass (#1559),
    # so the rows still show what was remembered before this sync, not after it.
    if unreadable_guests:
        machines = {**machines, **old_guests}

    # ── Nodes that are not online ────────────────────────────────────
    network_of = {s.id: str(s.network) for s in subnets}
    for name in offline_nodes:
        entry = old_nodes.get(name) or {"hosts": [], "networks": []}
        nodes[name] = entry
        held.networks.update(entry["networks"])
        hosts = {address: iface for address, iface in entry["hosts"]}
        prefix = f"PVE host {name}/"
        for row in rows:
            if (row.description or "").startswith(prefix):
                hosts.setdefault(_address(row.address), row.description[len(prefix) :])
                if row.subnet_id in network_of:
                    held.networks.add(network_of[row.subnet_id])
        held.hosts.extend((address, f"{name}/{iface}") for address, iface in hosts.items())

    # The node's guests follow "Include stopped": kept with it, gone without
    # it. One that is now seen on another node has moved and is read there.
    if target.include_stopped:
        mirrored = {"qemu": target.mirror_vms, "lxc": target.mirror_lxc}
        seen = set(machines) | {label.rsplit("/", 1)[-1] for label in unreadable_guests}
        for vmid, old in old_guests.items():
            if old.get("node") in offline_nodes and vmid not in seen and mirrored.get(old["kind"]):
                machines[vmid] = old
                held.addresses.update(old.get("addresses") or [])
        for row in rows:
            match = _GUEST_DESCRIPTION.match(row.description or "")
            if match and match[3] in offline_nodes and match[2] not in seen and mirrored[match[1]]:
                held.addresses.add(_address(row.address))

    # ── SDN ──────────────────────────────────────────────────────────
    for d in desired_subnets:
        if d.name.startswith("vnet:"):
            zone = _ZONE.search(d.description)
            entry = sdn.setdefault(
                d.name[len("vnet:") :],
                {"zone": zone[1] if zone else "", "networks": [], "gateways": []},
            )
            entry["networks"].append(d.network)
            if d.gateway:
                entry["gateways"].append(_address(d.gateway))
    if unreadable_sdn:
        if SDN_VNET_LIST in unreadable_sdn:
            unread = set(old_sdn) | {s.name[5:] for s in subnets if s.name.startswith("vnet:")}
            unread |= {
                r.description.rsplit("vnet:", 1)[1]
                for r in rows
                if (r.description or "").startswith("Gateway for vnet:")
            }
        else:
            unread = unreadable_sdn
        for vnet in unread:
            entry = old_sdn.get(vnet)
            if entry is not None:
                sdn.setdefault(vnet, entry)
                held.addresses.update(entry["gateways"])
                held.networks.update(entry["networks"])
            held.addresses.update(
                _address(r.address) for r in rows if r.description == f"Gateway for vnet:{vnet}"
            )
            held.networks.update(str(s.network) for s in subnets if s.name == f"vnet:{vnet}")

    # A held network over which the source now reports one of another size is
    # left to ``follow_resized_networks`` (#6830), not kept beside it. Only a
    # new range can be that: one already mirrored was there next to it before.
    mirrored_nets = {ipaddress.ip_network(str(s.network)) for s in subnets}
    reported_nets = [
        n
        for d in desired_subnets
        if (n := ipaddress.ip_network(d.network, strict=False)) not in mirrored_nets
    ]
    for cidr in list(held.networks):
        old_net = ipaddress.ip_network(cidr, strict=False)
        if any(
            n.version == old_net.version and n.overlaps(old_net)  # type: ignore[arg-type]
            for n in reported_nets
        ):
            held.networks.discard(cidr)

    held.read = {"nodes": nodes, "guests": machines, "sdn": sdn}
    held.names = before.get("names") or {}
    return held


__all__ = ["Held", "hold_unread", "remembered_vnets"]
