"""Host footprint — everything IPAM, DNS and DHCP hold for one host (#4493).

Deleting an address already removes its own DNS records and DHCP reservation,
but a host usually has more: a second or IPv6 address, CNAMEs / SRV / MX
records pointing at its name, a reservation or MAC block keyed on its MAC.
This module finds all of it, read-only, so the operator can review it before
the Decommission action removes it (``app.api.v1.ipam.host_footprint``).

How a host is identified. The anchor is one of an address id, an IP, a MAC or
a host name. The anchor's addresses are expanded ONE hop: every other live
address sharing a MAC or an FQDN with one of them joins the footprint. The
expansion is deliberately not transitive, so a shared name cannot walk the
search across the whole estate.

What the footprint holds, per kind:

* ``ip_address`` — the anchor and expanded addresses (a trashed / orphan row
  is already gone from the operator's view and is skipped).
* ``dns_record`` — records an address owns (``ip_address_id``), A / AAAA
  records holding one of its IPs or owning its FQDN, PTR records for its IPs
  or naming its FQDN, and CNAME / SRV / MX records whose target is its FQDN.
* ``dhcp_static`` — reservations linked to a listed address, or keyed on its
  MAC or IP.
* ``dhcp_mac_block`` — MAC blocks on its MAC.

Visibility follows the caller: a kind the caller cannot read is left out,
as is an address in a subnet they cannot read. A row removed *with* another
(a record or reservation the address delete takes itself) is listed with
``implicit_with`` naming that address, so the operator sees it but it is not
a separate action.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import ColumnElement, String, and_, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.mac import canonicalize_mac
from app.core.permissions import user_has_permission
from app.models.auth import User
from app.models.dhcp import DHCPMACBlock, DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.integration_ownership import dns_record_owned_elsewhere, owning_integration
from app.services.ipam.live_address import live_subnet_clause

# Upper bound on rows gathered per kind. A host with more is not a host (a
# shared name, a hub MAC): the preview says it was truncated and the operator
# narrows the anchor instead of decommissioning a partial set blind.
MAX_PER_KIND = 200

KIND_ADDRESS = "ip_address"
KIND_RECORD = "dns_record"
KIND_STATIC = "dhcp_static"
KIND_MAC_BLOCK = "dhcp_mac_block"

# MACs that name no single host: the unset / broadcast placeholders and the
# virtual MACs of first-hop redundancy (VRRP, HSRP, GLBP). Many unrelated
# addresses carry them, so they never expand the footprint and never match a
# reservation or MAC block (a MAC block on one would be a block on a router pair).
_PLACEHOLDER_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
_SHARED_MAC_PREFIXES = (
    "00:00:5e:00:01:",  # VRRP IPv4
    "00:00:5e:00:02:",  # VRRP IPv6
    "00:00:0c:07:ac:",  # HSRP v1
    "00:00:0c:9f:f",  # HSRP v2
    "00:07:b4:00:",  # GLBP
)


def is_shared_mac(mac: str | None) -> bool:
    """True for a MAC that does not identify one host (see above)."""
    m = (mac or "").lower()
    return not m or m in _PLACEHOLDER_MACS or m.startswith(_SHARED_MAC_PREFIXES)


_ADDRESS_RECORD_TYPES = ("A", "AAAA")
_TARGET_RECORD_TYPES = ("CNAME", "SRV", "MX")


@dataclass
class FootprintItem:
    """One row of a host's footprint."""

    kind: str
    id: str
    label: str
    detail: str
    # Why it is in the footprint ("same MAC", "CNAME target", …).
    relation: str
    # ``modified_at`` at preview time; the commit refuses the row when it moved.
    version: str
    # The ``ip_address`` item whose delete removes this row too, else None.
    implicit_with: str | None = None
    # Whether the caller can select it, and if not, why. ``refusal_kind`` is
    # ``locked`` (the row is owned by something else) or ``permission``.
    selectable: bool = True
    refusal: str | None = None
    refusal_kind: str | None = None
    # Whether the row can be brought back after the existing delete path: an
    # address (orphaned) and the records it published by the address's Restore,
    # any other DNS record from the Trash. Reservations and MAC blocks are
    # removed outright by their delete routes.
    recoverable: bool = True
    # Kind-specific coordinates the commit needs (zone / group of a record).
    context: dict[str, str] = field(default_factory=dict)
    # Whether the UI ticks it at first. False for everything the one-hop
    # expansion or a pointing record dragged in: it may belong to another host.
    default_selected: bool = True
    # Why it is not ticked, shown next to the row.
    warning: str | None = None


@dataclass
class Footprint:
    items: list[FootprintItem]
    truncated: bool = False
    # Anchors that matched nothing readable, for the UI's empty state.
    note: str | None = None


def _norm_name(name: str | None) -> str:
    return (name or "").strip().rstrip(".").lower()


def _name_variants(names: set[str]) -> set[str]:
    return names | {f"{n}." for n in names}


def _version(row: Any) -> str:
    return row.modified_at.isoformat() if row.modified_at is not None else ""


async def _anchor_addresses(
    db: AsyncSession,
    *,
    address_id: uuid.UUID | None,
    ip: str | None,
    mac: str | None,
    hostname: str | None,
) -> list[IPAddress]:
    """The live addresses the anchor names (before the one-hop expansion)."""
    conds: list[ColumnElement[bool]] = []
    if address_id is not None:
        conds.append(IPAddress.id == address_id)
    if ip:
        conds.append(cast(IPAddress.address, String) == str(ipaddress.ip_address(ip.strip())))
    if mac:
        conds.append(IPAddress.mac_address == canonicalize_mac(mac))
    if hostname:
        name = _norm_name(hostname)
        conds.append(func.lower(IPAddress.hostname) == name)
        conds.append(func.lower(IPAddress.fqdn).in_(_name_variants({name})))
    if not conds:
        return []
    stmt = (
        select(IPAddress)
        .where(or_(*conds), IPAddress.status != "orphan", live_subnet_clause())
        .limit(MAX_PER_KIND + 1)
    )
    return list((await db.execute(stmt)).scalars().all())


def _addr_str(ip: IPAddress) -> str:
    return str(ipaddress.ip_address(str(ip.address).split("/")[0]))


async def gather_footprint(
    db: AsyncSession,
    user: User,
    *,
    address_id: uuid.UUID | None = None,
    ip: str | None = None,
    mac: str | None = None,
    hostname: str | None = None,
) -> Footprint:
    """Everything tied to the host the anchor names, readable by ``user``.

    Raises ``ValueError`` for an unparsable ``ip`` / ``mac``, and when no
    anchor is given.
    """
    if address_id is None and not (ip or mac or hostname):
        raise ValueError("Give one of address_id, ip, mac or hostname.")
    if mac and is_shared_mac(canonicalize_mac(mac)):
        raise ValueError(
            "That MAC is a placeholder or a shared virtual MAC (VRRP / HSRP / GLBP); "
            "it does not identify one host. Anchor on an address instead."
        )
    try:
        anchors = await _anchor_addresses(
            db, address_id=address_id, ip=ip, mac=mac, hostname=hostname
        )
    except ValueError as exc:
        raise ValueError(f"Invalid anchor: {exc}") from exc

    truncated = len(anchors) > MAX_PER_KIND
    anchors = anchors[:MAX_PER_KIND]

    macs: set[str] = {
        str(a.mac_address).lower() for a in anchors if not is_shared_mac(str(a.mac_address or ""))
    }
    if mac:
        macs.add(canonicalize_mac(mac))
    names: set[str] = {_norm_name(a.fqdn) for a in anchors if a.fqdn}
    if hostname and "." in hostname:
        names.add(_norm_name(hostname))
    names.discard("")
    # What the ANCHOR itself names; ``macs`` / ``names`` grow with the expansion.
    anchor_ids = {a.id for a in anchors}
    anchor_macs = set(macs)
    anchor_names = set(names)
    # One explicit address is a confident anchor; a name / IP / MAC that matches
    # several (a name reused in two spaces, an IP in two VRFs) is not.
    confident = address_id is not None or len(anchors) == 1

    # One-hop expansion over the shared MAC / FQDN.
    expand = []
    if macs:
        expand.append(IPAddress.mac_address.in_(macs))
    if names:
        expand.append(func.lower(IPAddress.fqdn).in_(_name_variants(names)))
    addresses: dict[uuid.UUID, IPAddress] = {a.id: a for a in anchors}
    if expand:
        rows = (
            await db.execute(
                select(IPAddress)
                .where(or_(*expand), IPAddress.status != "orphan", live_subnet_clause())
                .limit(MAX_PER_KIND + 1)
            )
        ).scalars()
        for row in rows:
            addresses.setdefault(row.id, row)
    if len(addresses) > MAX_PER_KIND:
        truncated = True

    # Rows in a subnet the caller cannot read are not theirs to see.
    visible = [
        a for a in addresses.values() if user_has_permission(user, "read", "subnet", a.subnet_id)
    ]
    visible.sort(key=lambda a: (ipaddress.ip_address(_addr_str(a)).version, _addr_str(a)))
    subnets = {
        s.id: s
        for s in (
            await db.execute(select(Subnet).where(Subnet.id.in_({a.subnet_id for a in visible})))
        ).scalars()
    }

    items: list[FootprintItem] = []
    for a in visible:
        subnet = subnets.get(a.subnet_id)
        anchored = a.id in anchor_ids
        owner = owning_integration(a)
        locked = None
        if owner is not None:
            locked = f"Owned by the {owner} integration; the next sync would re-create it."
        elif a.auto_from_lease:
            locked = "Mirrors a dynamic DHCP lease; release the lease at the DHCP server."
        items.append(
            FootprintItem(
                kind=KIND_ADDRESS,
                id=str(a.id),
                label=_addr_str(a),
                detail=" · ".join(
                    p for p in (a.fqdn or a.hostname, str(a.mac_address or ""), a.status) if p
                ),
                relation=(
                    "selected address"
                    if anchored
                    else (
                        "same MAC"
                        if a.mac_address and str(a.mac_address).lower() in macs
                        else "same name"
                    )
                ),
                version=_version(a),
                default_selected=anchored and confident,
                warning=(
                    None
                    if anchored and confident
                    else (
                        "Found through a shared MAC or name; it may belong to another host."
                        if not anchored
                        else "Several addresses match this anchor; tick the right one."
                    )
                ),
                selectable=locked is None,
                refusal=locked,
                refusal_kind="locked" if locked else None,
                context={
                    "subnet_id": str(a.subnet_id),
                    "subnet": str(subnet.network) if subnet is not None else "",
                },
            )
        )
        names.update({_norm_name(a.fqdn)} - {""})
    addr_ids = {a.id for a in visible}
    addr_strs = {_addr_str(a) for a in visible}
    item_for_addr = {a.id: str(a.id) for a in visible}

    if user_has_permission(user, "read", "dns_record"):
        items.extend(
            await _gather_records(
                db, addr_ids, addr_strs, names, item_for_addr, visible, anchor_ids, anchor_names
            )
        )
    if user_has_permission(user, "read", "dhcp_static"):
        items.extend(
            await _gather_statics(
                db, visible, addr_strs, macs, item_for_addr, anchor_ids, anchor_macs
            )
        )
    if user_has_permission(user, "read", "dhcp_mac_block") and macs:
        for blk in (
            await db.execute(
                select(DHCPMACBlock).where(DHCPMACBlock.mac_address.in_(macs)).limit(MAX_PER_KIND)
            )
        ).scalars():
            items.append(
                FootprintItem(
                    kind=KIND_MAC_BLOCK,
                    id=str(blk.id),
                    label=str(blk.mac_address),
                    detail=f"{blk.reason}" + (f" · {blk.description}" if blk.description else ""),
                    relation="MAC block on the host's MAC",
                    version=_version(blk),
                    recoverable=False,
                    default_selected=str(blk.mac_address).lower() in anchor_macs and confident,
                    warning=(
                        None
                        if str(blk.mac_address).lower() in anchor_macs and confident
                        else "On a MAC found through the expansion, not the selected host's own."
                    ),
                    context={"group_id": str(blk.group_id)},
                )
            )

    note = None if items else "Nothing readable matches this host."
    return Footprint(items=items, truncated=truncated, note=note)


async def _gather_records(
    db: AsyncSession,
    addr_ids: set[uuid.UUID],
    addr_strs: set[str],
    names: set[str],
    item_for_addr: dict[uuid.UUID, str],
    addresses: list[IPAddress],
    anchor_ids: set[uuid.UUID],
    anchor_names: set[str],
) -> list[FootprintItem]:
    anchor_strs = {_addr_str(a) for a in addresses if a.id in anchor_ids}
    anchor_variants = _name_variants(anchor_names)
    variants = _name_variants(names)
    ptr_names = {ipaddress.ip_address(s).reverse_pointer.lower() for s in addr_strs}
    ptr_variants = _name_variants(ptr_names)
    conds: list[ColumnElement[bool]] = []
    if addr_ids:
        conds.append(DNSRecord.ip_address_id.in_(addr_ids))
    if addr_strs:
        conds.append(
            and_(DNSRecord.record_type.in_(_ADDRESS_RECORD_TYPES), DNSRecord.value.in_(addr_strs))
        )
        conds.append(
            and_(
                DNSRecord.record_type == "PTR",
                func.lower(DNSRecord.fqdn).in_(ptr_variants),
            )
        )
    if variants:
        conds.append(
            and_(
                DNSRecord.record_type.in_(_ADDRESS_RECORD_TYPES + ("CNAME",)),
                func.lower(DNSRecord.fqdn).in_(variants),
            )
        )
        conds.append(
            and_(
                DNSRecord.record_type.in_(_TARGET_RECORD_TYPES + ("PTR",)),
                func.lower(DNSRecord.value).in_(variants),
            )
        )
    if not conds:
        return []
    rows = (
        await db.execute(
            select(DNSRecord, DNSZone)
            .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
            .where(or_(*conds))
            .order_by(DNSZone.name, DNSRecord.fqdn, DNSRecord.record_type)
            .limit(MAX_PER_KIND)
        )
    ).all()
    out: list[FootprintItem] = []
    for rec, zone in rows:
        owner = item_for_addr.get(rec.ip_address_id) if rec.ip_address_id else None
        if owner is not None:
            relation = "record the address owns"
        elif rec.record_type in _TARGET_RECORD_TYPES:
            relation = f"{rec.record_type} pointing at the host"
        elif rec.record_type == "PTR":
            relation = "PTR for the host"
        else:
            relation = "record for the host"
        owned_elsewhere = dns_record_owned_elsewhere(rec)
        # Ticked at first only when it belongs to the ANCHOR's own address or
        # name. A CNAME / SRV / MX pointing at the host is somebody else's
        # record (other services may resolve through it), and a record that
        # belongs only to an expanded address is another host's until proven.
        points_at = rec.record_type in _TARGET_RECORD_TYPES and (
            (rec.value or "").strip().lower() in anchor_variants
            or (rec.value or "").strip().lower() in _name_variants(names)
        )
        own_anchor = (
            (rec.ip_address_id in anchor_ids)
            or (rec.record_type in _ADDRESS_RECORD_TYPES and rec.value in anchor_strs)
            or (
                rec.record_type in _ADDRESS_RECORD_TYPES + ("PTR", "CNAME")
                and (rec.fqdn or "").lower() in anchor_variants
            )
            or (rec.record_type == "PTR" and (rec.fqdn or "").lower() in _anchor_ptrs(anchor_strs))
        )
        if points_at:
            warn: str | None = (
                f"A {rec.record_type} that points at this host. Other services may resolve "
                "through it; remove it only if the target is going away for good."
            )
        elif not own_anchor:
            warn = "Belongs to an address found through a shared MAC or name, not the selected one."
        else:
            warn = None
        out.append(
            FootprintItem(
                kind=KIND_RECORD,
                id=str(rec.id),
                label=f"{rec.fqdn or rec.name} {rec.record_type}",
                detail=f"{rec.value} · zone {zone.name}",
                relation=relation,
                version=_version(rec),
                implicit_with=owner,
                selectable=not owned_elsewhere,
                refusal=(
                    "Managed by an integration, a DNS pool or ACME; its owner re-creates it."
                    if owned_elsewhere
                    else None
                ),
                refusal_kind="locked" if owned_elsewhere else None,
                default_selected=warn is None,
                warning=warn,
                context={"zone_id": str(zone.id), "group_id": str(zone.group_id)},
            )
        )
    return out


async def _gather_statics(
    db: AsyncSession,
    addresses: list[IPAddress],
    addr_strs: set[str],
    macs: set[str],
    item_for_addr: dict[uuid.UUID, str],
    anchor_ids: set[uuid.UUID],
    anchor_macs: set[str],
) -> list[FootprintItem]:
    anchor_strs = {_addr_str(a) for a in addresses if a.id in anchor_ids}
    back_ids: dict[str, uuid.UUID] = {}
    for a in addresses:
        if a.static_assignment_id:
            back_ids[a.static_assignment_id] = a.id
    conds: list[ColumnElement[bool]] = []
    if item_for_addr:
        conds.append(DHCPStaticAssignment.ip_address_id.in_(set(item_for_addr)))
    if back_ids:
        conds.append(cast(DHCPStaticAssignment.id, String).in_(set(back_ids)))
    if addr_strs:
        conds.append(cast(DHCPStaticAssignment.ip_address, String).in_(addr_strs))
    if macs:
        conds.append(DHCPStaticAssignment.mac_address.in_(macs))
    if not conds:
        return []
    rows = (
        await db.execute(
            select(DHCPStaticAssignment, DHCPScope)
            .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
            .where(or_(*conds))
            .limit(MAX_PER_KIND)
        )
    ).all()
    out: list[FootprintItem] = []
    for st, scope in rows:
        owner_id = st.ip_address_id if st.ip_address_id in item_for_addr else None
        if owner_id is None:
            owner_id = back_ids.get(str(st.id))
        mine = (
            st.ip_address_id in anchor_ids
            or (owner_id in anchor_ids if owner_id else False)
            or str(st.ip_address) in anchor_strs
            or (st.mac_address is not None and str(st.mac_address).lower() in anchor_macs)
        )
        out.append(
            FootprintItem(
                kind=KIND_STATIC,
                default_selected=mine,
                warning=(
                    None
                    if mine
                    else "Belongs to an address found through a shared MAC or name, "
                    "not the selected one."
                ),
                id=str(st.id),
                label=f"{st.mac_address or st.client_id or st.duid} → {st.ip_address}",
                detail=st.hostname or "",
                relation=(
                    "reservation the address owns" if owner_id else "reservation for the host"
                ),
                version=_version(st),
                recoverable=False,
                implicit_with=item_for_addr.get(owner_id) if owner_id else None,
                context={"scope_id": str(scope.id), "group_id": str(scope.group_id)},
            )
        )
    return out


def _anchor_ptrs(addr_strs: set[str]) -> set[str]:
    out = {ipaddress.ip_address(s).reverse_pointer.lower() for s in addr_strs}
    return _name_variants(out)
