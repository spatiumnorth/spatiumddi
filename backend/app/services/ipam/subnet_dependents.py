"""Rows keyed to a subnet that a split / merge must carry or name (#3957).

Split and merge build NEW subnet rows and delete the old ones. Rows hanging
off the old subnet by ``ON DELETE CASCADE`` (address sets, the OT zone) went
with it, and the ``ON DELETE SET NULL`` links (circuit ends, NAT internal
subnet, BACnet / DICOM device subnet, overlay-site loopback, the auto reverse
zone's link) were silently cut. The address rows, DNS bindings and DHCP scope
are handled by the services themselves; everything else lives here, once, so
both services and both previews agree.

Policy:

* Address sets: kept, with their id (RBAC grants name the set by id). A split
  keeps a set whole on the child holding it; a contiguous set straddling a
  child boundary is clipped per child (the original row keeps the first
  piece), an explicit set is partitioned by child. A merge re-points every set
  to the merged subnet; two sets with one name would violate
  ``uq_address_set_subnet_name`` so that is a merge conflict.
* OT zone: a split puts the zone on every child (the original row on the
  first); a merge keeps one zone, and refuses when the sources carry zones at
  different Purdue levels.
* Links: re-pointed. A merge targets the merged subnet exactly; a split has
  only the parent's network address to go on, so they follow the first child
  and the preview says so.

* Network-service attachments (#5158): a service resource row names the subnet
  by id with no FK. A split copies it onto every child (the row itself goes to
  the first); a merge keeps one per service on the merged subnet.

* Wake-on-LAN schedules (#5374): the target selector names subnets by id in a
  JSONB list with no FK. A split replaces the parent's id with every child's;
  a merge replaces the sources' ids with the merged subnet's.

* E911 location bindings keyed to the subnet (#3899): a split keeps the binding
  on the first child and copies it onto every other, since every device in the
  parent keeps its location; a merge keeps one binding when the sources agree
  on the location and refuses when they name different ones. Bindings on
  address rows travel with the rows.

Not handled (a reconciler / ingest owns them): PAN-OS and BGP looking-glass
subnet matches, which are re-derived.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import user_has_permission
from app.models.address_set import AddressSet
from app.models.auth import APIToken, Role, User
from app.models.bacnet import BACnetDevice
from app.models.circuit import Circuit
from app.models.dicom import DICOMApplicationEntity
from app.models.dns import DNSZone
from app.models.e911 import ERLBinding
from app.models.ipam import NATMapping
from app.models.lorawan import LoRaWANGateway
from app.models.network_service import NetworkServiceResource
from app.models.ot import OTZone
from app.models.overlay import OverlaySite
from app.models.time_bound_grant import TimeBoundGrant
from app.models.wol_schedule import WolSchedule
from app.services.dns.sync_check import reverse_zone_network
from app.services.feature_modules import is_module_enabled

# (label, plural label, model, column) for every SET NULL link we re-point.
LINKS: tuple[tuple[str, str, Any, str], ...] = (
    ("circuit A-end", "circuit A-ends", Circuit, "a_end_subnet_id"),
    ("circuit Z-end", "circuit Z-ends", Circuit, "z_end_subnet_id"),
    ("NAT mapping", "NAT mappings", NATMapping, "internal_subnet_id"),
    ("BACnet device", "BACnet devices", BACnetDevice, "subnet_id"),
    ("DICOM application entity", "DICOM application entities", DICOMApplicationEntity, "subnet_id"),
    ("LoRaWAN gateway", "LoRaWAN gateways", LoRaWANGateway, "subnet_id"),
    ("overlay site loopback", "overlay site loopbacks", OverlaySite, "loopback_subnet_id"),
    ("auto reverse zone link", "auto reverse zone links", DNSZone, "linked_subnet_id"),
)


@dataclass
class Dependents:
    address_sets: list[AddressSet] = field(default_factory=list)
    ot_zones: list[OTZone] = field(default_factory=list)
    e911_bindings: list[ERLBinding] = field(default_factory=list)
    # Network-service attachments (#5158): no FK, so nothing cut them for us.
    service_attachments: list[NetworkServiceResource] = field(default_factory=list)
    # Wake-on-LAN schedules (#5374) whose subnet-mode selector names the subnet.
    wol_schedules: list[WolSchedule] = field(default_factory=list)
    links: dict[str, int] = field(default_factory=dict)
    # Grants (role permissions, API-token grants, live time-bound grants) that
    # name the subnet(s) by id, keyed by resource_type.
    subnet_grants: int = 0


def _count_links(dep: Dependents) -> str:
    """The counted links as the split and merge warnings list them, plural and all."""
    plurals = {label: plural for label, plural, _model, _col in LINKS}
    return ", ".join(f"{n} {k if n == 1 else plurals[k]}" for k, n in sorted(dep.links.items()))


async def load_dependents(db: AsyncSession, subnet_ids: list[uuid.UUID]) -> Dependents:
    out = Dependents()
    out.address_sets = list(
        (await db.execute(select(AddressSet).where(AddressSet.subnet_id.in_(subnet_ids))))
        .scalars()
        .all()
    )
    out.ot_zones = list(
        (await db.execute(select(OTZone).where(OTZone.subnet_id.in_(subnet_ids)))).scalars().all()
    )
    out.e911_bindings = list(
        (await db.execute(select(ERLBinding).where(ERLBinding.subnet_id.in_(subnet_ids))))
        .scalars()
        .all()
    )
    out.service_attachments = list(
        (
            await db.execute(
                select(NetworkServiceResource)
                .where(NetworkServiceResource.resource_kind == "subnet")
                .where(NetworkServiceResource.resource_id.in_(subnet_ids))
            )
        )
        .scalars()
        .all()
    )
    wanted = {str(i) for i in subnet_ids}
    out.wol_schedules = [
        sch
        for sch in (await db.execute(select(WolSchedule))).scalars().all()
        if wanted & set(_selector_subnet_ids(sch))
    ]
    out.subnet_grants = await count_grants(db, "subnet", [str(i) for i in subnet_ids])
    for label, _plural, model, col in LINKS:
        n = (
            await db.scalar(
                select(func.count()).select_from(model).where(getattr(model, col).in_(subnet_ids))
            )
        ) or 0
        if n:
            out.links[label] = out.links.get(label, 0) + int(n)
    return out


def _selector_subnet_ids(sch: WolSchedule) -> list[str]:
    raw = (sch.target_selector or {}).get("subnet_ids")
    return [str(x) for x in raw] if isinstance(raw, list) else []


async def may_name_wake_schedules(db: AsyncSession, user: User) -> bool:
    """Whether a preview may name the Wake-on-LAN schedules it counts: the
    Wake Scheduler is on, and its own read routes would admit the caller."""
    if not any(user_has_permission(user, "read", t) for t in ("wol_schedule", "use_network_tools")):
        return False
    return await is_module_enabled(db, "tools.wake_scheduler")


def _wol_subject(dep: Dependents, named: bool) -> str:
    """How a preview warning refers to the schedules: the count, with their
    names for a caller who may read them."""
    names = f" ({_wol_names(dep)})" if named else ""
    return f"{len(dep.wol_schedules)} Wake-on-LAN schedule(s){names}"


def _wol_names(dep: Dependents, limit: int = 10) -> str:
    """Quoted schedule names for the preview warnings (#5615), capped."""
    names = sorted(f'"{sch.name}"' for sch in dep.wol_schedules)
    shown = ", ".join(names[:limit])
    if len(names) > limit:
        shown += f", and {len(names) - limit} more"
    return shown


def _retarget_wol(dep: Dependents, mapping: dict[str, list[str]]) -> None:
    """Swap each old subnet id in the schedules' selectors for its new ids."""
    for sch in dep.wol_schedules:
        new: list[str] = []
        for sid in _selector_subnet_ids(sch):
            for n in mapping.get(sid, [sid]):
                if n not in new:
                    new.append(n)
        # A fresh dict: the JSONB column does not track in-place mutation.
        sch.target_selector = {**(sch.target_selector or {}), "subnet_ids": new}


def _entry_matches(entry: Any, rtype: str, ids: Any) -> bool:
    return (
        isinstance(entry, dict)
        and entry.get("resource_type") == rtype
        and str(entry.get("resource_id") or "") in ids
    )


async def count_grants(db: AsyncSession, rtype: str, ids: list[str]) -> int:
    """How many grants name one of ``ids`` as a ``rtype`` resource_id."""
    n = 0
    for (perms,) in (await db.execute(select(Role.permissions))).all():
        n += sum(1 for e in perms or [] if _entry_matches(e, rtype, ids))
    for (grants,) in (await db.execute(select(APIToken.resource_grants))).all():
        n += sum(1 for e in grants or [] if _entry_matches(e, rtype, ids))
    n += (
        await db.scalar(
            select(func.count())
            .select_from(TimeBoundGrant)
            .where(
                TimeBoundGrant.resource_type == rtype,
                TimeBoundGrant.resource_id.in_(ids),
                TimeBoundGrant.revoked_at.is_(None),
            )
        )
    ) or 0
    return n


def _extend_list(entries: list[Any], rtype: str, mapping: dict[str, list[str]]) -> list[Any]:
    out = list(entries)
    have = {
        (e.get("action"), e.get("resource_type"), str(e.get("resource_id") or ""))
        for e in entries
        if isinstance(e, dict)
    }
    for e in entries:
        if not _entry_matches(e, rtype, mapping):
            continue
        for new_id in mapping[str(e.get("resource_id"))]:
            key = (e.get("action"), rtype, new_id)
            if key not in have:
                have.add(key)
                out.append({**e, "resource_id": new_id})
    return out


async def grant_also_to(db: AsyncSession, rtype: str, mapping: dict[str, list[str]]) -> None:
    """Add a grant on each new id wherever one names the old id.

    Only for new rows whose scope is a SUBSET of the old one (a split's
    children, a divided set's pieces): the holder keeps exactly what they had.
    The old entry stays; it matches nothing once the old row is gone.
    """
    if not mapping:
        return
    for role in (await db.execute(select(Role))).scalars().all():
        new = _extend_list(role.permissions or [], rtype, mapping)
        if len(new) != len(role.permissions or []):
            role.permissions = new
    for tok in (await db.execute(select(APIToken))).scalars().all():
        if tok.resource_grants:
            new = _extend_list(tok.resource_grants, rtype, mapping)
            if len(new) != len(tok.resource_grants):
                tok.resource_grants = new
    rows = (
        (
            await db.execute(
                select(TimeBoundGrant).where(
                    TimeBoundGrant.resource_type == rtype,
                    TimeBoundGrant.resource_id.in_(list(mapping)),
                    TimeBoundGrant.revoked_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    for g in rows:
        for new_id in mapping[str(g.resource_id)]:
            db.add(
                TimeBoundGrant(
                    group_id=g.group_id,
                    action=g.action,
                    resource_type=rtype,
                    resource_id=new_id,
                    expires_at=g.expires_at,
                    reason=g.reason,
                    granted_by_user_id=g.granted_by_user_id,
                )
            )


def _ip(value: Any) -> Any:
    return ipaddress.ip_address(str(value))


def _child_at(value: Any, child_nets: list[Any]) -> int:
    """The position of an address among a split's children, which are all one
    size, adjacent and in address order. Out of range for an address outside."""
    first = child_nets[0]
    return (int(value) - int(first.network_address)) // int(first.num_addresses)


def _set_pieces(aset: AddressSet, child_nets: list[Any]) -> list[tuple[int, dict[str, Any]]]:
    """Per child index, the range fields of this set clipped to that child."""
    pieces: list[tuple[int, dict[str, Any]]] = []
    version = child_nets[0].version
    if aset.range_kind == "explicit":
        buckets: dict[int, list[str]] = {}
        for raw in aset.explicit_addresses or []:
            try:
                addr = _ip(raw)
            except ValueError:
                continue
            i = _child_at(addr, child_nets)
            if addr.version == version and 0 <= i < len(child_nets):
                buckets.setdefault(i, []).append(str(raw))
        for i in sorted(buckets):
            pieces.append((i, {"explicit_addresses": buckets[i]}))
        return pieces
    if aset.start_address is None or aset.end_address is None:
        return [(0, {})]
    start, end = _ip(aset.start_address), _ip(aset.end_address)
    if start.version != version:
        return pieces
    lo_i = max(0, _child_at(start, child_nets))
    hi_i = min(len(child_nets) - 1, _child_at(end, child_nets))
    for i in range(lo_i, hi_i + 1):
        net = child_nets[i]
        lo, hi = max(start, net[0]), min(end, net[-1])
        if lo <= hi:
            pieces.append((i, {"start_address": str(lo), "end_address": str(hi)}))
    return pieces


def split_warnings(
    dep: Dependents, child_nets: list[Any], *, name_schedules: bool = False
) -> list[str]:
    out: list[str] = []
    if dep.address_sets:
        multi = sum(1 for a in dep.address_sets if len(_set_pieces(a, child_nets)) > 1)
        msg = (
            f"{len(dep.address_sets)} address set(s) on the parent move onto the child "
            "that holds their addresses, keeping their id and access grants."
        )
        if multi:
            msg += (
                f" {multi} span more than one child and are divided: the original set "
                "keeps the first piece and each other child gets a copy of the rest "
                "(with the same access grants copied onto it)."
            )
        out.append(msg)
    if dep.ot_zones:
        out.append(
            "The parent's OT zone (Purdue level and cell) is kept on the first child "
            "and copied onto every other child."
        )
    if dep.e911_bindings:
        out.append(
            "The parent's E911 location binding is kept on the first child and copied "
            "onto every other child, so devices there keep their dispatchable location."
        )
    if dep.service_attachments:
        out.append(
            f"{len(dep.service_attachments)} network service attachment(s) on the parent "
            "are moved onto every child, so each service keeps the address space."
        )
    if dep.wol_schedules:
        out.append(
            f"{_wol_subject(dep, name_schedules)} target "
            "the parent subnet; "
            "they are re-pointed to every child so they keep waking the same hosts."
        )
    if dep.subnet_grants:
        out.append(
            f"{dep.subnet_grants} permission grant(s) name the parent subnet; they are "
            "copied onto every child so the holders keep their access."
        )
    if dep.links:
        what = _count_links(dep)
        out.append(
            f"Links to the parent ({what}) are re-pointed to the first child "
            "(an auto reverse zone goes to the child it covers); review them afterwards."
        )
    return out


async def carry_for_split(
    db: AsyncSession, parent_id: uuid.UUID, child_nets: list[Any], children: list[Any]
) -> tuple[int, int]:
    """Carry the parent's dependents onto the children.

    Returns how many network-service attachments and Wake-on-LAN schedules
    were carried, for the split's summary (and so its audit row).
    """
    dep = await load_dependents(db, [parent_id])
    set_copies: dict[str, list[str]] = {}
    for aset in dep.address_sets:
        pieces = _set_pieces(aset, child_nets)
        if not pieces:  # nothing of it falls in a child: keep it on the first
            aset.subnet_id = children[0].id
            continue
        for n, (idx, fields) in enumerate(pieces):
            if n == 0:
                aset.subnet_id = children[idx].id
                for k, v in fields.items():
                    setattr(aset, k, v)
                continue
            copy = AddressSet(
                name=aset.name,
                description=aset.description,
                subnet_id=children[idx].id,
                customer_id=aset.customer_id,
                site_id=aset.site_id,
                range_kind=aset.range_kind,
                start_address=fields.get("start_address"),
                end_address=fields.get("end_address"),
                explicit_addresses=fields.get("explicit_addresses", []),
                tags=dict(aset.tags or {}),
                custom_fields=dict(aset.custom_fields or {}),
            )
            db.add(copy)
            await db.flush()
            set_copies.setdefault(str(aset.id), []).append(str(copy.id))
    for binding in dep.e911_bindings:
        for child in children[1:]:
            db.add(
                ERLBinding(
                    erl_id=binding.erl_id,
                    rule_kind=binding.rule_kind,
                    subnet_id=child.id,
                    is_active=binding.is_active,
                    notes=binding.notes,
                )
            )
        binding.subnet_id = children[0].id
    for zone in dep.ot_zones:
        for child in children[1:]:
            db.add(
                OTZone(
                    subnet_id=child.id,
                    purdue_level=zone.purdue_level,
                    cell_area=zone.cell_area,
                    name=zone.name,
                    description=zone.description,
                    tags=dict(zone.tags or {}),
                )
            )
        zone.subnet_id = children[0].id
    for att in dep.service_attachments:
        for child in children[1:]:
            db.add(
                NetworkServiceResource(
                    service_id=att.service_id,
                    resource_kind="subnet",
                    resource_id=child.id,
                    role=att.role,
                )
            )
        att.resource_id = children[0].id
    _retarget_wol(dep, {str(parent_id): [str(c.id) for c in children]})
    await db.flush()
    await _split_reverse_zone_links(db, parent_id, child_nets, children)
    await _repoint_links(db, [parent_id], children[0].id)
    # Delegations follow: a copy covers part of the original's range, and each
    # child part of the parent's, so the holder keeps what they had.
    await grant_also_to(db, "address_set", set_copies)
    await grant_also_to(db, "subnet", {str(parent_id): [str(c.id) for c in children]})
    return len(dep.service_attachments), len(dep.wol_schedules)


async def _split_reverse_zone_links(
    db: AsyncSession, parent_id: uuid.UUID, child_nets: list[Any], children: list[Any]
) -> None:
    """Hand each reverse zone linked to the parent to the child whose network
    overlaps the zone (its name says which), not all to the first child: a
    child delete retires the zones linked to it, and a zone a live sibling
    still lives in must stay linked to that sibling (#5669). A zone no child
    overlaps stays with the generic rule (the first child)."""
    zones = (
        await db.execute(
            select(DNSZone.id, DNSZone.name)
            .where(DNSZone.linked_subnet_id == parent_id)
            .execution_options(include_deleted=True)
        )
    ).all()
    for zone_id, zone_name in zones:
        covered = reverse_zone_network(zone_name)
        if covered is None:
            continue
        # The first child the zone overlaps: the one holding its first
        # address, or the first of all when the zone starts below the parent.
        i = max(0, _child_at(covered.network_address, child_nets))
        if i < len(children) and child_nets[i].version == covered.version:
            if child_nets[i].overlaps(covered):
                child = children[i]
                # A set-based UPDATE like _repoint_links, not an ORM write: the
                # audit-chain lock is already held here, and a zone row flushed
                # after it is the #3503 lock-order violation.
                await db.execute(
                    update(DNSZone)
                    .where(DNSZone.id == zone_id)
                    .values(linked_subnet_id=child.id)
                    .execution_options(synchronize_session=False, include_deleted=True)
                )


async def _repoint_links(db: AsyncSession, old_ids: list[uuid.UUID], new_id: uuid.UUID) -> None:
    for _label, _plural, model, col in LINKS:
        await db.execute(
            update(model)
            .where(getattr(model, col).in_(old_ids))
            .values({col: new_id})
            .execution_options(synchronize_session=False, include_deleted=True)
        )


def merge_conflicts(dep: Dependents) -> list[tuple[str, str]]:
    """(type, detail) conflicts a merge cannot resolve on its own."""
    out: list[tuple[str, str]] = []
    names: dict[str, int] = {}
    for a in dep.address_sets:
        names[a.name] = names.get(a.name, 0) + 1
    dup = sorted(n for n, c in names.items() if c > 1)
    if dup:
        out.append(
            (
                "address_set_name_conflict",
                "Address sets with the same name exist on more than one source "
                f"subnet ({', '.join(dup)}). Rename them first.",
            )
        )
    levels = {str(z.purdue_level) for z in dep.ot_zones}
    if len(levels) > 1:
        out.append(
            (
                "ot_zone_level_conflict",
                "The source subnets have OT zones at different Purdue levels "
                f"({', '.join(sorted(levels))}); a merged subnet has one. "
                "Re-zone them to one level first.",
            )
        )
    erls = {b.erl_id for b in dep.e911_bindings}
    if len(erls) > 1:
        out.append(
            (
                "e911_binding_conflict",
                "The source subnets are bound to different E911 locations; a merged "
                "subnet has one. Remove or align the bindings (Network > E911 > "
                "Bindings) first.",
            )
        )
    return out


def merge_warnings(dep: Dependents, *, name_schedules: bool = False) -> list[str]:
    out: list[str] = []
    if dep.address_sets:
        out.append(
            f"{len(dep.address_sets)} address set(s) on the sources move onto the "
            "merged subnet, keeping their id and access grants."
        )
    if len(dep.ot_zones) == 1:
        out.append("The OT zone (Purdue level and cell) moves onto the merged subnet.")
    elif len(dep.ot_zones) > 1:
        out.append(
            f"{len(dep.ot_zones)} OT zones at the same Purdue level are folded into "
            "one on the merged subnet (the target's, else the first); the others' "
            "name and cell are dropped."
        )
    if dep.e911_bindings:
        out.append(
            "The sources' E911 location binding moves onto the merged subnet, so every "
            "device in it, including those from a source that had none, gets that location."
        )
    if dep.service_attachments:
        out.append(
            "Network service attachments on the sources move onto the merged subnet "
            "(a service attached to several sources keeps one attachment)."
        )
    if dep.wol_schedules:
        out.append(
            f"{_wol_subject(dep, name_schedules)} target "
            "a source subnet; "
            "they are re-pointed to the merged subnet."
        )
    if dep.subnet_grants:
        out.append(
            f"{dep.subnet_grants} permission grant(s) (role, API token or time-bound) name a "
            "source subnet by id and are NOT carried: the merged subnet is wider than "
            "any one source, so copying them would widen access. Those holders lose access "
            "to it; re-grant on the merged subnet afterwards if intended."
        )
    if dep.links:
        what = _count_links(dep)
        out.append(f"Links to the sources ({what}) are re-pointed to the merged subnet.")
    return out


async def carry_for_merge(
    db: AsyncSession, source_ids: list[uuid.UUID], target_id: uuid.UUID, merged_id: uuid.UUID
) -> tuple[int, int]:
    """Carry the sources' dependents onto the merged subnet.

    Returns how many services keep an attachment on the merged subnet and how
    many Wake-on-LAN schedules were re-pointed, for the merge's summary (and
    so its audit row).
    """
    dep = await load_dependents(db, source_ids)
    for aset in dep.address_sets:
        aset.subnet_id = merged_id
    keep = next((z for z in dep.ot_zones if z.subnet_id == target_id), None) or (
        dep.ot_zones[0] if dep.ot_zones else None
    )
    for zone in dep.ot_zones:
        if zone is not keep:
            await db.delete(zone)
    await db.flush()
    if keep is not None:
        keep.subnet_id = merged_id
    await db.flush()
    # One location (merge_conflicts refused differing ones): keep the target's
    # binding, else the first, and drop the duplicates.
    kept = next((b for b in dep.e911_bindings if b.subnet_id == target_id), None) or (
        dep.e911_bindings[0] if dep.e911_bindings else None
    )
    for binding in dep.e911_bindings:
        if binding is not kept:
            await db.delete(binding)
    await db.flush()
    if kept is not None:
        kept.subnet_id = merged_id
    await db.flush()
    # One attachment per service (uq on service/kind/resource): keep the
    # target's, so its role survives, else the first; drop the duplicates.
    kept_att: dict[uuid.UUID, NetworkServiceResource] = {}
    for att in sorted(dep.service_attachments, key=lambda a: a.resource_id != target_id):
        kept_att.setdefault(att.service_id, att)
    for att in dep.service_attachments:
        if kept_att[att.service_id] is not att:
            await db.delete(att)
    await db.flush()
    for att in kept_att.values():
        att.resource_id = merged_id
    _retarget_wol(dep, {str(i): [str(merged_id)] for i in source_ids})
    await db.flush()
    await _repoint_links(db, source_ids, merged_id)
    return len(kept_att), len(dep.wol_schedules)
