"""IPAM ↔ DNS reconciliation: detect and fix drift between IPAM-allocated IPs
and the DNS records IPAM is supposed to be managing for them.

Drift buckets:

- **missing**:    IPAM expects an A or PTR record (allocated IP with hostname
                  + an effective forward/reverse zone), but no record exists
                  (either ``ip.dns_record_id`` is NULL, or it points to a row
                  that was deleted out-of-band). Not an ``available`` address
                  still carrying a released client's MAC or DUID, which is
                  listed in ``held_back`` instead (#6134); the commit creates no
                  record for it either (#6306).
- **mismatched**: A record exists for the IP but its name/value differs from
                  what IPAM would create today (e.g. hostname was renamed but
                  the record didn't update, or someone edited the record
                  manually in BIND). Also a CNAME alias whose target is a
                  name the address no longer has (#6028), unless an operator
                  pointed it elsewhere.
- **stale**:      A DNSRecord exists with ``auto_generated=True`` and an
                  ``ip_address_id`` that no longer points at a live address in
                  this subnet. Most commonly: the IPAddress was deleted but
                  the record was left behind by an earlier code path. Such an
                  orphan is this subnet's only when the address it is for
                  lies inside the subnet (#2577) — its zone is shared.

The compute function is read-only. Apply happens via ``_sync_dns_record`` in
the IPAM router (for create/update) or direct row delete (for stale).
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import Literal

import structlog
from sqlalchemy import ColumnElement, String, and_, any_, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import host_in_zone_error, publishable_host_owner_error
from app.models.dns import DNSRecord, DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dns.alias_targets import (
    cname_alias_target,
    fqdn_key,
    hand_edited_values,
    host_names,
)
from app.services.dns.record_identity import (
    address_value_key,
    ptr_target_key,
    zone_target_readings,
)
from app.services.integration_ownership import dns_record_owned_elsewhere
from app.services.ipam.zone_binding import stored_uuid_list, stored_zone_uuid
from app.services.tenancy import every_tenant

logger = structlog.get_logger(__name__)

# ── Drift report dataclasses ─────────────────────────────────────────────────


@dataclass
class MissingItem:
    ip_id: uuid.UUID
    ip_address: str
    hostname: str
    record_type: Literal["A", "AAAA", "PTR"]
    expected_name: str
    expected_value: str
    zone_id: uuid.UUID
    zone_name: str
    # #6229 — another address has this name too. Set for the preview only
    # (``name_collisions.taken_record_keys``); applying is still allowed.
    name_taken: bool = False


@dataclass
class MismatchItem:
    record_id: uuid.UUID
    ip_id: uuid.UUID
    ip_address: str
    record_type: Literal["A", "AAAA", "PTR", "CNAME"]
    zone_id: uuid.UUID
    zone_name: str
    current_name: str
    current_value: str
    expected_name: str
    expected_value: str


@dataclass
class StaleItem:
    record_id: uuid.UUID
    record_type: str
    zone_id: uuid.UUID
    zone_name: str
    name: str
    value: str
    reason: str  # "ip-deleted" | "ip-orphan" | "no-hostname" | ...
    # The live IPAM row the record is attached to, when there is one (absent
    # for ``ip-deleted``). Lets a client mark that row's DNS state as pending
    # cleanup instead of "in sync" (#2101).
    ip_id: uuid.UUID | None = None
    # The host record (A / AAAA, not an alias) or PTR of a live address whose
    # name is blank. Such an address publishes nothing, so the scheduled sync
    # retracts these whatever ``dns_auto_sync_delete_stale`` says; every other
    # stale record (aliases included) stays under that setting.
    blank_name_host_record: bool = False


@dataclass
class BlockedItem:
    """An address whose name a CNAME holds (#6090): no record can be written
    there, so the sync offers nothing for it and removes nothing."""

    ip_id: uuid.UUID
    ip_address: str
    hostname: str
    zone_id: uuid.UUID
    zone_name: str
    reason: str
    # The name the address is still published under, when there is one.
    published_name: str | None = None


@dataclass
class HeldBackItem:
    """A released address whose name is not published automatically (#6134)."""

    ip_id: uuid.UUID
    ip_address: str
    hostname: str
    # Its host records exist and keep answering; False means they are not there.
    published: bool


@dataclass
class DriftReport:
    subnet_id: uuid.UUID
    forward_zone_id: uuid.UUID | None
    forward_zone_name: str | None
    reverse_zone_id: uuid.UUID | None
    reverse_zone_name: str | None
    missing: list[MissingItem] = field(default_factory=list)
    mismatched: list[MismatchItem] = field(default_factory=list)
    stale: list[StaleItem] = field(default_factory=list)
    blocked: list[BlockedItem] = field(default_factory=list)
    # Every reverse zone the subnet's addresses resolve to, in address order
    # (spatiumddi#1840: a /23 spans two, a /17 128). ``reverse_zone_id`` /
    # ``reverse_zone_name`` are the first of them, kept for older clients.
    reverse_zone_names: list[str] = field(default_factory=list)
    # #1932 — set when the subnet has no reverse zone because its DNS group
    # runs a cloud driver that has not opted in to auto-created reverse
    # zones: its PTRs are skipped, and this says why. None otherwise.
    reverse_zone_skipped_reason: str | None = None
    # #5661 — set when addresses sit in a forward zone served in every view
    # while their reverse zone is pinned to one view: the PTR answers there
    # only, and the other views get none. None otherwise.
    reverse_view_gap: str | None = None
    # #6882 — the reverse zones Sync DNS will create when it is applied.
    reverse_zones_to_create: list[str] = field(default_factory=list)
    # #6134 — free addresses still carrying a client's MAC or DUID. Not drift:
    # nothing is created or deleted for them, and the operator is told.
    held_back: list[HeldBackItem] = field(default_factory=list)
    # #6157 — the zones of the subnet still waiting to be created on their
    # agentless DNS server. Not drift: the records are right here and cannot be
    # published there. The router words them for its reader.
    pending_zones: list[DNSZone] = field(default_factory=list)
    # #6306 — the records of those addresses taken out of ``missing``, as
    # (ip_id, record_type, zone_id): the commit writes none of them. Not part
    # of any API response.
    held_back_records: list[tuple[uuid.UUID, str, uuid.UUID]] = field(default_factory=list)


# ── Effective DNS resolution (duplicated minimally to avoid a router import) ─


async def _effective_dns(db: AsyncSession, subnet: Subnet) -> tuple[list[str], uuid.UUID | None]:
    """Walk subnet → block ancestors → space, return
    ``(effective_dns_group_ids, effective_forward_zone_id)``.

    Ignoring the inherit flag here causes silent drift: a subnet flipped
    back to "inherit from parent" keeps pushing records to the server
    that was previously pinned on it. Don't bypass this helper.
    """
    if not subnet.dns_inherit_settings:
        zone_id = stored_zone_uuid(subnet.dns_zone_id)
        return (list(subnet.dns_group_ids or []), zone_id)

    current = await db.get(IPBlock, subnet.block_id) if subnet.block_id else None
    while current is not None:
        if not current.dns_inherit_settings:
            zone_id = stored_zone_uuid(current.dns_zone_id)
            return (list(current.dns_group_ids or []), zone_id)
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            space = await db.get(IPSpace, current.space_id)
            if space is None:
                break
            zone_id = stored_zone_uuid(space.dns_zone_id)
            return (list(space.dns_group_ids or []), zone_id)
    return ([], None)


async def bound_dns_groups(
    db: AsyncSession, subnet: Subnet
) -> tuple[set[uuid.UUID], DNSZone | None]:
    """The DNS groups ``subnet`` is bound to, and its effective forward zone.

    "Bound to" is every group subnet create can put the subnet's own reverse
    zone in (``reverse_zone.ensure_reverse_zones_for_subnet`` resolves it from
    the same fields): the effective groups, the group of the effective forward
    zone, and the subnet's OWN stored ``dns_group_ids`` and ``dns_zone_id``.
    The stored ones matter for a subnet created with a ``dns_group_id`` that
    still inherits: its effective DNS is empty, yet create made its reverse
    zone in that group (#5004 walk). The PTR pick and the reverse-zone hand-off
    both read this, so the two rules cannot drift apart.
    """
    group_ids, forward_zone_id = await _effective_dns(db, subnet)
    groups = set(stored_uuid_list(group_ids))
    groups.update(stored_uuid_list(getattr(subnet, "dns_group_ids", None) or []))
    forward_zone = await db.get(DNSZone, forward_zone_id) if forward_zone_id else None
    if forward_zone is not None:
        groups.add(forward_zone.group_id)
    stored_zone_id = stored_zone_uuid(getattr(subnet, "dns_zone_id", None))
    if stored_zone_id is not None and stored_zone_id != forward_zone_id:
        stored_group = (
            await db.execute(select(DNSZone.group_id).where(DNSZone.id == stored_zone_id))
        ).scalar_one_or_none()
        if stored_group is not None:
            groups.add(stored_group)
    return groups, forward_zone


async def _reverse_zone_groups_elsewhere(
    db: AsyncSession, subnet: Subnet, bound_groups: set[uuid.UUID]
) -> list[str]:
    """Names of the DNS groups NOT bound to ``subnet`` that hold a zone named as
    one of its reverse zones (#5692)."""
    # Local import: reverse_zone imports this module.
    from app.services.dns.reverse_zone import compute_reverse_zone_names

    try:
        names = compute_reverse_zone_names(str(subnet.network))
    except ValueError:
        return []
    rows = await db.execute(
        select(DNSServerGroup.name)
        .join(DNSZone, DNSZone.group_id == DNSServerGroup.id)
        .where(DNSZone.name.in_(names), DNSZone.group_id.notin_(bound_groups))
        .distinct()
        .order_by(DNSServerGroup.name)
    )
    return list(rows.scalars().all())


async def _effective_forward_zone_id(db: AsyncSession, subnet: Subnet) -> uuid.UUID | None:
    """Return the effective forward DNS zone UUID for a subnet, whatever the
    zone's type: it names the subnet's hosts. IPAM writes their A/AAAA records
    into it only if ``ipam_authors_zone`` says so (spatiumddi#1633)."""
    _, zone_id = await _effective_dns(db, subnet)
    return zone_id


def ipam_authors_zone(zone: DNSZone) -> bool:
    """Whether IPAM may write records into ``zone``: only a zone SpatiumDDI
    serves as primary (spatiumddi#1419).

    A forward zone is a forwarders block with no zone file and no
    allow-update, and a secondary's or a stub's data comes from its primary:
    a record IPAM writes there is served by nobody, and its RFC 2136 update is
    refused.
    """
    return zone.zone_type == "primary"


def reverse_owner_candidates() -> ColumnElement[bool]:
    """The zones that can own a reverse name (spatiumddi#1419): every
    ``kind: reverse`` zone, and every zone named under ``arpa`` that is not
    primary, whatever its kind. Add Zone keeps the kind it is given for a
    forwarder, a secondary or a stub (#1310), so one named under in-addr.arpa
    may be stored ``forward`` and still own those names; a primary stored
    ``forward`` takes no PTR, as before. The name test only narrows the
    fetch — callers still match the name label-wise against the pointer."""
    return or_(
        DNSZone.kind == "reverse",
        and_(
            DNSZone.zone_type != "primary",
            or_(DNSZone.name.ilike("%arpa"), DNSZone.name.ilike("%arpa.")),
        ),
    )


def reverse_owner_key(zone: DNSZone) -> tuple[int, bool]:
    """Sort key for the owner of a reverse name among the candidate zones that
    cover it (spatiumddi#1419): the most specific zone owns the name, whatever
    its type, so IPAM writes no PTR into a less specific primary for names a
    forwarder, a secondary or a stub beneath it owns. At equal depth (one name
    in two views) a primary wins."""
    return (len(zone.name.rstrip(".")), ipam_authors_zone(zone))


def cidrs_overlap(a: object, b: object) -> bool:
    """True when two CIDR strings are the same address family and overlap.

    #844 uses this instead of a bare space-id comparison: reverse zones
    aggregate (``compute_reverse_zone_names``), so two NON-overlapping subnets
    in different spaces legitimately share one reverse zone — their PTR names
    are disjoint and nothing leaks. Only an actual CIDR overlap can fold two
    tenants' PTRs onto the same names.
    """
    try:
        na = ipaddress.ip_network(str(a), strict=False)
        nb = ipaddress.ip_network(str(b), strict=False)
    except (ValueError, TypeError):
        return False
    return na.version == nb.version and na.overlaps(nb)


def reverse_zone_pieces(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network]:
    """The zone-sized pieces ``net`` is split into, one reverse zone each
    (spatiumddi#1840) — see ``reverse_zone.compute_reverse_zone_names``.

    Each piece is either inside ``net`` or, for a subnet narrower than the
    unit, the one unit holding it: IPv4 /17–/32 → the /24, /9–/16 → the /16,
    /0–/8 → the /8; IPv6 → the next nibble boundary at or past the prefix
    length (a /55 → its two /56s). At most 256 pieces on IPv4 (a /0, /9 or
    /17), and at most 8 on IPv6 for any prefix but a /0.
    """
    if isinstance(net, ipaddress.IPv4Network):
        unit = 24 if net.prefixlen > 16 else 16 if net.prefixlen > 8 else 8
        if net.prefixlen >= unit:
            return [net.supernet(new_prefix=unit)] if net.prefixlen > unit else [net]
        return list(net.subnets(new_prefix=unit))
    unit6 = -(-net.prefixlen // 4) * 4 or 4
    if net.prefixlen >= unit6:
        return [net]
    return list(net.subnets(new_prefix=unit6))


def reverse_zone_network(name: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The network an octet-aligned ``in-addr.arpa`` (nibble-aligned
    ``ip6.arpa``) zone name covers — the inverse of
    ``reverse_zone.compute_reverse_zone_names``. ``None`` for any other name."""
    labels = name.lower().rstrip(".").split(".")
    if labels[-2:] == ["in-addr", "arpa"]:
        octets = labels[:-2][::-1]
        if not 1 <= len(octets) <= 3 or not all(
            o.isascii() and o.isdigit() and int(o) <= 255 for o in octets
        ):
            return None
        addr = ".".join(octets + ["0"] * (4 - len(octets)))
        return ipaddress.ip_network(f"{addr}/{8 * len(octets)}")
    if labels[-2:] == ["ip6", "arpa"]:
        nibbles = labels[:-2][::-1]
        if not 1 <= len(nibbles) <= 32 or not all(
            len(n) == 1 and n in "0123456789abcdef" for n in nibbles
        ):
            return None
        hexstr = "".join(nibbles).ljust(32, "0")
        addr = ":".join(hexstr[i : i + 4] for i in range(0, 32, 4))
        return ipaddress.ip_network(f"{addr}/{4 * len(nibbles)}")
    return None


def ptr_address(
    record_name: str, zone_name: str
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address a PTR named ``record_name`` in ``zone_name`` is for, or
    ``None`` when the owner name is not a full reverse pointer."""
    owner = (
        zone_name.rstrip(".")
        if record_name in ("", "@")
        else (f"{record_name.rstrip('.')}.{zone_name.rstrip('.')}")
    )
    labels = owner.lower().split(".")
    try:
        if labels[-2:] == ["in-addr", "arpa"] and len(labels) == 6:
            return ipaddress.IPv4Address(".".join(labels[:4][::-1]))
        if labels[-2:] == ["ip6", "arpa"] and len(labels) == 34:
            hexstr = "".join(labels[:32][::-1])
            return ipaddress.IPv6Address(":".join(hexstr[i : i + 4] for i in range(0, 32, 4)))
    except ValueError:
        return None
    return None


def _orphan_in_subnet(
    rec: DNSRecord,
    rev_zones_by_id: dict[uuid.UUID, DNSZone],
    subnet_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
    alias_targets: dict[tuple[uuid.UUID, str], list[str]] | None = None,
    forward_zone: DNSZone | None = None,
) -> bool:
    """Whether an auto-generated record with no ``ip_address_id`` is for an
    address inside ``subnet_net`` (#2577).

    * An A / AAAA is the subnet's when its value is an address inside it.
    * A PTR in one of the subnet's reverse zones is the subnet's when its
      owner name is a full reverse pointer to an address inside it. One
      whose owner name will not parse into an address is the subnet's only
      when the whole reverse zone lies inside the subnet — then no other
      subnet can share the zone, so the record cannot be anyone else's.
    * A CNAME (an IPAM alias, whose value is the host's FQDN) is the subnet's
      when its target name resolves, in the same zone, to A / AAAA records
      that are all inside the subnet (``alias_targets``: (zone id, name) →
      the values of every A / AAAA at that name, linked or orphaned).

    Anything else — another record type, a value or name that is not an
    address, a CNAME whose target is outside the zone, resolves to nothing,
    or resolves to anything outside the subnet — cannot be attributed to this
    subnet and is not reported: offering a record for deletion on the
    strength of the zone it sits in alone is the over-reach this guards
    against.
    """
    if subnet_net is None:
        return False

    def _inside(value: str) -> bool:
        try:
            addr = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return False
        return addr.version == subnet_net.version and addr in subnet_net

    if rec.record_type in ("A", "AAAA"):
        return _inside(rec.value)
    if rec.record_type == "PTR" and rec.zone_id in rev_zones_by_id:
        zone_name = rev_zones_by_id[rec.zone_id].name
        addr = ptr_address(rec.name, zone_name)
        if addr is not None:
            return addr.version == subnet_net.version and addr in subnet_net
        zone_net = reverse_zone_network(zone_name)
        return (
            zone_net is not None
            and zone_net.version == subnet_net.version
            and zone_net.subnet_of(subnet_net)  # type: ignore[arg-type]
        )
    if rec.record_type == "CNAME" and alias_targets is not None and forward_zone is not None:
        if rec.zone_id != forward_zone.id:
            return False
        target = cname_target_in_zone(rec.value, forward_zone.name)
        if target is None:
            return False
        values = alias_targets.get((rec.zone_id, target), [])
        return bool(values) and all(_inside(v) for v in values)
    return False


def cname_target_in_zone(value: str | None, zone_name: str) -> str | None:
    """The owner name, relative to ``zone_name``, a CNAME's ``value`` points
    at — ``"@"`` for the apex — or ``None`` when it points outside the zone.
    A value with no trailing dot is already relative to the zone."""
    if not value:
        return None
    v = value.strip().lower()
    zone = zone_name.strip().lower().rstrip(".")
    if not v.endswith("."):
        return v or None
    v = v.rstrip(".")
    if v == zone:
        return "@"
    if zone and v.endswith("." + zone):
        return v[: -len(zone) - 1]
    return None


# #844 — log-dedupe for the cross-space skip. Per-IP call site, so an unfixed
# misconfig would warn once per IP per run forever; warn once per (subnet,
# zone) pair per process, debug after. Log suppression only.
_cross_space_skip_warned: set[tuple[str, str]] = set()


@dataclass(frozen=True)
class ReverseCandidate:
    zone: DNSZone
    linked_space_id: uuid.UUID | None
    linked_network: object | None
    in_group: bool  # from the effective DNS group(s), not only subnet-linked


async def load_reverse_candidates(
    db: AsyncSession, subnet: Subnet, group_ids: Sequence[object]
) -> list[ReverseCandidate]:
    """Every zone that could own a reverse name of ``subnet``'s addresses:
    the zones linked to the subnet that sit in a group it is bound to, plus
    the reverse-owner zones of those groups (the effective ``group_ids`` and
    ``bound_dns_groups``: a stored binding counts while the effective groups
    are empty, #5052). Load once per subnet and :func:`pick_reverse_zone`
    per address (spatiumddi#1840: a subnet wider than a /24 can span more than
    one zone, so the zone is a property of the ADDRESS, not of the subnet)."""
    out: dict[uuid.UUID, ReverseCandidate] = {}
    # A zone linked to the subnet counts only while it sits in a group the
    # subnet is bound to (see bound_dns_groups): a zone left linked to the
    # subnet in a group it is not bound to takes no PTR.
    own_groups, _ = await bound_dns_groups(db, subnet)
    own_groups.update(stored_uuid_list(group_ids))
    # The same bound groups feed the group-wide query below: a subnet that
    # keeps a stored binding while its effective groups are empty (created
    # with ``dns_group_id`` and still inheriting) finds its reverse zone in
    # that group even when the zone is linked to another subnet (#5052).
    linked = (
        await db.execute(
            select(DNSZone)
            .where(
                DNSZone.linked_subnet_id == subnet.id,
                DNSZone.kind == "reverse",
                DNSZone.group_id.in_(own_groups),
            )
            .order_by(DNSZone.name, DNSZone.id)
        )
    ).scalars()
    for z in linked:
        out[z.id] = ReverseCandidate(z, subnet.space_id, subnet.network, False)
    # A stored entry that is not a UUID names no group (#2923): skip it
    # rather than hand the database a value it cannot compare to a uuid.
    # Effective groups win when there are any: a stale stored binding must not
    # widen the search once an ancestor's settings have taken over.
    wide_groups = stored_uuid_list(group_ids) or own_groups
    if wide_groups:
        # The owner's space and network, whoever asks (#844): through a
        # tenant's filter another tenant's zone would read as ownerless.
        with every_tenant(db):
            rows = await db.execute(
                select(DNSZone, Subnet.space_id, Subnet.network)
                .outerjoin(Subnet, Subnet.id == DNSZone.linked_subnet_id)
                .where(DNSZone.group_id.in_(wide_groups), reverse_owner_candidates())
            )
        for z, space_id, network in rows.all():
            out[z.id] = ReverseCandidate(z, space_id, network, True)
    return list(out.values())


def pick_reverse_zone(
    subnet: Subnet,
    ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    candidates: Sequence[ReverseCandidate],
    view_id: uuid.UUID | None = None,
) -> DNSZone | None:
    """The reverse zone IPAM writes ``ip_addr``'s PTR into, or ``None``: the
    :func:`reverse_owner_zone`, when it is a zone IPAM authors (#1419)."""
    best = reverse_owner_zone(subnet, ip_addr, candidates, view_id)
    return best if best is not None and ipam_authors_zone(best) else None


def reverse_owner_zone(
    subnet: Subnet,
    ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    candidates: Sequence[ReverseCandidate],
    view_id: uuid.UUID | None = None,
) -> DNSZone | None:
    """The zone that owns ``ip_addr``'s reverse name, whatever its type, or
    ``None``; :func:`pick_reverse_zone` writes into it only when IPAM authors it.

    The ONE address → reverse-zone mapping: the IPAM router (PTR writes and
    the collision check) and the drift check both go through it.

    The most specific zone covering the address — among the zones linked to
    the subnet and those of its effective group(s) — owns the name whatever
    its type, and the PTR is written only when that is a zone IPAM authors
    (#1419). So a zone an operator made for a part of the subnet keeps winning over
    a wider zone that happens to cover them (#1840). A zone linked to
    an OVERLAPPING subnet in another IP space is never adopted (#844): both
    compute the same name, and a bare suffix match would fold two tenants'
    PTRs together.

    ``view_id`` is the view of the forward zone the address's A record is
    written to (#4797): a group may hold the same reverse zone once per view,
    and the PTR belongs in the forward zone's view, never another's. Only a
    zone pinned to that view, or to none, is a candidate; when the view has no
    reverse zone the result is ``None`` (no PTR) even if another view has one.
    ``None`` (a forward zone pinned to no view, or none) leaves every view in.
    """
    rev_pointer = ip_addr.reverse_pointer + "."

    def covers(z: DNSZone) -> bool:
        zname = z.name.rstrip(".") + "."
        return rev_pointer.endswith("." + zname) or rev_pointer == zname

    best: DNSZone | None = None
    for c in candidates:
        z = c.zone
        if view_id is not None and z.view_id is not None and z.view_id != view_id:
            continue
        own = z.linked_subnet_id == subnet.id and z.kind == "reverse"
        if not (own or c.in_group) or not covers(z):
            continue
        if (
            not own
            and c.linked_space_id is not None
            and c.linked_space_id != subnet.space_id
            and cidrs_overlap(c.linked_network, subnet.network)
        ):
            key = (str(subnet.id), str(z.id))
            log_fn = logger.debug if key in _cross_space_skip_warned else logger.warning
            _cross_space_skip_warned.add(key)
            log_fn(
                "reverse_zone_cross_space_skipped",
                subnet_id=str(subnet.id),
                zone_id=str(z.id),
                zone=z.name,
                note="zone is linked to an overlapping subnet in another "
                "IP space; PTR would leak across tenants (#844)",
            )
            continue
        # A zone of the forward zone's own view beats an unpinned one of the
        # same name (which every view renders), and an unpinned forward zone
        # takes an unpinned reverse zone first: the pick no longer follows
        # row order (#4797).
        if best is None or (reverse_owner_key(z), z.view_id == view_id) > (
            reverse_owner_key(best),
            best.view_id == view_id,
        ):
            best = z
    return best


def _subnet_reverse_zones(
    subnet: Subnet,
    candidates: Sequence[ReverseCandidate],
    view_id: uuid.UUID | None = None,
) -> list[DNSZone]:
    """Every reverse zone that takes the PTR of at least one of ``subnet``'s
    addresses, in address order (spatiumddi#1840).

    The pick at the start of each piece of the subnet's zone set
    (``compute_reverse_zone_names``), plus any candidate zone overlapping the
    subnet that wins at its own first address inside it — an operator's zone
    for part of the subnet, which the per-piece picks can step over. Bounded:
    a subnet has at most 256 pieces.
    """
    try:
        net = ipaddress.ip_network(subnet.network, strict=False)
    except ValueError:
        return []
    starts = {int(p.network_address) for p in reverse_zone_pieces(net)}
    for c in candidates:
        covered = reverse_zone_network(c.zone.name)
        if covered is not None and covered.version == net.version and covered.overlaps(net):
            starts.add(max(int(covered.network_address), int(net.network_address)))
    out: list[DNSZone] = []
    seen: set[uuid.UUID] = set()
    for start in sorted(starts):
        z = pick_reverse_zone(subnet, ipaddress.ip_address(start), candidates, view_id)
        if z is not None and z.id not in seen:
            seen.add(z.id)
            out.append(z)
    return out


async def resolve_reverse_zone(
    db: AsyncSession,
    subnet: Subnet,
    ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    group_ids: Sequence[object],
    view_id: uuid.UUID | None = None,
) -> DNSZone | None:
    """:func:`pick_reverse_zone` over freshly loaded candidates."""
    cands = await load_reverse_candidates(db, subnet, group_ids)
    return pick_reverse_zone(subnet, ip_addr, cands, view_id)


# ── Drift computation ────────────────────────────────────────────────────────


def forward_zone_ids_in_order(
    primary_id: uuid.UUID | None, extra_zone_ids: Collection[object] | None
) -> list[uuid.UUID]:
    """The forward zones an address publishes to, before the zone filters.

    The primary first (when there is one), then each of ``extra_zone_ids`` in
    order, deduped; an entry that is not a UUID is skipped. One definition for
    ``_sync_dns_record``, which writes the records, and the drift check, which
    reads them, so the two cannot disagree about where a host record lives
    (#2107).
    """
    ordered: list[uuid.UUID] = []
    seen: set[uuid.UUID] = set()
    if primary_id is not None:
        ordered.append(primary_id)
        seen.add(primary_id)
    for raw in extra_zone_ids or []:
        try:
            extra = uuid.UUID(str(raw))
        except (ValueError, TypeError):
            continue
        if extra in seen:
            continue
        seen.add(extra)
        ordered.append(extra)
    return ordered


# Address statuses IPAM never publishes DNS for: the subnet's own network and
# broadcast rows, and a deleted address kept as ``orphan``. The drift check
# calls a record of one stale; the address import writes none (#6621).
NO_DNS_STATUSES = frozenset({"network", "broadcast", "orphan"})


async def address_own_forward_zone_id(db: AsyncSession, ip: IPAddress) -> uuid.UUID | None:
    """The address's own forward zone, when it has one that still exists.

    ``forward_zone_id`` is the zone the address is published in, and the zone
    an operator picked for it (Allocate / Edit / Bulk edit offer zones other
    than the subnet's). Every path that re-syncs an address passes this to
    ``_sync_dns_record``, which otherwise resolves the subnet's zone and moves
    the host out of the one it was put in (#493, #2104). None (the subnet's
    zone applies) when the address has no zone or its zone is gone, deleted
    or in the trash.
    """
    if ip.forward_zone_id is None:
        return None
    zone = await db.get(DNSZone, ip.forward_zone_id)
    # ``db.get`` answers from the identity map without the soft-delete filter,
    # so a zone deleted earlier in this session still comes back: check it.
    if zone is None or zone.deleted_at is not None:
        return None
    return zone.id


def _expected_a(hostname: str, addr: str, zone_name: str) -> tuple[str, str]:
    """Returns (record_name, record_value) for the A record IPAM would create.

    The owner is the lower-cased hostname: IPAM keeps the case as typed
    (#5335) and ``_sync_dns_record`` folds it when it writes the record.
    """
    return hostname.lower(), addr


def _own_alias_serves(recs: Sequence[DNSRecord], zone_id: uuid.UUID, name: str, rtype: str) -> bool:
    """True when one of the address's own aliases already holds ``(zone, name)`` (#2118).

    The same rule ``_own_alias_clashes`` applies on write (#2106): an
    ``ip_alias`` row of the address, same type, same zone, same name compared
    case-insensitively. ``_sync_dns_record`` skips the host record there, so
    drift must not expect it. ``recs`` are the address's own rows only, so
    another address's alias at the name never satisfies it.
    """
    want = name.strip().rstrip(".").lower()
    return any(
        r.ip_alias and r.zone_id == zone_id and r.record_type == rtype and r.name.lower() == want
        for r in recs
    )


def _expected_ptr(addr: str, hostname: str, zone_name: str) -> tuple[str, str]:
    """Returns (ptr_label, ptr_target_fqdn). ``ptr_label`` is "@" when the
    address's reverse_pointer equals the zone, otherwise the labels stripped
    of the zone suffix."""
    ip_obj = ipaddress.ip_address(addr)
    rev_full = ip_obj.reverse_pointer + "."
    z = zone_name.rstrip(".") + "."
    if rev_full == z:
        label = "@"
    else:
        label = rev_full[: -(len(z) + 1)]
    return label, hostname.lower()  # value rendered with trailing dot at apply time


async def compute_block_dns_drift(
    db: AsyncSession,
    block_id: uuid.UUID,
    *,
    subnet_ids: Collection[uuid.UUID] | None = None,
) -> DriftReport:
    """Aggregate drift across every subnet directly or transitively under
    the given block. Per-subnet zone summaries are dropped (multiple zones
    likely involved) — caller can fall back to a count.

    ``subnet_ids``, when given, limits the report to those subnets (a caller
    bound to specific subnets); ``None`` covers every subnet in the block."""
    # Walk the block subtree
    descendant_ids: list[uuid.UUID] = []
    queue = [block_id]
    while queue:
        bid = queue.pop()
        descendant_ids.append(bid)
        kids = (
            (await db.execute(select(IPBlock.id).where(IPBlock.parent_block_id == bid)))
            .scalars()
            .all()
        )
        queue.extend(kids)

    sn_ids = (
        (await db.execute(select(Subnet.id).where(Subnet.block_id.in_(descendant_ids))))
        .scalars()
        .all()
    )

    return await _aggregate(db, _only(sn_ids, subnet_ids))


async def compute_space_dns_drift(
    db: AsyncSession,
    space_id: uuid.UUID,
    *,
    subnet_ids: Collection[uuid.UUID] | None = None,
) -> DriftReport:
    """Aggregate drift across every subnet in the space (or, with
    ``subnet_ids``, across those of them only)."""
    sn_ids = (
        (await db.execute(select(Subnet.id).where(Subnet.space_id == space_id))).scalars().all()
    )
    return await _aggregate(db, _only(sn_ids, subnet_ids))


def _only(found: Sequence[uuid.UUID], allowed: Collection[uuid.UUID] | None) -> Sequence[uuid.UUID]:
    if allowed is None:
        return found
    keep = set(allowed)
    return [sid for sid in found if sid in keep]


async def _aggregate(db: AsyncSession, subnet_ids: Sequence[uuid.UUID]) -> DriftReport:
    agg = DriftReport(
        subnet_id=uuid.UUID(int=0),
        forward_zone_id=None,
        forward_zone_name=None,
        reverse_zone_id=None,
        reverse_zone_name=None,
    )
    if not subnet_ids:
        return agg

    # Bulk-load the two biggest per-subnet reads ONCE across every subnet
    # instead of re-querying inside each compute_subnet_dns_drift call — the
    # loop was ~2 SELECTs/subnet (IPs + their auto-generated records), i.e.
    # O(N) round-trips for an N-subnet block (#483). The per-subnet zone
    # resolution stays inside the callee (its inheritance walks amortize via
    # the session identity map across sibling subnets).
    all_ips = list(
        (await db.execute(select(IPAddress).where(IPAddress.subnet_id.in_(subnet_ids))))
        .scalars()
        .all()
    )
    ips_by_subnet: dict[uuid.UUID, list[IPAddress]] = {}
    for ip in all_ips:
        ips_by_subnet.setdefault(ip.subnet_id, []).append(ip)

    recs_by_ip: dict[uuid.UUID, list[DNSRecord]] = {}
    all_ip_ids = [ip.id for ip in all_ips]
    if all_ip_ids:
        for r in (
            (
                await db.execute(
                    select(DNSRecord).where(
                        DNSRecord.auto_generated.is_(True),
                        DNSRecord.ip_address_id.in_(all_ip_ids),
                    )
                )
            )
            .scalars()
            .all()
        ):
            if r.ip_address_id is not None:
                recs_by_ip.setdefault(r.ip_address_id, []).append(r)

    for sid in subnet_ids:
        sub_ips = ips_by_subnet.get(sid, [])
        sub_recs = {ip.id: recs_by_ip.get(ip.id, []) for ip in sub_ips}
        sub_report = await compute_subnet_dns_drift(
            db,
            sid,
            preloaded_ips=sub_ips,
            preloaded_recs_by_ip=sub_recs,
            honour_reverse_opt_out=True,
        )
        agg.reverse_zones_to_create.extend(
            n for n in sub_report.reverse_zones_to_create if n not in agg.reverse_zones_to_create
        )
        agg.missing.extend(sub_report.missing)
        agg.mismatched.extend(sub_report.mismatched)
        agg.stale.extend(sub_report.stale)
        agg.blocked.extend(sub_report.blocked)
        agg.held_back.extend(sub_report.held_back)
        # Subnets of one block can share a zone: say it once.
        seen = {z.id for z in agg.pending_zones}
        agg.pending_zones.extend(z for z in sub_report.pending_zones if z.id not in seen)
    return agg


async def _cloud_reverse_optout_reason(
    db: AsyncSession, forward_zone: DNSZone | None, group_ids: Sequence[str]
) -> str | None:
    """Why a subnet with no reverse zone has none, when the reason is the
    #1932 cloud opt-out; None otherwise. The group is resolved the way the
    reverse-zone auto-create resolves it: the forward zone's group, else the
    first effective DNS group."""
    from app.services.dns.reverse_zone import (  # noqa: PLC0415
        cloud_reverse_optout_driver,
        cloud_reverse_optout_message,
    )

    group_id: uuid.UUID | None = forward_zone.group_id if forward_zone else None
    if group_id is None and group_ids:
        try:
            group_id = uuid.UUID(str(group_ids[0]))
        except ValueError:
            return None
    group = await db.get(DNSServerGroup, group_id) if group_id else None
    if group is None:
        return None
    driver = await cloud_reverse_optout_driver(db, group)
    return cloud_reverse_optout_message(group.name, driver) if driver else None


async def cname_names_in_zone(db: AsyncSession, zone_id: uuid.UUID) -> set[str]:
    """Lower-cased owner names of the live CNAMEs in a zone, in any view.

    The set form of ``find_cname_conflict`` (the rule ``_sync_dns_record``
    applies before it writes a PTR, #4796), read once per zone for a drift
    walk instead of once per address."""
    rows = await db.execute(
        select(func.lower(DNSRecord.name)).where(
            DNSRecord.zone_id == zone_id, func.upper(DNSRecord.record_type) == "CNAME"
        )
    )
    return {n for (n,) in rows.all()}


_NO_REVERSE_ZONE = (
    "No reverse zone covers this subnet in the DNS groups it is bound to, "
    "so its PTR records are not written."
)


def _drop_not_written(report: DriftReport) -> None:
    """Take back "its PTR records are not written" where applying this report
    creates the reverse zone and writes them (#6882). With nothing to apply,
    nothing is created and the sentence stands."""
    reason = report.reverse_zone_skipped_reason
    if (
        reason
        and reason.startswith(_NO_REVERSE_ZONE)
        and report.reverse_zones_to_create
        and (report.missing or report.mismatched or report.stale)
    ):
        report.reverse_zone_skipped_reason = reason.removeprefix(_NO_REVERSE_ZONE).strip() or None


async def compute_subnet_dns_drift(
    db: AsyncSession,
    subnet_id: uuid.UUID,
    *,
    preloaded_ips: list[IPAddress] | None = None,
    preloaded_recs_by_ip: dict[uuid.UUID, list[DNSRecord]] | None = None,
    honour_reverse_opt_out: bool = False,
) -> DriftReport:
    # ``preloaded_*`` let ``_aggregate`` batch the IP + auto-record loads once
    # across a whole block/space instead of re-querying per subnet (#483). When
    # omitted (the single-subnet call path) we load them here as before.
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise ValueError(f"Subnet {subnet_id} not found")

    forward_zone_id = await _effective_forward_zone_id(db, subnet)
    forward_zone = await db.get(DNSZone, forward_zone_id) if forward_zone_id else None
    # A subnet wider than a /24 spans several reverse zones (spatiumddi#1840),
    # so the zone is resolved per address below; the header lists every zone
    # the subnet's addresses resolve to.
    rev_group_ids, _ = await _effective_dns(db, subnet)
    # Bound groups, not only effective ones (#5052): see load_reverse_candidates.
    bound_groups, _ = await bound_dns_groups(db, subnet)
    rev_cands = await load_reverse_candidates(db, subnet, rev_group_ids)
    subnet_rev_zones = _subnet_reverse_zones(
        subnet, rev_cands, forward_zone.view_id if forward_zone else None
    )
    reverse_zone = subnet_rev_zones[0] if subnet_rev_zones else None
    rev_zones_by_id = {c.zone.id: c.zone for c in rev_cands}
    try:
        subnet_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = ipaddress.ip_network(
            subnet.network, strict=False
        )
    except ValueError:
        subnet_net = None

    cname_cache: dict[uuid.UUID, set[str]] = {}

    async def _cname_names(zone_id: uuid.UUID) -> set[str]:
        if zone_id not in cname_cache:
            cname_cache[zone_id] = await cname_names_in_zone(db, zone_id)
        return cname_cache[zone_id]

    report = DriftReport(
        subnet_id=subnet_id,
        forward_zone_id=forward_zone.id if forward_zone else None,
        forward_zone_name=forward_zone.name if forward_zone else None,
        reverse_zone_id=reverse_zone.id if reverse_zone else None,
        reverse_zone_name=reverse_zone.name if reverse_zone else None,
        reverse_zone_names=[z.name for z in subnet_rev_zones],
    )
    report.pending_zones = [
        z
        for z in ([forward_zone] if forward_zone else []) + subnet_rev_zones
        if z.agentless_create_due_at is not None
    ]
    if not subnet_rev_zones:
        report.reverse_zone_skipped_reason = await _cloud_reverse_optout_reason(
            db, forward_zone, rev_group_ids
        )
        owner = (
            reverse_owner_zone(
                subnet,
                subnet_net.network_address,
                rev_cands,
                forward_zone.view_id if forward_zone else None,
            )
            if subnet_net is not None
            else None
        )
        if (
            report.reverse_zone_skipped_reason is None
            and owner is not None
            and not ipam_authors_zone(owner)
        ):
            # #5146 — a forwarder, secondary or stub of the group owns the
            # subnet's reverse names (at its name or a shorter one): another
            # server answers them, so IPAM makes no zone inside it and writes
            # no PTR. Say so, rather than that nothing covers the subnet.
            report.reverse_zone_skipped_reason = (
                f"Reverse zone {owner.name} "
                f"({'a conditional forwarder' if owner.zone_type == 'forward' else 'a ' + owner.zone_type}) "
                "covers this subnet and "
                "another server answers for its names, so SpatiumDDI writes no PTR "
                "records for it."
            )
        if report.reverse_zone_skipped_reason is None and bound_groups:
            report.reverse_zone_skipped_reason = _NO_REVERSE_ZONE
            # #5692 — a subnet re-bound to another group leaves its PTRs in the
            # reverse zone of the group it came from; say where they are.
            elsewhere = await _reverse_zone_groups_elsewhere(db, subnet, bound_groups)
            if elsewhere:
                report.reverse_zone_skipped_reason += (
                    " A reverse zone for it exists in DNS group "
                    + ", ".join(repr(n) for n in elsewhere)
                    + ", where its existing PTR records stay until they are moved with "
                    "Move on that reverse zone."
                )

    # #6882 — the zones Apply's reverse-zone backfill will make, by the rule it
    # follows: Sync DNS on this subnet overrides a create-time opt-out (#2735),
    # on a block or a space it does not.
    from app.services.dns.reverse_zone import (  # noqa: PLC0415
        compute_reverse_zone_names,
        plan_reverse_zones,
    )

    try:
        rev_names = compute_reverse_zone_names(str(subnet.network))
    except ValueError:
        rev_names = []
    if rev_names:
        _, report.reverse_zones_to_create = await plan_reverse_zones(
            db, subnet, rev_names, honour_opt_out=honour_reverse_opt_out
        )

    # All live IPs in the subnet (batched by the caller, else loaded here).
    if preloaded_ips is not None:
        ips = preloaded_ips
    else:
        ips_res = await db.execute(select(IPAddress).where(IPAddress.subnet_id == subnet_id))
        ips = list(ips_res.scalars().all())

    # Scopes may opt out of DNS drift for their dynamic-pool lease mirrors:
    # a pulled lease carries a client-supplied hostname, so without this the
    # drift check flags every ephemeral lease with no DNS record as "out of
    # sync". Collect the dynamic-pool ranges of every scope on this subnet with
    # ``dns_track_dynamic_leases=False``; ``auto_from_lease`` IPs inside them
    # are skipped in the walk below (and any leftover auto-records for them are
    # treated as stale, so disabling the toggle offers to clean them up).
    from app.models.dhcp import DHCPPool, DHCPScope  # noqa: PLC0415 — lazy DNS→DHCP dep

    suppressed_ranges: list[tuple[int, int]] = []
    untracked_scope_ids = list(
        (
            await db.execute(
                select(DHCPScope.id).where(
                    DHCPScope.subnet_id == subnet_id,
                    DHCPScope.dns_track_dynamic_leases.is_(False),
                )
            )
        )
        .scalars()
        .all()
    )
    if untracked_scope_ids:
        untracked_pools = (
            (
                await db.execute(
                    select(DHCPPool).where(
                        DHCPPool.scope_id.in_(untracked_scope_ids),
                        DHCPPool.pool_type == "dynamic",
                    )
                )
            )
            .scalars()
            .all()
        )
        for p in untracked_pools:
            try:
                lo = int(ipaddress.ip_address(str(p.start_ip)))
                hi = int(ipaddress.ip_address(str(p.end_ip)))
            except (ValueError, TypeError):
                continue
            suppressed_ranges.append((min(lo, hi), max(lo, hi)))

    def _dns_suppressed(ip_row: IPAddress) -> bool:
        if not getattr(ip_row, "auto_from_lease", False) or not suppressed_ranges:
            return False
        try:
            v = int(ipaddress.ip_address(str(ip_row.address)))
        except (ValueError, TypeError):
            return False
        return any(lo <= v <= hi for lo, hi in suppressed_ranges)

    # All auto-generated DNS records that point at IPs in this subnet.
    if preloaded_recs_by_ip is not None:
        recs_by_ip = preloaded_recs_by_ip
    else:
        if ips:
            rec_res = await db.execute(
                select(DNSRecord).where(
                    DNSRecord.auto_generated.is_(True),
                    DNSRecord.ip_address_id.in_([ip.id for ip in ips]),
                )
            )
            records = list(rec_res.scalars().all())
        else:
            records = []
        recs_by_ip = {}
        for r in records:
            if r.ip_address_id is not None:
                recs_by_ip.setdefault(r.ip_address_id, []).append(r)

    # Also pick up records that *think* they belong to a subnet IP but the IP
    # was deleted (FK is SET NULL on IPAddress delete) — these are stale.
    # Scope: records in either of the candidate zones for this subnet, when
    # IPAM authors the zone: applying the sync would queue a delete op into a
    # forwarder, a secondary or a stub, which none of them can take
    # (spatiumddi#1633).
    # The reverse half is every zone the subnet's addresses resolve to — not
    # every reverse zone of the group, which would report other subnets'
    # orphans here (and once per subnet in a block or space aggregate).
    candidate_zone_ids = [
        z.id for z in (forward_zone, *subnet_rev_zones) if z is not None and ipam_authors_zone(z)
    ]
    if candidate_zone_ids:
        orphan_res = await db.execute(
            select(DNSRecord).where(
                DNSRecord.auto_generated.is_(True),
                DNSRecord.ip_address_id.is_(None),
                DNSRecord.zone_id.in_(candidate_zone_ids),
            )
        )
        orphans = list(orphan_res.scalars().all())
        # #2577 — a CNAME alias carries its host's FQDN, not an address: load
        # every A / AAAA its target names in the same zone, so it can be
        # attributed by where that host lives.
        alias_targets: dict[tuple[uuid.UUID, str], list[str]] = {}
        if forward_zone is not None:
            wanted = {
                t
                for r in orphans
                if r.record_type == "CNAME" and r.zone_id == forward_zone.id
                for t in [cname_target_in_zone(r.value, forward_zone.name)]
                if t is not None
            }
            if wanted:
                host_res = await db.execute(
                    select(DNSRecord.name, DNSRecord.value).where(
                        DNSRecord.zone_id == forward_zone.id,
                        DNSRecord.record_type.in_(("A", "AAAA")),
                        func.lower(DNSRecord.name).in_(wanted),
                    )
                )
                for name, value in host_res.all():
                    alias_targets.setdefault((forward_zone.id, name.lower()), []).append(value)
        for r in orphans:
            # #1554: records owned by an integration mirror, the DNS
            # pool pipeline, or ACME also carry no ip_address_id, but
            # they are not IPAM sync output — never report them stale
            # here (auto-sync would delete them and the owner would
            # recreate them on its next pass, flapping the name).
            if dns_record_owned_elsewhere(r):
                continue
            # A zone is shared: a reverse zone by every subnet in its /24 (a
            # /25 pair, spatiumddi#1840), a forward zone by every subnet and
            # every space that names it. An orphan has lost the link that said
            # whose it was, so the only evidence left is the address it is
            # for — and it is THIS subnet's stale record only when that
            # address lies inside this subnet. Reporting the zone's orphans
            # wholesale offered every other subnet's (and space's) orphans
            # for deletion here, and the auto-sync deleted them (#2577).
            if not _orphan_in_subnet(r, rev_zones_by_id, subnet_net, alias_targets, forward_zone):
                continue
            zone_name = (
                forward_zone.name
                if forward_zone and r.zone_id == forward_zone.id
                else rev_zones_by_id[r.zone_id].name if r.zone_id in rev_zones_by_id else ""
            )
            report.stale.append(
                StaleItem(
                    record_id=r.id,
                    record_type=r.record_type,
                    zone_id=r.zone_id,
                    zone_name=zone_name,
                    name=r.name,
                    value=r.value,
                    reason="ip-deleted",
                )
            )

    # #2107 — an address with ``extra_zone_ids`` also publishes its host record
    # into each of those zones IPAM authors, so it is checked in every one.
    # #2104 — and its primary is its own zone (``forward_zone_id``) when it has
    # one, the zone ``_sync_dns_record`` writes it to; the subnet's otherwise.
    # Every zone any address names is loaded in one query for the subnet, the
    # subnet's own zone included: which zone is an address's primary is
    # decided per address in the walk below, not here.
    wanted_zone_ids = {
        z
        for ip_row in ips
        for z in forward_zone_ids_in_order(ip_row.forward_zone_id, ip_row.extra_zone_ids)
    }
    # A CNAME alias may live in a zone the address has since left (#6028).
    wanted_zone_ids |= {
        r.zone_id
        for rs in recs_by_ip.values()
        for r in rs
        if r.ip_alias and r.record_type == "CNAME"
    }
    zones_by_id: dict[uuid.UUID, DNSZone] = {}
    if wanted_zone_ids:
        zones_by_id = {
            z.id: z
            for z in (await db.execute(select(DNSZone).where(DNSZone.id.in_(wanted_zone_ids))))
            .scalars()
            .all()
        }
    extra_zones_by_id = {zid: z for zid, z in zones_by_id.items() if ipam_authors_zone(z)}
    # CNAME aliases not at a current name of their address, judged together
    # after the walk so their edit history is one query (#6028).
    stray_aliases: list[tuple[IPAddress, DNSRecord, DNSZone, str]] = []
    if forward_zone is not None:
        zones_by_id.setdefault(forward_zone.id, forward_zone)

    def _fwd_zone_name(zone_id: uuid.UUID) -> str:
        z = zones_by_id.get(zone_id)
        return z.name if z is not None else ""

    # #5260 — a PTR names the zone it is in, which need not be the one
    # ``pick_reverse_zone`` picks (a wider /16 holding it, the same name in
    # another view, or a zone of a group the subnet is no longer bound to).
    # Zones beyond the candidates are loaded here, in one query.
    ptr_zone_names = {zid: z.name for zid, z in rev_zones_by_id.items()}
    ptr_zone_ids = {
        r.zone_id
        for rs in recs_by_ip.values()
        for r in rs
        if r.record_type == "PTR" and r.zone_id not in ptr_zone_names
    }
    if ptr_zone_ids:
        for zid, zname in (
            await db.execute(select(DNSZone.id, DNSZone.name).where(DNSZone.id.in_(ptr_zone_ids)))
        ).all():
            ptr_zone_names[zid] = zname

    # #5661 — reverse zones (name -> view id) holding the PTR of an address
    # whose forward zone is served in every view; see ``reverse_view_gap``.
    view_gap: dict[str, uuid.UUID] = {}

    # Walk each live IP and classify.
    for ip in ips:
        # #2104 — the address's own zone, else the subnet's (see above). A
        # zone that is gone falls back to the subnet's, as the sync does.
        ip_zone = (
            zones_by_id.get(ip.forward_zone_id) if ip.forward_zone_id else None
        ) or forward_zone
        primary_id = ip_zone.id if ip_zone else None
        # Skip system rows (network/broadcast/gateway/orphan), rows with no
        # hostname, and dynamic-pool lease mirrors on a scope that opted out of
        # dynamic-lease DNS tracking — IPAM never publishes DNS for these.
        dns_suppressed = _dns_suppressed(ip)
        blank_name = not (ip.hostname or "").strip()
        # A blank or whitespace-only name is no name: its records are stale
        # (offered for deletion), never an update to a blank owner.
        if (
            ip.status in NO_DNS_STATUSES
            or ip.hostname is None
            or not ip.hostname.strip()
            or dns_suppressed
        ):
            reason = (
                "dynamic-lease-untracked"
                if dns_suppressed
                else "ip-orphan" if ip.status == "orphan" else "no-hostname"
            )
            # If there are leftover auto-records pointing here, they're stale.
            for r in recs_by_ip.get(ip.id, []):
                zone_name = _fwd_zone_name(r.zone_id) or ptr_zone_names.get(r.zone_id, "")
                report.stale.append(
                    StaleItem(
                        record_id=r.id,
                        record_type=r.record_type,
                        zone_id=r.zone_id,
                        zone_name=zone_name,
                        name=r.name,
                        value=r.value,
                        reason=reason,
                        ip_id=ip.id,
                        blank_name_host_record=(
                            blank_name
                            and ip.status not in NO_DNS_STATUSES
                            and not dns_suppressed
                            and not r.ip_alias
                            and r.record_type in ("A", "AAAA", "PTR")
                        ),
                    )
                )
            continue

        # Forward record family depends on the IP: AAAA for IPv6, A for IPv4.
        # Collect BOTH so a stale/mismatched AAAA on a v6 IP is surfaced — the
        # classifier was A-only, so IPv6 subnets never reported missing/stale
        # AAAA and "Sync DNS" always looked clean on them (#481).
        forward_rtype: Literal["A", "AAAA"] = (
            "AAAA" if ipaddress.ip_address(str(ip.address)).version == 6 else "A"
        )
        ip_forward_records = [
            # #2084 — an alias is an A / AAAA of the address too, but it is
            # not the host record: it would read as a mismatch and the sync
            # would rewrite it into the host name.
            r
            for r in recs_by_ip.get(ip.id, [])
            if r.record_type in ("A", "AAAA") and not r.ip_alias
        ]
        ip_ptr_records = [r for r in recs_by_ip.get(ip.id, []) if r.record_type == "PTR"]

        # #3268 — the commit (``_sync_dns_record(strict=True)``) refuses the
        # whole address, before writing anything, when the hostname is no
        # publishable owner or ``<hostname>.<zone>`` is no host name in its
        # own zone (an underscore label in the zone's name, #2918). A row
        # offered for such an address would be refused and offered again
        # after every Apply, so none is: not the forward record, not the PTR
        # (whose target is that same ``<hostname>.<zone>``), and not the
        # extra zones', which the refused re-sync never reaches either.
        unpublishable = publishable_host_owner_error(ip.hostname) is not None or (
            ip_zone is not None
            and host_in_zone_error(ip.hostname, ip_zone.name.rstrip("."), field="h") is not None
        )
        primary_unpublishable = ip_zone is not None and unpublishable

        # The extra zones this address publishes to (#2107), minus any the name
        # does not fit in, as ``_sync_dns_record`` skips those too. A forward
        # record outside the primary zone and these is judged against the
        # primary, as before.
        extra_zones = [
            extra_zones_by_id[z]
            for z in forward_zone_ids_in_order(primary_id, ip.extra_zone_ids)
            if not unpublishable
            and z != primary_id
            and z in extra_zones_by_id
            and host_in_zone_error(ip.hostname, extra_zones_by_id[z].name.rstrip("."), field="h")
            is None
        ]
        extra_zone_ids = {z.id for z in extra_zones}
        primary_forward_records = [r for r in ip_forward_records if r.zone_id not in extra_zone_ids]

        # The default-named gateway placeholder (`hostname == "gateway"`) is
        # intentionally excluded from forward DNS — see the matching guard in
        # ``_sync_dns_record``. Renaming the IP turns forward sync back on.
        is_default_gateway = ip.hostname == "gateway"

        # ── A CNAME at the name (#6090) ──────────────────────────────────────
        # ``_sync_dns_record`` writes no host record beside one. An address
        # that is published keeps all it has, so nothing is offered for it but
        # an additional zone that has no record of it (#6230); one with nothing
        # published just has no A / AAAA and no PTR.
        blocked_primary = False
        # Names an additional zone still serves, which its aliases stay on.
        kept_here: set[str] = set()
        # The names a CNAME holds: no alias can be pointed at one (#6205).
        held_names: set[str] = set()
        for name_zone in [ip_zone, *extra_zones]:
            if (
                name_zone is None
                or unpublishable
                or is_default_gateway
                or not ipam_authors_zone(name_zone)
                or ip.hostname.lower() not in await _cname_names(name_zone.id)
                or any(
                    r.zone_id == name_zone.id and r.name.lower() == ip.hostname.lower()
                    for r in ip_forward_records
                )
            ):
                continue
            primary = ip_zone is not None and name_zone.id == ip_zone.id
            held_names.add(fqdn_key(f"{ip.hostname.lower()}.{name_zone.name}"))
            held = [r for r in ip_forward_records if primary or r.zone_id == name_zone.id]
            # The record's own name: its zone may be one no address names now.
            # The old name before the present one, which an additional zone may
            # hold, and always the same of several (#7540).
            kept = min(
                held,
                key=lambda r: (r.name.lower() == (ip.hostname or "").lower(), r.fqdn.lower()),
                default=None,
            )
            published = kept.fqdn.rstrip(".") if kept else None
            reason = (
                f"{ip.hostname.lower()}.{name_zone.name.rstrip('.')} holds a CNAME, so no "
                f"{forward_rtype} record can be published there. "
            )
            reason += (
                f"{published} keeps its records until the CNAME is deleted or the address "
                "is renamed."
                if published
                else "Delete the CNAME, or rename the address."
            )
            report.blocked.append(
                BlockedItem(
                    ip_id=ip.id,
                    ip_address=str(ip.address),
                    hostname=ip.hostname,
                    zone_id=name_zone.id,
                    zone_name=name_zone.name,
                    reason=reason,
                    published_name=published,
                )
            )
            if primary:
                blocked_primary = True
            else:
                kept_here |= {fqdn_key(r.fqdn) for r in held}
                extra_zones = [z for z in extra_zones if z.id != name_zone.id]
                primary_forward_records = [
                    r for r in primary_forward_records if r.zone_id != name_zone.id
                ]
        if blocked_primary and ip_forward_records:
            # #6230 — the published records stay on the old name; an additional
            # zone that has none is still owed the new one.
            for xz in [] if is_default_gateway else extra_zones:
                x_name, x_value = _expected_a(ip.hostname, str(ip.address), xz.name)
                if not any(r.zone_id == xz.id for r in ip_forward_records) and not (
                    _own_alias_serves(recs_by_ip.get(ip.id, []), xz.id, x_name, forward_rtype)
                ):
                    report.missing.append(
                        MissingItem(
                            ip_id=ip.id,
                            ip_address=str(ip.address),
                            hostname=ip.hostname,
                            record_type=forward_rtype,
                            expected_name=x_name,
                            expected_value=x_value,
                            zone_id=xz.id,
                            zone_name=xz.name,
                        )
                    )
            continue

        # ── Forward A / AAAA ─────────────────────────────────────────────────
        # Only in a zone IPAM authors (spatiumddi#1633). A forwarder, a
        # secondary or a stub as the subnet's zone still names its hosts (the
        # PTR below points into it), but takes no A/AAAA from IPAM, so none is
        # expected; a row an earlier release wrote there leaves, with no op,
        # the next time IPAM syncs the address.
        if blocked_primary:
            pass  # reported above; nothing of it can be written
        elif (
            ip_zone
            and not primary_unpublishable
            and ipam_authors_zone(ip_zone)
            and not is_default_gateway
        ):
            exp_name, exp_value = _expected_a(ip.hostname, str(ip.address), ip_zone.name)
            # #2118 — a name the address's own same-type alias serves in this
            # zone is satisfied, not missing.
            if not primary_forward_records and not _own_alias_serves(
                recs_by_ip.get(ip.id, []), ip_zone.id, exp_name, forward_rtype
            ):
                report.missing.append(
                    MissingItem(
                        ip_id=ip.id,
                        ip_address=str(ip.address),
                        hostname=ip.hostname,
                        record_type=forward_rtype,
                        expected_name=exp_name,
                        expected_value=exp_value,
                        zone_id=ip_zone.id,
                        zone_name=ip_zone.name,
                    )
                )
            else:
                for r in primary_forward_records:
                    # A wrong-family record (A on a v6 IP or vice-versa) is drift
                    # too, so diff the type alongside zone/name/value.
                    if (
                        r.record_type != forward_rtype
                        or r.zone_id != ip_zone.id
                        or r.name.lower() != exp_name
                        or r.value != exp_value
                    ):
                        report.mismatched.append(
                            MismatchItem(
                                record_id=r.id,
                                ip_id=ip.id,
                                ip_address=str(ip.address),
                                record_type=forward_rtype,
                                zone_id=r.zone_id,
                                # The zone the record is in now: with a zone
                                # move the name and value read the same on
                                # both sides, and this is what differs.
                                zone_name=_fwd_zone_name(r.zone_id),
                                current_name=r.name,
                                current_value=r.value,
                                expected_name=exp_name,
                                expected_value=exp_value,
                            )
                        )
        elif is_default_gateway:
            # Forward A/AAAA records for default-gateway-named IPs are stale by
            # definition (see _sync_dns_record). Surface them so the user
            # can clean up.
            for r in ip_forward_records:
                report.stale.append(
                    StaleItem(
                        record_id=r.id,
                        record_type=r.record_type,
                        zone_id=r.zone_id,
                        zone_name=_fwd_zone_name(r.zone_id),
                        name=r.name,
                        value=r.value,
                        reason="default-gateway-name",
                        ip_id=ip.id,
                    )
                )
        elif not ip_zone and primary_forward_records:
            # Forward zone was unassigned (or inherited to null) after A/AAAA
            # records were already published. No effective zone to match
            # against → mark them stale so the user can delete them. Same
            # intent as the ``no-forward-zone`` PTR branch below: keeps
            # "Sync DNS" able to clean up after a zone disassociation even
            # though the classifier otherwise has nothing to diff against.
            for r in primary_forward_records:
                report.stale.append(
                    StaleItem(
                        record_id=r.id,
                        record_type=r.record_type,
                        zone_id=r.zone_id,
                        zone_name=_fwd_zone_name(r.zone_id),
                        name=r.name,
                        value=r.value,
                        reason="no-forward-zone",
                        ip_id=ip.id,
                    )
                )

        if not is_default_gateway:
            for xz in extra_zones:
                x_name, x_value = _expected_a(ip.hostname, str(ip.address), xz.name)
                x_recs = [r for r in ip_forward_records if r.zone_id == xz.id]
                if not x_recs and not _own_alias_serves(
                    recs_by_ip.get(ip.id, []), xz.id, x_name, forward_rtype
                ):
                    report.missing.append(
                        MissingItem(
                            ip_id=ip.id,
                            ip_address=str(ip.address),
                            hostname=ip.hostname,
                            record_type=forward_rtype,
                            expected_name=x_name,
                            expected_value=x_value,
                            zone_id=xz.id,
                            zone_name=xz.name,
                        )
                    )
                for r in x_recs:
                    if (
                        r.record_type != forward_rtype
                        or r.name.lower() != x_name
                        or r.value != x_value
                    ):
                        report.mismatched.append(
                            MismatchItem(
                                record_id=r.id,
                                ip_id=ip.id,
                                ip_address=str(ip.address),
                                record_type=forward_rtype,
                                zone_id=r.zone_id,
                                zone_name=xz.name,
                                current_name=r.name,
                                current_value=r.value,
                                expected_name=x_name,
                                expected_value=x_value,
                            )
                        )

        # ── CNAME aliases (#6028) ────────────────────────────────────────────
        if ip_zone and not unpublishable:
            host_zones = [ip_zone.name, *(z.name for z in extra_zones)]
            current = host_names(ip.hostname.lower(), host_zones) | kept_here
            for r in recs_by_ip.get(ip.id, []):
                if not (r.ip_alias and r.record_type == "CNAME") or fqdn_key(r.value) in current:
                    continue
                alias_zone = zones_by_id.get(r.zone_id)
                if alias_zone is None or not ipam_authors_zone(alias_zone):
                    continue
                target = cname_alias_target(ip.hostname.lower(), alias_zone.name, host_zones)
                if target not in held_names and target != fqdn_key(f"{r.name}.{alias_zone.name}"):
                    stray_aliases.append((ip, r, alias_zone, target))

        # ── Reverse PTR ──────────────────────────────────────────────────────
        # Require BOTH zones: a PTR value has to be an FQDN, which means we
        # need a forward zone to supply the domain. Without a forward zone,
        # existing PTRs are stale (→ delete) rather than mismatched, because
        # there's no valid target to rewrite them to. See: if you only guard
        # on ``reverse_zone``, an un-assigned forward zone produces an
        # "expected" value of ``hostname.`` (bare label, no FQDN), and the
        # reconciler rewrites every PTR to that broken value instead of
        # deleting them.
        try:
            rz = pick_reverse_zone(
                subnet,
                ipaddress.ip_address(str(ip.address)),
                rev_cands,
                ip_zone.view_id if ip_zone else None,
            )
        except ValueError:
            continue
        if rz and ip_zone and (primary_unpublishable or blocked_primary):
            # Nothing the commit could write; see ``primary_unpublishable``.
            pass
        elif rz and ip_zone:
            try:
                exp_label, _ = _expected_ptr(str(ip.address), ip.hostname, rz.name)
                exp_value = (ip.hostname.lower() + "." + ip_zone.name.rstrip(".")).rstrip(".") + "."
            except ValueError:
                continue

            if ip_zone.view_id is None and rz.view_id is not None:
                view_gap.setdefault(rz.name, rz.view_id)

            if exp_label.lower() in await _cname_names(rz.id):
                # #4796 — a CNAME at the label (RFC 2317) holds no PTR, and
                # ``_sync_dns_record`` writes none and retracts any it finds
                # there. So none is expected, and one already there is stale.
                for r in ip_ptr_records:
                    report.stale.append(
                        StaleItem(
                            record_id=r.id,
                            record_type="PTR",
                            zone_id=r.zone_id,
                            zone_name=ptr_zone_names.get(r.zone_id, ""),
                            name=r.name,
                            value=r.value,
                            reason="cname-at-label",
                            ip_id=ip.id,
                        )
                    )
            elif not ip_ptr_records:
                report.missing.append(
                    MissingItem(
                        ip_id=ip.id,
                        ip_address=str(ip.address),
                        hostname=ip.hostname,
                        record_type="PTR",
                        expected_name=exp_label,
                        expected_value=exp_value,
                        zone_id=rz.id,
                        zone_name=rz.name,
                    )
                )
            else:
                for r in ip_ptr_records:
                    if r.zone_id != rz.id or r.name != exp_label or r.value.lower() != exp_value:
                        report.mismatched.append(
                            MismatchItem(
                                record_id=r.id,
                                ip_id=ip.id,
                                ip_address=str(ip.address),
                                record_type="PTR",
                                zone_id=r.zone_id,
                                zone_name=ptr_zone_names.get(r.zone_id, ""),
                                current_name=r.name,
                                current_value=r.value,
                                expected_name=exp_label,
                                expected_value=exp_value,
                            )
                        )
        elif rz and not ip_zone:
            # Forward zone was unassigned after PTRs were already published.
            # There's no valid FQDN to point them at now — mark them stale
            # so they get cleaned up when the user applies the sync.
            for r in ip_ptr_records:
                report.stale.append(
                    StaleItem(
                        record_id=r.id,
                        record_type="PTR",
                        zone_id=r.zone_id,
                        zone_name=ptr_zone_names.get(r.zone_id, ""),
                        name=r.name,
                        value=r.value,
                        reason="no-forward-zone",
                        ip_id=ip.id,
                    )
                )

    if view_gap:
        view_names = {
            vid: vname
            for vid, vname in (
                await db.execute(
                    select(DNSView.id, DNSView.name).where(DNSView.id.in_(view_gap.values()))
                )
            ).all()
        }
        pinned = ", ".join(
            f"{name} (view {view_names.get(vid, vid)})" for name, vid in sorted(view_gap.items())
        )
        report.reverse_view_gap = (
            "Some addresses are in a forward zone served in every view, but their "
            f"reverse zone is pinned to one view: {pinned}. Their PTR records answer "
            "in that view only, so the other views serve the names with no reverse. "
            "Set the reverse zone's view to none (Edit Zone) to serve it in every view."
        )

    edited = await hand_edited_values(db, [r.id for _, r, _, _ in stray_aliases])
    for ip, r, alias_zone, target in stray_aliases:
        if r.id in edited:
            continue
        report.mismatched.append(
            MismatchItem(
                record_id=r.id,
                ip_id=ip.id,
                ip_address=str(ip.address),
                record_type="CNAME",
                zone_id=alias_zone.id,
                zone_name=alias_zone.name,
                current_name=r.name,
                current_value=r.value,
                expected_name=r.name,
                expected_value=target,
            )
        )

    report.missing = await _drop_operator_held(db, report.missing)
    _hold_back_released(report, ips, recs_by_ip)
    _drop_not_written(report)
    return report


def is_released_address(ip: IPAddress) -> bool:
    """A free address that still carries a client's MAC or DUID (#6134).

    Its holder released it (before #6134, a deleted DHCP reservation left the
    name too), so publishing its name would answer for a host that is gone. An
    ``available`` address with a name alone, one an operator typed, is not one.
    """
    return bool(ip.status == "available" and (ip.mac_address or ip.duid) and not ip.auto_from_lease)


def is_held_back(ip: IPAddress) -> bool:
    """An address whose name Sync DNS does not publish: released, and still
    named. The report and the commit both ask this (#6306)."""
    return is_released_address(ip) and bool((ip.hostname or "").strip())


def _hold_back_released(
    report: DriftReport,
    ips: Sequence[IPAddress],
    recs_by_ip: dict[uuid.UUID, list[DNSRecord]],
) -> None:
    """Move released addresses out of ``missing`` and into ``held_back`` (#6134).

    Said rather than silently skipped. An address whose name is still published
    (an earlier sync republished it, or an operator typed the MAC and the name)
    is listed too: the two cannot be told apart, so it is not called stale.
    """
    released = {ip.id: ip for ip in ips if is_held_back(ip)}
    if not released:
        return
    report.held_back_records = [
        (m.ip_id, m.record_type, m.zone_id) for m in report.missing if m.ip_id in released
    ]
    unpublished = {m.ip_id for m in report.missing if m.ip_id in released}
    report.missing = [m for m in report.missing if m.ip_id not in released]
    # One whose name a CNAME holds as well (#6090) is said here only: deleting
    # the CNAME, as the other list advises, would not publish it.
    unpublished |= {b.ip_id for b in report.blocked if b.ip_id in released}
    report.blocked = [b for b in report.blocked if b.ip_id not in released]
    for ip_id, ip in released.items():
        published = any(
            not r.ip_alias and r.record_type in ("A", "AAAA", "PTR")
            for r in recs_by_ip.get(ip_id, [])
        )
        if published or ip_id in unpublished:
            report.held_back.append(
                HeldBackItem(
                    ip_id=ip_id,
                    ip_address=str(ip.address),
                    hostname=ip.hostname or "",
                    published=published,
                )
            )


def _rr_identity(
    zone_id: uuid.UUID,
    name: str,
    rtype: str,
    value: str,
    readings: dict[uuid.UUID, tuple[str, bool]],
) -> tuple[str, ...]:
    """The #1230 identity of a record, as ``_operator_record_twin`` in the
    IPAM router matches it: owner name case-insensitive, value trimmed. A PTR
    target compares as the zone's servers serve it (#2045): case-insensitive,
    and a target without its trailing dot is relative to the reverse zone on
    BIND9 / Technitium / Windows Path A, so it does not hide a missing PTR
    there."""
    v = value.strip()
    if rtype.upper() in ("A", "AAAA"):
        v = address_value_key(v)  # one address however it is spelled (#5826)
    if rtype.upper() == "PTR" and zone_id in readings:
        zone_name, relative = readings[zone_id]
        v = ptr_target_key(v, zone_name, relative=relative)
    return (str(zone_id), name.lower(), rtype.upper(), v)


async def _drop_operator_held(db: AsyncSession, missing: list[MissingItem]) -> list[MissingItem]:
    """Drop the "missing" records an operator already wrote (#1867).

    ``_sync_dns_record`` adopts an identical operator-written record instead
    of writing a twin, and the adopted row is neither ``auto_generated`` nor
    linked by ``ip_address_id``, so the classifier above cannot see it. Without
    this, an adopted address reads as missing on every check, and applying the
    sync changes nothing.

    A record the address is linked to (``dns_record_id``, which Populate from
    DNS sets, #2251) counts whatever view it is scoped to: applying the sync
    would write a record of no view beside it, which every view of the zone
    renders (#5826).
    """
    if not missing:
        return missing
    names = sorted({m.expected_name.lower() for m in missing})
    zone_ids = list({m.zone_id for m in missing})
    rows = (
        await db.execute(
            select(DNSRecord.zone_id, DNSRecord.name, DNSRecord.record_type, DNSRecord.value).where(
                DNSRecord.auto_generated.is_(False),
                DNSRecord.view_id.is_(None),
                DNSRecord.zone_id.in_(zone_ids),
                func.upper(DNSRecord.record_type).in_(["A", "AAAA", "PTR"]),
                DNSRecord.priority.is_(None),
                DNSRecord.weight.is_(None),
                DNSRecord.port.is_(None),
                # One array parameter: a /16's worth of names as an IN list
                # would pass asyncpg's bind-parameter limit.
                func.lower(DNSRecord.name) == any_(literal(names, ARRAY(String))),
            )
        )
    ).all()
    readings = await zone_target_readings(
        db, {m.zone_id for m in missing if m.record_type.upper() == "PTR"}
    )
    held = {_rr_identity(z, n, t, v, readings) for z, n, t, v in rows}
    linked_rows = (
        await db.execute(
            select(
                IPAddress.id,
                DNSRecord.zone_id,
                DNSRecord.name,
                DNSRecord.record_type,
                DNSRecord.value,
            )
            .join(DNSRecord, DNSRecord.id == IPAddress.dns_record_id)
            .where(
                IPAddress.id.in_({m.ip_id for m in missing}),
                DNSRecord.auto_generated.is_(False),
                func.upper(DNSRecord.record_type).in_(["A", "AAAA"]),
            )
        )
    ).all()
    linked = {(i, _rr_identity(z, n, t, v, readings)) for i, z, n, t, v in linked_rows}

    def _identity(m: MissingItem) -> tuple[str, ...]:
        return _rr_identity(m.zone_id, m.expected_name, m.record_type, m.expected_value, readings)

    return [
        m for m in missing if _identity(m) not in held and (m.ip_id, _identity(m)) not in linked
    ]
