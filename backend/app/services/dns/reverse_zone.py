"""Reverse-zone auto-creation for subnets that have DNS assignment.

When a subnet has a DNS assignment — its own ``dns_zone_id`` /
``dns_group_ids``, or the DNS it inherits from its block chain or space
(spatiumddi#1149) — SpatiumDDI creates the corresponding reverse zone
(``*.in-addr.arpa.`` or ``*.ip6.arpa.``) in the assigned server group if one
does not already exist.

Keeping the logic in the service layer (rather than inside the IPAM router)
satisfies the "driver abstraction / thin router" non-negotiable from
``CLAUDE.md``.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import structlog
from sqlalchemy import select, text, update

from app.core.agent_wake import collect_wake, dns_group_channel
from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.dns.new_object_defaults import default_zone_ttl
from app.services.dns.sync_check import (  # noqa: F401 — cidrs_overlap, reverse_zone_network re-exported
    _effective_dns,
    bound_dns_groups,
    cidrs_overlap,
    ipam_authors_zone,
    reverse_zone_network,
    reverse_zone_pieces,
)
from app.services.ipam.zone_binding import prune_zone_ids
from app.services.lock_order import lock_zone_rows
from app.services.tenancy import every_tenant, session_scope

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models.auth import User
    from app.services.soft_delete import SoftDeleteBatch

logger = structlog.get_logger(__name__)

# #844 — log-dedupe for the cross-space refusal below. The ensure path runs
# per IP allocation, so an unfixed misconfig would otherwise emit one warning
# per allocation forever; warn once per (subnet, zone) pair per process, and
# demote repeats to debug. Log suppression only — never consulted for logic.
_cross_space_warned: set[tuple[str, str]] = set()
# #1932 — the same dedupe for the cloud opt-out skip below.
_cloud_optout_warned: set[tuple[str, str]] = set()


def cloud_reverse_optout_message(group_name: str, driver: str) -> str:
    """Why a subnet in a cloud DNS group gets no reverse zone (#1932). One
    sentence, shown in the IPAM DNS sync report and logged."""
    return (
        f"No reverse zone is created for this subnet: DNS group {group_name!r} "
        f"runs the cloud driver {driver!r}, which bills per hosted zone, and "
        f"auto-creating reverse zones there is off. PTR records are skipped. "
        f"Turn on 'Auto-create reverse zones at the provider' on the group to "
        f"create them, or create the reverse zone yourself."
    )


async def cloud_reverse_optout_driver(db: AsyncSession, group: DNSServerGroup) -> str | None:
    """The cloud driver that keeps reverse zones from being auto-created in
    ``group``, or None when they may be (#1932): the group runs a
    ``CLOUD_DNS_DRIVERS`` driver and has not opted in."""
    if group.auto_reverse_zones_at_provider:
        return None
    from app.drivers.dns import CLOUD_DNS_DRIVERS  # noqa: PLC0415
    from app.models.dns import DNSServer  # noqa: PLC0415

    drivers = (
        (await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group.id)))
        .scalars()
        .all()
    )
    return next((d for d in sorted(set(drivers)) if d in CLOUD_DNS_DRIVERS), None)


def compute_reverse_zone_names(network: str) -> list[str]:
    """The reverse-zone FQDNs (trailing dot) that cover ``network``, in address
    order — one zone per /24 the subnet spans (spatiumddi#1840).

    One zone PER PIECE, never one enclosing zone: a /16 zone for a /23 would
    make SpatiumDDI authoritative for 510 addresses that are not the subnet's,
    shadowing reverse DNS someone else serves. The piece is the zone boundary
    that lies inside the subnet:

    * IPv4 /17–/32: the /24 (a /23 gets two zones, a /20 sixteen, a /17 128; a
      /25 or longer shares its /24's zone with its neighbours).
    * IPv4 /9–/16: the /16 (a /16 gets its one zone, a /12 sixteen). Per-/24
      would be up to 32,768 zones; each /16 here lies wholly inside the
      subnet, so the zone still claims nothing that is not its own.
    * IPv4 /0–/8: the /8 (up to 256 zones).
    * IPv6: the next nibble boundary at or past the prefix length — a /44,
      /48, /56 and /64 each get one zone, a non-aligned /55 its two /56 zones,
      a /45 its eight /48s (never more than 8 for a real prefix).
    """
    net = ipaddress.ip_network(network, strict=False)
    # bits per reverse label, and labels in a full reverse pointer
    bits, total = (8, 4) if isinstance(net, ipaddress.IPv4Network) else (4, 32)
    names: list[str] = []
    for piece in reverse_zone_pieces(net):
        parts = piece.network_address.reverse_pointer.split(".")
        labels = piece.prefixlen // bits  # octets (IPv4) or nibbles (IPv6) kept
        keep = parts[:total][total - labels :]
        names.append(".".join(keep + parts[total:]) + ".")
    return names


async def _inherited_dns_group(db: AsyncSession, subnet: Subnet) -> uuid.UUID | None:
    """The server group of the DNS ``subnet`` inherits (spatiumddi#1149): the
    effective forward zone's group, else the first effective ``dns_group_ids``
    entry, else ``None``.

    ``_effective_dns`` is the walk the drift check and ``GET
    /subnets/{id}/effective-dns`` share (subnet → block ancestors → space,
    honouring each level's inherit toggle), so the reverse zone lands in the
    group the subnet's forward records and PTR lookups already resolve to
    (``_resolve_effective_dns`` / ``_resolve_reverse_zone`` in the IPAM
    router).
    """
    group_ids, zone_id = await _effective_dns(db, subnet)
    if zone_id is not None:
        zone = await db.get(DNSZone, zone_id)
        if zone is not None:
            return zone.group_id
    for raw in group_ids:
        try:
            return uuid.UUID(str(raw))
        except (ValueError, TypeError):
            continue
    return None


async def _resolve_reverse_group(
    db: AsyncSession,
    subnet: Subnet,
    *,
    dns_group_id: uuid.UUID | None = None,
    dns_zone_id: uuid.UUID | None = None,
) -> DNSServerGroup | None:
    """The server group ``subnet``'s reverse zones live in, or ``None`` when it
    has none (explicit argument, the subnet's zone / ``dns_group_ids``, then the
    inherited DNS, spatiumddi#1149). Shared by the create path and
    :func:`plan_reverse_zones` so a preview cannot drift from the commit."""
    group_id = dns_group_id
    if group_id is None:
        # Direct subnet-level zone assignment
        subnet_zone_id = getattr(subnet, "dns_zone_id", None) or dns_zone_id
        if subnet_zone_id:
            zone = await db.get(DNSZone, subnet_zone_id)
            if zone is not None:
                group_id = zone.group_id
    if group_id is None:
        subnet_groups = getattr(subnet, "dns_group_ids", None) or []
        if subnet_groups:
            try:
                group_id = uuid.UUID(str(subnet_groups[0]))
            except (ValueError, TypeError):
                group_id = None
    if group_id is None:
        # spatiumddi#1149 — nothing on the subnet itself: a subnet left on
        # "Inherit from parent" (the console's default, which sends no DNS
        # fields at all) takes its block's or space's group, so it gets the
        # reverse zone Getting Started promises "once the subnet has an
        # effective DNS group/zone". Consulted only when the subnet names no
        # DNS of its own, so every subnet that resolved a group before
        # resolves the same one now.
        group_id = await _inherited_dns_group(db, subnet)

    if group_id is None:
        logger.debug(
            "reverse_zone_skipped_no_group",
            subnet_id=str(subnet.id),
            network=str(subnet.network),
        )
        return None

    group = await db.get(DNSServerGroup, group_id)
    if group is None:
        logger.warning(
            "reverse_zone_group_missing",
            subnet_id=str(subnet.id),
            group_id=str(group_id),
        )
    return group


async def _live_reverse_zones(
    db: AsyncSession,
    group: DNSServerGroup,
    names: list[str],
    view_id: uuid.UUID | None,
) -> list[DNSZone]:
    """Zones of ``names`` already live in ``group`` (one query; trashed rows are
    filtered by the soft-delete layer, so a trashed zone is absent, not
    restored). #4941 — a forward zone pinned to a view takes its PTRs only into
    a reverse zone of that view or of none (#4797), so a zone of the name pinned
    to ANOTHER view of the group is not the subnet's: it neither stands in for
    it nor is it returned, and the one made later is pinned to the forward
    zone's view (the (group, view, name) key lets both exist). A same-view zone
    beats an unpinned one of the name; never row order."""
    found = [
        z
        for z in (
            (
                await db.execute(
                    select(DNSZone).where(DNSZone.group_id == group.id, DNSZone.name.in_(names))
                )
            )
            .scalars()
            .all()
        )
        if view_id is None or z.view_id is None or z.view_id == view_id
    ]
    found.sort(key=lambda z: z.view_id != view_id)
    by_name: dict[str, DNSZone] = {}
    for z in found:
        by_name.setdefault(z.name, z)
    return list(by_name.values())


def _serves_view(z: DNSZone, view_id: uuid.UUID | None) -> bool:
    """Whether ``z`` answers for every view the forward zone is served in
    (#5469): a zone of no view always does, one pinned to a view only when the
    forward zone is pinned to that same view. A forward zone of NO view is
    served in every view, so a covering zone pinned to just one of them leaves
    the others without a reverse zone for the subnet."""
    return z.view_id is None or z.view_id == view_id


async def _covering_reverse_zones(
    db: AsyncSession,
    group: DNSServerGroup,
    subnet: Subnet,
    names: list[str],
    view_id: uuid.UUID | None,
) -> dict[str, DNSZone]:
    """For each of ``names`` the zone of ``group`` (and view) that holds it under
    a SHORTER name (#5146): ``5.10.in-addr.arpa.`` over ``16.5.10.in-addr.arpa.``.
    A server answers a name from the deepest zone it holds, so a primary made
    inside it would take every lookup of the range from the covering zone (a
    forwarder's, a secondary's or a stub's server, or a wider primary's PTRs),
    silently. The covering zone owns those names: none is made, and the PTR
    pick already writes into it when it is a primary. The most specific
    covering zone wins. A zone IPAM made for ANOTHER subnet is not an owner
    (it is that subnet's, shared by the rules of #844 / #1066), unless that
    subnet is a live, non-overlapping sibling in this subnet's own IP space
    (#5670): a Split hands the parent's wide zone to its first child, and the
    other children's PTRs are still in it, so a zone made inside it would
    empty their reverse lookups."""
    wanted: dict[str, list[str]] = {}
    for name in names:
        labels = name.rstrip(".").split(".")
        # Every proper suffix that is still a reverse name: stop short of the
        # bare ``in-addr.arpa`` / ``ip6.arpa`` root.
        wanted[name] = [".".join(labels[i:]) + "." for i in range(1, len(labels) - 2)]
    suffixes = {w for ws in wanted.values() for w in ws}
    if not suffixes:
        return {}
    rows = (
        (
            await db.execute(
                select(DNSZone).where(DNSZone.group_id == group.id, DNSZone.name.in_(suffixes))
            )
        )
        .scalars()
        .all()
    )
    other_ids = {
        z.linked_subnet_id
        for z in rows
        if z.is_auto_generated and z.linked_subnet_id not in (None, subnet.id)
    }
    siblings: set[uuid.UUID] = set()
    if other_ids:
        mine = ipaddress.ip_network(str(subnet.network), strict=False)
        for other in (await db.execute(select(Subnet).where(Subnet.id.in_(other_ids)))).scalars():
            net = ipaddress.ip_network(str(other.network), strict=False)
            if other.space_id == subnet.space_id and not (
                net.version == mine.version and net.overlaps(mine)
            ):
                siblings.add(other.id)
    usable = [
        z
        for z in rows
        if _serves_view(z, view_id)
        and not (
            z.is_auto_generated
            and z.linked_subnet_id not in (None, subnet.id)
            and z.linked_subnet_id not in siblings
        )
    ]
    out: dict[str, DNSZone] = {}
    for name, candidates in wanted.items():
        for cand in candidates:  # longest suffix (most specific) first
            hits = [z for z in usable if z.name == cand]
            if hits:
                hits.sort(key=lambda z: z.view_id != view_id)
                out[name] = hits[0]
                break
    return out


async def _zones_of_other_spaces(
    db: AsyncSession, subnet: Subnet, zones: list[DNSZone]
) -> set[uuid.UUID]:
    """The ids of ``zones`` linked to a subnet of another IP space than
    ``subnet``'s. Every tenant's subnets are read, and the trashed ones, as the
    link outlives both; a tenant user is not told such a zone exists."""
    linked = {z.linked_subnet_id for z in zones if z.linked_subnet_id}
    if not linked:
        return set()
    query = (
        select(Subnet.id)
        .where(Subnet.id.in_(linked), Subnet.space_id != subnet.space_id)
        .execution_options(include_deleted=True)
    )
    with every_tenant(db):
        others = set(await db.scalars(query))
    return {z.id for z in zones if z.linked_subnet_id in others}


async def plan_reverse_zones(
    db: AsyncSession,
    subnet: Subnet,
    names: list[str],
    *,
    honour_opt_out: bool = True,
) -> tuple[list[str], list[str]]:
    """Read-only twin of :func:`ensure_reverse_zones_for_subnet` for the names
    in ``names`` (the zone set of the CIDR the subnet will have): the
    ``(existing, will_create)`` lists the commit will produce (#4987). Same
    opt-out, group resolution, view pin, authored-zone and cloud opt-out rules;
    a subnet with no DNS group, or opted out, gets ``([], [])``. A tenant
    user's ``existing`` leaves out a zone linked to another space's subnet.
    Writes nothing.
    """
    if honour_opt_out and getattr(subnet, "skip_reverse_zone", False):
        return [], []
    group = await _resolve_reverse_group(db, subnet)
    if group is None:
        return [], []
    view_id = await _forward_view_id(db, subnet, None, group.id)
    by_name = {z.name: z for z in await _live_reverse_zones(db, group, names, view_id)}
    covered = await _covering_reverse_zones(db, group, subnet, names, view_id)
    existing = [n for n in names if n in by_name and ipam_authors_zone(by_name[n])]
    if existing and session_scope(db) is not None:
        other_space = await _zones_of_other_spaces(db, subnet, [by_name[n] for n in existing])
        existing = [n for n in existing if by_name[n].id not in other_space]
    missing = [n for n in names if n not in by_name and n not in covered]
    if missing and (
        session_scope(db) is not None  # a tenant user's write creates none
        or await cloud_reverse_optout_driver(db, group) is not None
    ):
        missing = []
    return existing, missing


async def lock_reverse_zones_for_cidr(db: AsyncSession, subnet: Subnet, names: list[str]) -> None:
    """Row-lock the live reverse zones of ``names`` that the subnet's DNS group
    already holds, in id order, without writing anything (#4995).

    A caller that is about to write ``audit_log`` rows and then run
    :func:`ensure_reverse_zones_for_subnet` (a resize: the new CIDR may keep one
    zone and create the next) calls this FIRST. Locking a zone after the audit
    row's flush takes the audit-chain lock breaks the order ``lock_order``
    documents (#3503), so a concurrent record create holding the zone could
    deadlock with it. Same opt-out and group resolution as the ensure; no-op
    when the subnet has no group or opted out.
    """
    if getattr(subnet, "skip_reverse_zone", False):
        return
    group = await _resolve_reverse_group(db, subnet)
    if group is None:
        return
    view_id = await _forward_view_id(db, subnet, None, group.id)
    found = await _live_reverse_zones(db, group, names, view_id)
    await lock_zone_rows(db, [z.id for z in found])


async def ensure_reverse_zones_for_subnet(
    db: AsyncSession,
    subnet: Subnet,
    current_user: User | None,
    *,
    dns_group_id: uuid.UUID | None = None,
    dns_zone_id: uuid.UUID | None = None,
    honour_opt_out: bool = True,
    view_zone_id: uuid.UUID | None = None,
    defer_audits: bool = False,
) -> list[DNSZone]:
    """Create the matching reverse zones for ``subnet`` where they do not exist:
    one per /24 it spans (``compute_reverse_zone_names``, spatiumddi#1840).

    A subnet created with ``skip_reverse_zone`` opted out and stays out
    (spatiumddi#2735): every path here — the address-sync catch-up, a resize,
    the bulk backfills — returns ``[]`` for it. Only an operator asking for
    THIS subnet's zone by name (``honour_opt_out=False``, the per-subnet
    backfill endpoint) overrides it.

    Resolution of the server group:

    1. Explicit ``dns_group_id`` argument wins.
    2. Otherwise the subnet's own ``dns_zone_id`` (or the ``dns_zone_id``
       argument) names it through the zone's group, then the subnet's own
       ``dns_group_ids[0]``.
    3. Otherwise the DNS the subnet inherits — the first block up its chain
       with inheritance off, else its space — the same walk
       ``GET /subnets/{id}/effective-dns`` answers with: the effective zone's
       group, then the effective ``dns_group_ids[0]`` (spatiumddi#1149).
    4. If no group can be resolved the call is a no-op and returns ``[]``.

    The function is idempotent, per zone of the set: one that already exists
    in the resolved group is returned unchanged (or, #844,
    refused when an overlapping subnet in another IP space owns it — however
    the group was resolved). A zone of that name SpatiumDDI does not author —
    a forwarder, a secondary or a stub — is not adopted: another server owns
    the subnet's reverse names, so that zone is left out of the result and
    nothing is created beside it (spatiumddi#1419).

    ``view_zone_id`` names the forward zone an ADDRESS is written to (#5470): the
    reverse zones are then pinned to that zone's view rather than the subnet's
    own forward zone's, so an address put in an additional zone of another
    view gets a reverse zone served where its PTR goes.

    A tenant user's request (#4263) creates none: DNS is shared between
    tenants and closed to them, and the network is the tenant's own choice.
    Zones that already exist are used as above; when the subnet is left without
    one for part of its range, the request's answer says so
    (``note_reverse_zone_withheld``). An operator creates it, for example with
    the reverse-zone backfill.

    Writes an ``audit_log`` entry on newly-created zones; ``defer_audits``
    holds it to the commit, for a caller that works on long after this and must
    not hold the audit-chain lock meanwhile (#6334).
    """
    if honour_opt_out and getattr(subnet, "skip_reverse_zone", False):
        return []

    # 1. Resolve the server group
    group = await _resolve_reverse_group(
        db, subnet, dns_group_id=dns_group_id, dns_zone_id=dns_zone_id
    )
    if group is None:
        return []

    # 2. Compute the reverse FQDNs — one per /24 (nibble piece) the subnet spans
    try:
        names = compute_reverse_zone_names(str(subnet.network))
    except ValueError:
        logger.warning(
            "reverse_zone_compute_failed",
            subnet_id=str(subnet.id),
            network=str(subnet.network),
        )
        return []

    # 3. Zones of the set that already exist (one query, not one per name).
    # #4941 — a forward zone pinned to a view takes its PTRs only into a
    # reverse zone of that view or of none (#4797), so a zone of the name
    # pinned to ANOTHER view of the group is not the subnet's: it neither
    # stands in for it nor is it returned, and the one made below is pinned
    # to the forward zone's view (the (group, view, name) key lets both exist).
    view_id = await _forward_view_id(db, subnet, dns_zone_id, group.id, view_zone_id)
    found = await _live_reverse_zones(db, group, names, view_id)
    by_name = {z.name: z for z in found}
    # #5146 — a name a wider zone of the group already holds is that zone's.
    covered = await _covering_reverse_zones(db, group, subnet, names, view_id)
    for name in covered:
        if name not in by_name:
            logger.debug(
                "reverse_zone_covered",
                subnet_id=str(subnet.id),
                name=name,
                covering_zone_id=str(covered[name].id),
                covering_zone=covered[name].name,
                zone_type=covered[name].zone_type,
            )
    names = [n for n in names if n in by_name or n not in covered]
    may_create = session_scope(db) is None
    if may_create and found and any(n not in by_name for n in names):
        # #3503 — a zone created below is audited, and that audit row's flush
        # takes the audit-chain lock. The caller's PTR may then go into one of
        # the zones that ALREADY exist (a /23 with one /24 zone in place), and
        # bumping its serial after that lock deadlocks against a record create
        # holding the row. Take those rows first, in id order. Only on this
        # path: with nothing to create there is no audit row and no lock.
        await db.execute(
            select(DNSZone.id)
            .where(DNSZone.id.in_(sorted(z.id for z in found)))
            .order_by(DNSZone.id)
            .with_for_update(key_share=True)
        )
    # #1932 — a cloud group that has not opted in gets no NEW reverse zone.
    # Ones it already holds are still returned, as they were.
    optout_driver = (
        await cloud_reverse_optout_driver(db, group)
        if may_create and any(n not in by_name for n in names)
        else None
    )
    if optout_driver is not None:
        key = (str(subnet.id), str(group.id))
        log_fn = logger.debug if key in _cloud_optout_warned else logger.warning
        _cloud_optout_warned.add(key)
        log_fn(
            "reverse_zone_skipped_cloud_optout",
            subnet_id=str(subnet.id),
            network=str(subnet.network),
            group_id=str(group.id),
            driver=optout_driver,
            missing=sum(1 for n in names if n not in by_name),
        )
    out: list[DNSZone] = []
    for name in names:
        if name not in by_name and (not may_create or optout_driver is not None):
            continue
        zone = await _ensure_zone_named(
            db,
            subnet,
            group,
            name,
            by_name.get(name),
            current_user,
            view_id,
            defer_audits=defer_audits,
        )
        if zone is not None:
            out.append(zone)
            if zone.agentless_create_due_at is not None:
                # #6157 — an earlier create is still outstanding: the caller
                # is told about it too, not only about a zone made just now.
                from app.services.dns.record_ops import note_zone_provision  # noqa: PLC0415

                note_zone_provision(db, zone.id)
    if not may_create and len(out) < len(names):
        # Missing, or another subnet's (#844): the answer does not say which.
        from app.services.dns.record_ops import note_reverse_zone_withheld  # noqa: PLC0415

        note_reverse_zone_withheld(db)
    if any(z.name not in by_name for z in out):
        # One wake for the whole set, however many zones it created (a /17
        # makes 128): the collector is a set, flushed once after the commit,
        # so the agents re-render once rather than waiting for the safety
        # tick. No-op outside a request (Celery callers converge on the
        # bundle-dirty render, which wakes its own servers).
        collect_wake(dns_group_channel(group.id))
    return out


async def _forward_view_id(
    db: AsyncSession,
    subnet: Subnet,
    dns_zone_id: uuid.UUID | None,
    group_id: uuid.UUID,
    view_zone_id: uuid.UUID | None = None,
) -> uuid.UUID | None:
    """The view of the subnet's forward zone, when that zone is in ``group_id``
    (#4941): the view its reverse zone must be pinned to. ``None`` when the
    subnet has no forward zone (own or inherited), or it is pinned to no view.
    ``view_zone_id`` (an address's own zone, #5470) takes precedence."""
    if view_zone_id is not None:
        own = await db.get(DNSZone, view_zone_id)
        if own is not None and own.deleted_at is None and own.group_id == group_id:
            return own.view_id
    zone_id = getattr(subnet, "dns_zone_id", None) or dns_zone_id
    if zone_id is None:
        # #5145 — a subnet on "Inherit from parent" names no zone of its own:
        # its records go to the effective one, the zone the PTR writer and the
        # drift check read the view of.
        _, zone_id = await _effective_dns(db, subnet)
    if zone_id is None:
        return None
    zone = await db.get(DNSZone, zone_id)
    if zone is None or zone.group_id != group_id:
        return None
    return zone.view_id


async def ensure_reverse_zone_for_subnet(
    db: AsyncSession,
    subnet: Subnet,
    current_user: User | None,
    *,
    dns_group_id: uuid.UUID | None = None,
    dns_zone_id: uuid.UUID | None = None,
    honour_opt_out: bool = True,
) -> DNSZone | None:
    """:func:`ensure_reverse_zones_for_subnet`, returning the first zone of the
    set (or ``None``)."""
    zones = await ensure_reverse_zones_for_subnet(
        db,
        subnet,
        current_user,
        dns_group_id=dns_group_id,
        dns_zone_id=dns_zone_id,
        honour_opt_out=honour_opt_out,
    )
    return zones[0] if zones else None


async def _ensure_zone_named(
    db: AsyncSession,
    subnet: Subnet,
    group: DNSServerGroup,
    reverse_name: str,
    existing: DNSZone | None,
    current_user: User | None,
    view_id: uuid.UUID | None = None,
    *,
    defer_audits: bool = False,
) -> DNSZone | None:
    """Idempotently ensure ONE reverse zone of ``subnet``'s set exists.
    ``existing`` is the zone of that name already in the group, if any."""
    # Idempotency — an existing zone with this FQDN in this group is returned.
    if existing is not None and not ipam_authors_zone(existing):
        # #1419 — a forwarder, a secondary or a stub of this name: another
        # server owns the subnet's reverse names. It is not the subnet's
        # reverse zone (IPAM writes no PTR into it), and the (group_id,
        # view_id, name) unique constraint leaves no room for a primary
        # beside it.
        logger.debug(
            "reverse_zone_not_authored",
            subnet_id=str(subnet.id),
            zone_id=str(existing.id),
            name=reverse_name,
            zone_type=existing.zone_type,
        )
        return None
    if existing is not None:
        # #844 — an OVERLAPPING CIDR in another IP space computes the same
        # reverse zone name, and the (group_id, view_id, name) unique
        # constraint means a second zone can't exist. Silently reusing the
        # other space's zone would merge two tenants' PTRs onto the same
        # names (cross-tenant hostname disclosure), so refuse: this subnet's
        # IPs simply get no PTR until the operator gives the overlapping
        # space its own DNS group. Non-overlapping subnets sharing an
        # aggregated /24 zone (even across spaces) keep working — their PTR
        # names are disjoint, so there is nothing to leak.
        if existing.linked_subnet_id is not None and existing.linked_subnet_id != subnet.id:
            # Whose zone it is does not depend on who asks: through a tenant's
            # filter another tenant's subnet would read as deleted.
            with every_tenant(db):
                linked = (
                    await db.execute(
                        select(Subnet.space_id, Subnet.network).where(
                            Subnet.id == existing.linked_subnet_id
                        )
                    )
                ).first()
            if linked is None:
                # Dangling link — the owning subnet was deleted but its zone
                # survived (linked_subnet_id is ondelete=SET NULL on hard
                # delete, but a stale id can linger). Re-link to the live
                # subnet so the zone is attributable again instead of
                # becoming permanently "shared with everyone".
                existing.linked_subnet_id = subnet.id
                await db.flush()
                logger.info(
                    "reverse_zone_relinked",
                    zone_id=str(existing.id),
                    subnet_id=str(subnet.id),
                    name=reverse_name,
                )
            elif linked[0] != subnet.space_id and cidrs_overlap(linked[1], subnet.network):
                key = (str(subnet.id), str(existing.id))
                log_fn = logger.debug if key in _cross_space_warned else logger.warning
                _cross_space_warned.add(key)
                log_fn(
                    "reverse_zone_cross_space_conflict",
                    subnet_id=str(subnet.id),
                    space_id=str(subnet.space_id),
                    zone_id=str(existing.id),
                    name=reverse_name,
                    linked_subnet_id=str(existing.linked_subnet_id),
                    note="reverse zone owned by an overlapping subnet in "
                    "another IP space; refusing to share it — use a separate "
                    "DNS server group per overlapping IP space (#844)",
                )
                return None
        logger.debug(
            "reverse_zone_already_exists",
            subnet_id=str(subnet.id),
            zone_id=str(existing.id),
            name=reverse_name,
        )
        return existing

    # 4. Create the reverse zone
    zone = DNSZone(
        group_id=group.id,
        view_id=view_id,
        name=reverse_name,
        zone_type="primary",
        kind="reverse",
        ttl=await default_zone_ttl(db, group.id),  # #3087
        is_auto_generated=True,
        linked_subnet_id=subnet.id,
    )
    db.add(zone)
    await db.flush()
    # #1932 — an agentless group (technitium_api / Windows Path B / cloud)
    # only gets the zone when it is pushed; the zone endpoints do that, this
    # path used to create the row alone, so every PTR op failed with "No such
    # zone". Marked and queued for after the commit, ahead of the record ops;
    # every create path that reaches the provider for an auto zone is here
    # (IPAM create / auto-sync / DDNS / subnet create all call this).
    from app.services.dns.record_ops import (  # noqa: PLC0415
        provision_zone_at_agentless_servers,
    )

    await provision_zone_at_agentless_servers(db, zone)

    audit = AuditLog(
        user_id=current_user.id if current_user else None,
        user_display_name=(current_user.display_name if current_user else "system"),
        auth_source=current_user.auth_source if current_user else "system",
        action="create",
        resource_type="dns_zone",
        resource_id=str(zone.id),
        resource_display=f"{reverse_name} (auto-reverse for {subnet.network})",
        result="success",
        new_value={
            "auto_generated": True,
            "linked_subnet_id": str(subnet.id),
            "kind": "reverse",
            "group_id": str(group.id),
        },
    )
    if defer_audits:
        from app.services.integration_ownership import defer_audit  # noqa: PLC0415

        defer_audit(db, audit)
    else:
        db.add(audit)
    logger.info(
        "reverse_zone_auto_created",
        subnet_id=str(subnet.id),
        zone_id=str(zone.id),
        name=reverse_name,
        group_id=str(group.id),
        at=datetime.now(UTC).isoformat(),
    )
    return zone


async def auto_reverse_zones_in_view_of(
    db: AsyncSession, zone: DNSZone, new_view_id: uuid.UUID | None
) -> tuple[list[DNSZone], list[tuple[DNSZone, DNSZone]]]:
    """The reverse zones IPAM made that sit in ``zone``'s view because ``zone`` is
    the forward zone of a subnet writing its PTRs there (#5147): auto-made, in
    ``zone``'s group and pinned to the same view (#4941 pins them there, so the
    PTRs are served where the names are), and covering a live subnet bound to
    the group whose effective forward zone is ``zone``. Whichever subnet the
    zone is linked to: an aggregated /24 is shared by the subnets of its range.

    Returns ``(zones, conflicts)``. A conflict is ``(reverse zone, other forward
    zone)``: the reverse zone also takes the PTRs of a subnet whose forward zone
    is another one pinned to the same view, so a move to ``new_view_id`` (a
    view) would take that subnet's PTRs out of the view serving its names, and
    leaving it would strand ``zone``'s. A move to no view conflicts with
    nothing: an unpinned zone is served in every view. Read-only; empty for a
    zone pinned to no view (its reverse zones follow no pin) and for IPAM's own
    reverse zones."""
    if zone.view_id is None or zone.is_auto_generated:
        return [], []
    candidates = (
        (
            await db.execute(
                select(DNSZone)
                .where(
                    DNSZone.group_id == zone.group_id,
                    DNSZone.view_id == zone.view_id,
                    DNSZone.is_auto_generated.is_(True),
                    DNSZone.kind == "reverse",
                    DNSZone.id != zone.id,
                )
                .order_by(DNSZone.name)
            )
        )
        .scalars()
        .all()
    )
    out: list[DNSZone] = []
    conflicts: list[tuple[DNSZone, DNSZone]] = []
    for rev in candidates:
        covered = reverse_zone_network(rev.name)
        if covered is None:
            continue
        writer_ids = (
            await db.execute(
                text(
                    "SELECT id FROM subnet WHERE deleted_at IS NULL "
                    "AND network && CAST(:covered AS cidr) ORDER BY network, id"
                ),
                {"covered": str(covered)},
            )
        ).scalars()
        moves = False
        other: DNSZone | None = None
        for sid in list(writer_ids):
            subnet = await db.get(Subnet, sid)
            if subnet is None:
                continue
            groups, forward = await bound_dns_groups(db, subnet)
            if rev.group_id not in groups or forward is None:
                continue
            if forward.id == zone.id:
                moves = True
            elif (
                other is None
                and new_view_id is not None
                and forward.group_id == rev.group_id
                and forward.view_id == rev.view_id
            ):
                other = forward
        if moves:
            out.append(rev)
            if other is not None:
                conflicts.append((rev, other))
    return out, conflicts


async def rehome_auto_reverse_zones(
    db: AsyncSession,
    reverse_zones: list[DNSZone],
    new_view_id: uuid.UUID | None,
    forward_zone: DNSZone,
    current_user: User | None,
) -> None:
    """Re-pin ``reverse_zones`` (:func:`auto_reverse_zones_in_view_of`) to
    ``new_view_id`` with their forward zone (#5147), one audit row each. The
    caller holds the render guard that refuses a move landing on a zone of the
    same name, and wakes the group."""
    if not reverse_zones:
        return
    await lock_zone_rows(db, [z.id for z in reverse_zones])
    for rev in reverse_zones:
        before = rev.view_id
        rev.view_id = new_view_id
        db.add(
            AuditLog(
                user_id=current_user.id if current_user else None,
                user_display_name=(current_user.display_name if current_user else "system"),
                auth_source=current_user.auth_source if current_user else "system",
                action="update",
                resource_type="dns_zone",
                resource_id=str(rev.id),
                resource_display=f"{rev.name} (auto-reverse follows {forward_zone.name})",
                changed_fields=["view_id"],
                old_value={"view_id": str(before) if before else None},
                new_value={"view_id": str(new_view_id) if new_view_id else None},
                result="success",
            )
        )


# ── Retirement (spatiumddi#1066) ──────────────────────────────────────────────
#
# A subnet's auto-created reverse zone used to outlive the subnet on the
# default (soft) delete: the batch carried the subnet and its DHCP scopes only,
# so the zone stayed listed, linked to a subnet the API answered 404 for, still
# rendered to the agents. The permanent path deleted it with a bare set-based
# DELETE — no queued-op sweep, no agent wake, and no thought for a sibling
# subnet sharing the aggregated /24. Both paths now go through here.


async def surviving_sharer(
    db: AsyncSession,
    zone: DNSZone,
    subnet: Subnet,
    *,
    exclude_ids: frozenset[uuid.UUID] = frozenset(),
) -> uuid.UUID | None:
    """The id of another live subnet whose network overlaps the one ``zone``
    covers (inside it, or wider than it: a /23 under a /24 zone, #5669) — a
    /25 beside the one being deleted in an aggregated /24
    zone and that the zone can be handed to (:func:`_would_resolve_to_zone`:
    same DNS group and view, never an overlapping subnet of another IP space)
    — or ``None``. Such a zone must outlive the subnet: it is re-linked
    to the survivor (the same-space one first) instead of retired, the way
    :func:`ensure_reverse_zone_for_subnet` already re-links a dangling zone
    to the next subnet that needs it.

    ``exclude_ids`` are subnets going away in the same operation (a block or
    space delete, not yet stamped): none of them can be the survivor."""
    covered = reverse_zone_network(zone.name)
    if covered is None:
        return None
    rows = (
        await db.execute(
            text(
                "SELECT id FROM subnet WHERE id != CAST(:sid AS uuid) "
                "AND id != ALL(CAST(:excl AS uuid[])) "
                "AND deleted_at IS NULL AND network && CAST(:covered AS cidr) "
                "ORDER BY (space_id = CAST(:space AS uuid)) DESC, network, id"
            ),
            {
                "sid": str(subnet.id),
                "covered": str(covered),
                "space": str(subnet.space_id),
                "excl": [str(i) for i in exclude_ids],
            },
        )
    ).all()
    # Every tenant's subnet counts: the zone must outlive one that lives in it,
    # and that subnet's effective DNS is read from its own blocks and space.
    with every_tenant(db):
        for (cand_id,) in rows:
            cand = await db.get(Subnet, cand_id)
            if cand is not None and await _would_resolve_to_zone(db, cand, zone, subnet):
                return cand.id
    return None


async def _would_resolve_to_zone(
    db: AsyncSession, cand: Subnet, zone: DNSZone, going: Subnet
) -> bool:
    """True when ``cand`` is a subnet that ``zone`` can be handed to: one the
    zone belongs to by the rules that place a subnet's PTRs. Its effective DNS
    must be bound to the zone's group (``bound_dns_groups``: its effective
    groups and forward zone, or its own stored groups and zone), a
    view-pinned zone must match the view of its forward zone, and a subnet of
    another IP space whose network overlaps the one going away is never an heir
    (#844): the same reverse names there belong to another space's DNS."""
    if cand.space_id != going.space_id and cidrs_overlap(cand.network, going.network):
        return False
    allowed, forward_zone = await bound_dns_groups(db, cand)
    if zone.group_id not in allowed:
        return False
    if (
        zone.view_id is not None
        and forward_zone is not None
        and forward_zone.group_id == zone.group_id
        and forward_zone.view_id is not None
        and forward_zone.view_id != zone.view_id
    ):
        return False
    return True


async def _retirement_plan(
    db: AsyncSession,
    subnet: Subnet,
    exclude_ids: frozenset[uuid.UUID],
    *,
    refresh: bool = False,
) -> list[tuple[DNSZone, uuid.UUID | None]]:
    """Each reverse zone ``subnet`` auto-created, with the live subnet that
    keeps it (:func:`surviving_sharer`), or ``None`` when the zone goes with
    ``subnet``. It only reads, so a delete's approval preview decides which
    zones the delete takes by the delete's own rule (spatiumddi#3511).
    ``refresh`` re-reads zones already loaded, as their locks found them."""
    stmt = select(DNSZone).where(
        DNSZone.linked_subnet_id == subnet.id,
        DNSZone.is_auto_generated.is_(True),
    )
    if refresh:
        stmt = stmt.execution_options(populate_existing=True)
    zones = (await db.execute(stmt)).scalars().all()
    return [
        (zone, await surviving_sharer(db, zone, subnet, exclude_ids=exclude_ids)) for zone in zones
    ]


def _batch_subnets(batch: SoftDeleteBatch) -> tuple[list[Subnet], frozenset[uuid.UUID]]:
    """The subnets ``batch`` trashes, and their ids: none of them keeps a zone."""
    subnets = [row.obj for row in batch.rows if isinstance(row.obj, Subnet)]
    return subnets, frozenset(sub.id for sub in subnets)


async def retire_auto_reverse_zones(
    db: AsyncSession,
    subnet: Subnet,
    *,
    batch: SoftDeleteBatch | None = None,
    exclude_ids: frozenset[uuid.UUID] = frozenset(),
) -> tuple[list[DNSZone], list[DNSZone], set[uuid.UUID]]:
    """Take the reverse zones ``subnet`` auto-created out of service with it.

    For every zone linked to the subnet and marked ``is_auto_generated``:

    * a zone another live subnet still lives in, one the zone's DNS group and
      view serve (:func:`surviving_sharer`), is re-linked to that survivor and
      stays (``reverse_zone_relinked``);
    * otherwise it is retired — with ``batch`` (the soft path) it is appended
      to the subnet's own deletion batch with its records, so the trash shows
      one deletion and a restore brings subnet and zone back together; without
      one (the permanent path) it is hard-deleted the way the zone-delete
      operation does it: agentless servers told, queued ops swept, records
      deleted set-based, the zone row deleted — unless a trashed sibling's
      records still sit in it (spatiumddi#3190): then it goes to the Trash in
      that sibling's batch instead (``relinked``), so a permanent delete never
      takes rows of another deletion with it.

    Returns ``(retired, relinked, dns_group_ids_to_wake)``; the caller wakes
    the groups after its commit so the agents re-render without waiting for
    the safety tick.
    """
    from sqlalchemy import delete as sa_delete  # noqa: PLC0415

    from app.services.dns.record_ops import sweep_zone_ops  # noqa: PLC0415
    from app.services.soft_delete import add_to_batch  # noqa: PLC0415

    retired: list[DNSZone] = []
    relinked: list[DNSZone] = []
    wake: set[uuid.UUID] = set()
    # #3688: the plan's zone rows before anything of theirs is written, in id
    # order (``lock_order``), so the sweep below (queued ops) never runs ahead
    # of the zone row: a zone delete takes the row, then the ops. The plan is
    # read again once the rows are held, so a zone a delete removed meanwhile
    # is not retired twice, and one a move re-homed meanwhile is swept in the
    # group it is in now.
    plan = await _retirement_plan(db, subnet, exclude_ids)
    if plan:
        await lock_zone_rows(db, [zone.id for zone, _ in plan])
        plan = await _retirement_plan(db, subnet, exclude_ids, refresh=True)
    for zone, survivor in plan:
        if survivor is not None:
            zone.linked_subnet_id = survivor
            relinked.append(zone)
            logger.info(
                "reverse_zone_relinked",
                zone_id=str(zone.id),
                name=zone.name,
                from_subnet_id=str(subnet.id),
                subnet_id=str(survivor),
                reason="linked subnet deleted; a live subnet still lives in the zone",
            )
            continue
        await sweep_zone_ops(db, zone, zone.group_id)
        heir = await _trashed_sharer(db, zone, exclude_ids | {subnet.id}) if batch is None else None
        if heir is not None:
            # #3190 — a trashed sibling's PTRs sit in the zone; deleting it would
            # take them out of that sibling's batch. The zone goes to the Trash
            # with the sibling instead, and comes back with its restore.
            await _hand_over(db, zone, heir)
            wake.add(zone.group_id)
            relinked.append(zone)
            continue
        if batch is not None:
            await add_to_batch(db, batch, zone)
        else:
            from app.api.v1.dns.router import _push_zone_to_agentless_servers  # noqa: PLC0415
            from app.services.dns.record_ops import servers_not_created_by_us  # noqa: PLC0415

            # #1771: only where SpatiumDDI created the zone; a same-named zone
            # the operator had there first is theirs.
            await _push_zone_to_agentless_servers(
                db, zone, "delete", skip_server_ids=await servers_not_created_by_us(db, zone)
            )
            await db.execute(sa_delete(DNSRecord).where(DNSRecord.zone_id == zone.id))
            await db.delete(zone)
            await prune_zone_ids(db, [zone.id])
        wake.add(zone.group_id)
        retired.append(zone)
        logger.info(
            "reverse_zone_retired",
            zone_id=str(zone.id),
            name=zone.name,
            subnet_id=str(subnet.id),
            mode="trash" if batch is not None else "delete",
        )
    return retired, relinked, wake


async def retire_auto_reverse_zones_for_batch(
    db: AsyncSession, batch: SoftDeleteBatch
) -> set[uuid.UUID]:
    """The block / space delete's half of :func:`retire_auto_reverse_zones`
    (spatiumddi#2734): every subnet the batch is about to trash takes the
    reverse zones it auto-created into the same batch, so the Trash shows one
    deletion and one restore brings all of it back. Call BEFORE
    ``apply_soft_delete``. The batch's own subnets are never a survivor — they
    are all going — so only a subnet outside the batch keeps a shared zone
    alive. Returns the DNS group ids to wake after the commit."""
    subnets, going = _batch_subnets(batch)
    wake: set[uuid.UUID] = set()
    for sub in subnets:
        _retired, _relinked, groups = await retire_auto_reverse_zones(
            db, sub, batch=batch, exclude_ids=going
        )
        wake |= groups
    return wake


async def add_retiring_reverse_zones(db: AsyncSession, batch: SoftDeleteBatch) -> None:
    """Add to ``batch`` the reverse zones a soft delete of it retires into it,
    with their records: the zones :func:`retire_auto_reverse_zones_for_batch`
    adds, by the same plan, and for one subnet's batch the zones
    :func:`retire_auto_reverse_zones` adds (the subnet is never its own
    survivor either way). It only reads: no queued op is swept, no zone is
    re-linked, no group is woken. The approval preview of a subnet, block or
    space delete counts the batch this leaves, so it names the zones and
    records the delete trashes and the approve-time drift check sees them
    change (spatiumddi#3511)."""
    from app.services.soft_delete import add_to_batch  # noqa: PLC0415

    subnets, going = _batch_subnets(batch)
    for sub in subnets:
        for zone, survivor in await _retirement_plan(db, sub, going):
            if survivor is None:
                await add_to_batch(db, batch, zone)


async def _trashed_sharer(
    db: AsyncSession, zone: DNSZone, exclude_ids: frozenset[uuid.UUID]
) -> Subnet | None:
    """The trashed subnet, outside ``exclude_ids``, whose trashed records still
    sit in ``zone`` under a batch other than the zone's own (spatiumddi#3190),
    the most recently deleted first; or ``None``."""
    stmt: Any = (
        select(Subnet)
        .join(IPAddress, IPAddress.subnet_id == Subnet.id)
        .join(DNSRecord, DNSRecord.ip_address_id == IPAddress.id)
        .where(
            DNSRecord.zone_id == zone.id,
            DNSRecord.deleted_at.is_not(None),
            DNSRecord.deletion_batch_id.is_distinct_from(zone.deletion_batch_id),
            Subnet.deleted_at.is_not(None),
            Subnet.deletion_batch_id.is_not(None),
            Subnet.id.not_in(list(exclude_ids)),
        )
        .order_by(Subnet.deleted_at.desc(), Subnet.id)
        .limit(1)
        .execution_options(include_deleted=True)
    )
    with every_tenant(db):
        return (await db.execute(stmt)).scalars().first()


async def trashed_sharers(db: AsyncSession, zone: DNSZone) -> list[Subnet]:
    """Every trashed subnet whose trashed records still sit in ``zone`` under a
    batch other than the zone's own (spatiumddi#3504): the subnets a purge of the
    zone's own Trash row would take records from. A LIVE zone counts too
    (spatiumddi#3826), and so does one the operator made (spatiumddi#3889, a
    forward zone holding a trashed subnet's A records): a permanent delete of
    any of them cascades the same records away."""
    stmt: Any = (
        select(Subnet)
        .join(IPAddress, IPAddress.subnet_id == Subnet.id)
        .join(DNSRecord, DNSRecord.ip_address_id == IPAddress.id)
        .where(
            DNSRecord.zone_id == zone.id,
            DNSRecord.deleted_at.is_not(None),
            DNSRecord.deletion_batch_id.is_distinct_from(zone.deletion_batch_id),
            Subnet.deleted_at.is_not(None),
            Subnet.deletion_batch_id.is_not(None),
        )
        .distinct()
        .order_by(Subnet.network)
        .execution_options(include_deleted=True)
    )
    return list((await db.execute(stmt)).scalars().all())


async def refuse_delete_with_trashed_sharers(db: AsyncSession, zone: DNSZone) -> None:
    """409 when deleting ``zone`` (live, auto or operator-made) for good would take the
    trashed records of other subnets' Trash batches with it (spatiumddi#3826):
    the guard the Trash's own purge of the zone has had since #3504, for the
    permanent delete through the zone route and the copilot. Nothing is touched."""
    from fastapi import HTTPException  # noqa: PLC0415

    sharers = await trashed_sharers(db, zone)
    if not sharers:
        return
    names = [f"subnet {sub.network}" for sub in sharers]
    shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    raise HTTPException(
        status_code=409,
        detail=(
            f"Cannot permanently delete {zone.name}: it still holds the trashed DNS records "
            f"of {shown}, in another Trash batch, and that batch's restore needs them. "
            "Purge those subnets from the Trash first, or restore them; nothing was deleted."
        ),
    )


async def _hand_over(db: AsyncSession, zone: DNSZone, heir: Subnet) -> None:
    """Re-link ``zone`` to the trashed ``heir`` and stamp it, with the records
    riding it, into the heir's deletion batch (spatiumddi#3190).

    The records that ride it: every live one when the zone is live (the
    permanent-delete paths, which used to delete them with the zone), else the
    ones carrying the zone's own batch, less any auto-generated record bound to
    an address OUTSIDE the heir: that one was published for another subnet and
    keeps its own batch, or the heir's restore would publish it. (Both callers
    retract the purged subnets' own records first, so on the live path none of
    those is left to move.)"""
    if zone.deleted_at is None:
        rides: Any = DNSRecord.deleted_at.is_(None)
    elif zone.deletion_batch_id is not None:
        rides = (DNSRecord.deletion_batch_id == zone.deletion_batch_id) & ~(
            DNSRecord.auto_generated.is_(True)
            & DNSRecord.ip_address_id.in_(
                select(IPAddress.id).where(IPAddress.subnet_id != heir.id)
            )
        )
    else:
        rides = None
    if rides is not None:
        await db.execute(
            update(DNSRecord)
            .where(DNSRecord.zone_id == zone.id, rides)
            .values(
                deleted_at=heir.deleted_at,
                deleted_by_user_id=heir.deleted_by_user_id,
                deletion_batch_id=heir.deletion_batch_id,
            )
            .execution_options(include_deleted=True, synchronize_session=False)
        )
    zone.linked_subnet_id = heir.id
    zone.deleted_at = heir.deleted_at
    zone.deleted_by_user_id = heir.deleted_by_user_id
    zone.deletion_batch_id = heir.deletion_batch_id
    logger.info(
        "reverse_zone_handed_over",
        zone_id=str(zone.id),
        name=zone.name,
        subnet_id=str(heir.id),
        reason="trashed records of another batch still live in the zone",
    )


async def hand_over_zone_to_trashed_sharer(
    db: AsyncSession,
    zone: DNSZone,
    *,
    exclude_ids: frozenset[uuid.UUID] = frozenset(),
) -> Subnet | None:
    """Keep a TRASHED auto reverse zone alive for another batch that still needs it
    (spatiumddi#3190).

    Two /25s share one /24 zone. The first one's delete re-links the zone to the
    second; the second's delete then retires the zone into ITS batch, so the first
    batch's PTRs sit in a zone owned by someone else's batch. Purging that zone
    drops the first batch's PTRs through the zone's FK cascade, though the purge
    dialog never named them, and the first subnet's restore then comes back with
    no reverse zone and no PTRs.

    When ``zone`` (trashed) still holds trashed records of an address of a trashed
    subnet outside ``exclude_ids`` (the subnets going away in this purge), the zone
    is not purged: it is handed over to that subnet's batch (re-linked to it, with
    the records of the zone's own batch, see :func:`_hand_over`), so the subnet's
    restore brings zone and PTRs back and its own purge takes them. Returns that
    subnet, or ``None`` when nothing needs the zone and it may go.
    """
    if zone.deleted_at is None or not zone.is_auto_generated:
        return None
    heir = await _trashed_sharer(db, zone, exclude_ids)
    if heir is None:
        return None
    await _hand_over(db, zone, heir)
    return heir


async def purge_auto_reverse_zones(
    db: AsyncSession,
    subnets: list[Subnet],
    *,
    audit: Callable[[DNSZone], None] | None = None,
    audit_handover: Callable[[DNSZone, Subnet], None] | None = None,
) -> set[uuid.UUID]:
    """Take the auto-created reverse zones of subnets being purged from the
    Trash with them (spatiumddi#2734). Two shapes, both reached before the
    subnet rows go (``dns_zone.linked_subnet_id`` is SET NULL, so afterwards
    nothing says whose zone it was):

    * a zone that went to the Trash with its subnet is purged through the one
      teardown every trashed zone uses (agentless servers told first; raises
      without touching the row when a provider refuses, or while a live record
      sits under it);
    * a zone still LIVE and linked to a trashed subnet — what the block and
      space deletes used to leave behind — is retired the way a permanent
      subnet delete does it (re-linked to a surviving sharer, else deleted).

    A trashed zone still holding another trashed subnet's records is handed
    to that subnet's batch instead of purged (spatiumddi#3190).

    The caller owns the commit; ``audit`` is called with each trashed zone
    purged, and ``audit_handover`` with each one handed over and its new
    subnet, for the caller's own audit rows. Returns the group ids to wake."""
    if not subnets:
        return set()
    from app.services.dns.zone_purge import purge_trashed_zone  # noqa: PLC0415

    ids = [sub.id for sub in subnets]
    going = frozenset(ids)
    wake: set[uuid.UUID] = set()
    trashed = (
        (
            await db.execute(
                select(DNSZone)
                .where(
                    DNSZone.linked_subnet_id.in_(ids),
                    DNSZone.is_auto_generated.is_(True),
                    DNSZone.deleted_at.is_not(None),
                )
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
    )
    # #3751 — all the zones' address rows in one ascending pass before any
    # zone row (the caller's transaction holds them through every purge below),
    # the order an auto-sync batch takes its rows in. No sync gate (#3726).
    from app.services.lock_order import lock_addresses_of_zones  # noqa: PLC0415

    await lock_addresses_of_zones(db, [z.id for z in trashed])
    for zone in trashed:
        # #3190 — another trashed subnet's PTRs in a shared zone are not ours to take.
        heir = await hand_over_zone_to_trashed_sharer(db, zone, exclude_ids=going)
        if heir is not None:
            if audit_handover is not None:
                audit_handover(zone, heir)
            continue
        await purge_trashed_zone(db, zone)
        if audit is not None:
            audit(zone)
        wake.add(zone.group_id)
    for sub in subnets:
        _retired, _relinked, groups = await retire_auto_reverse_zones(db, sub, exclude_ids=going)
        wake |= groups
    return wake
