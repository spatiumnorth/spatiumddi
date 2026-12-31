"""Shared firewall read-only-mirror engine (#606).

The address-object / NAT / interface-subnet / DHCP-lease "shadow IPAM" mirror
is identical across every firewall vendor (PAN-OS #605, Fortinet + Meraki
#606) — only the *owner* differs (which ``FirewallObject`` / IPAM provenance FK
carries the vendor id). #605 shipped this logic inline in
``app.services.panos.reconcile``; #606 lifts it here, parameterized by a
``FirewallOwner``, so all three vendor reconcilers share one implementation and
one place to fix bugs.

Each vendor reconciler:

1. fetches from its own vendor client;
2. maps the vendor's wire dataclasses into the neutral ``MirrorObject`` /
   ``MirrorNat`` / ``MirrorSubnet`` / ``MirrorAddress`` shapes below;
3. calls ``apply_objects`` / ``apply_nat`` / ``apply_subnets`` /
   ``apply_addresses`` with its ``FirewallOwner``;
4. writes its own vendor-specific sync-state columns + audit row.

Ownership guard (NN: a mirror never claims another integration's rows): a row
carrying ANY of ``INTEGRATION_OWNERSHIP_FKS`` other than the current owner's is
off-limits. ``other_ownership_fks(owner)`` returns exactly that guard set. The
FK set lives in ``app.services.integration_ownership``, which every other
integration reconciler uses too (#1135).
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import permitted_resource_ids
from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, NATMapping, Subnet
from app.models.panos import FIREWALL_OBJECT_KINDS, FirewallObject
from app.services._mirror_hostname import normalize_desired_hostname
from app.services.dns.record_ops import retract_address_dns
from app.services.integration_claim import claim_address, release_vanished
from app.services.integration_ownership import (
    INTEGRATION_OWNERSHIP_FKS,
    ResizePlan,
    SpaceRelease,
    addresses_in_space,
    drop_wrapper_block,
    follow_resized_networks,
    gateway_changed,
    owned_addresses_in_space,
    owned_by_other_integration,
    retire_vanished_subnet,
)
from app.services.ipam.mirror_rows import (
    free_registered_rows,
    release_bindings_of_replaced,
    takes_another_mac,
    without_freed_rows,
)
from app.services.ipam.subnet_placeholders import sync_mirror_gateway_row
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import claim_mirror_subnets

_BIGINT_MAX = 2**63 - 1
_CHUNK = 5000  # asyncpg's bind-parameter limit is 32767


@dataclass(frozen=True)
class FirewallOwner:
    """Identifies which vendor integration owns the mirrored rows.

    ``kind`` — block-sync/target kind string (``paloalto`` / ``fortinet`` /
    ``meraki``). ``fk_attr`` — the provenance column on ``FirewallObject`` /
    ``Subnet`` / ``IPAddress`` / ``IPBlock`` / ``NATMapping`` that carries this
    vendor's target id. ``label`` — human label used verbatim in auto-created
    wrapper-block descriptions.
    """

    kind: str
    fk_attr: str
    label: str


PALOALTO_OWNER = FirewallOwner("paloalto", "panos_firewall_id", "Palo Alto firewall")
FORTINET_OWNER = FirewallOwner("fortinet", "fortinet_firewall_id", "FortiGate firewall")
MERAKI_OWNER = FirewallOwner("meraki", "meraki_org_id", "Meraki org")


def other_ownership_fks(owner: FirewallOwner) -> frozenset[str]:
    """The ownership-FK guard set for ``owner`` — every integration FK except
    the owner's own."""
    return INTEGRATION_OWNERSHIP_FKS - {owner.fk_attr}


# ── Neutral mirror shapes (vendor reconcilers map their wire types to these) ─


@dataclass
class MirrorObject:
    name: str
    kind: str  # host | network | range | fqdn | group
    value: str
    description: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class MirrorNat:
    name: str
    kind: str
    internal_ip: str | None
    external_ip: str | None
    description: str


@dataclass
class MirrorSubnet:
    cidr: str
    name: str
    description: str
    gateway: str | None = None


@dataclass
class MirrorAddress:
    address: str
    mac: str | None
    hostname: str
    description: str
    status: str = "dhcp"
    auto_from_lease: bool = True

    def __post_init__(self) -> None:
        normalize_desired_hostname(self)
        # A device names itself, and its name is kept here as it wrote it. PostgreSQL
        # stores no zero byte and no half of an emoji, and one of them ended the
        # sync of the whole firewall (#6998).
        text = self.description.replace("\x00", "")
        self.description = text.encode(errors="ignore").decode()


@dataclass
class MirrorSummary:
    """Convergence counters shared by every vendor reconciler. Vendor-specific
    display fields (``sw_version`` / ``model`` / ``network_count``) ride along
    so a single summary object flows back to the task/router layer."""

    ok: bool = False
    error: str | None = None
    sw_version: str | None = None
    model: str | None = None
    network_count: int = 0
    object_count: int = 0
    nat_rule_count: int = 0
    interface_count: int = 0
    lease_count: int = 0
    objects_created: int = 0
    objects_updated: int = 0
    objects_deleted: int = 0
    nat_created: int = 0
    nat_updated: int = 0
    nat_deleted: int = 0
    subnets_created: int = 0
    subnets_updated: int = 0
    subnets_deleted: int = 0
    subnets_matched: int = 0
    blocks_created: int = 0
    blocks_deleted: int = 0
    addresses_created: int = 0
    addresses_updated: int = 0
    addresses_deleted: int = 0
    skipped_no_subnet: int = 0
    warnings: list[str] = field(default_factory=list)
    # #6998: entries the database refused, each with its reason.
    left_out: list[str] = field(default_factory=list)
    # #2577 — what this sync released outside the target's IP space
    # (``integration_ownership.release_outside_space``).
    released: SpaceRelease = field(default_factory=SpaceRelease)

    def left_out_text(self) -> str | None:
        """For ``last_sync_error`` after a sync that went through. The target's
        page shows no warnings, and nobody would look for what is missing. It
        cuts the text to one line, so what was left out comes first."""
        if not self.left_out:
            return None
        named = "; ".join(self.left_out[:_LEFT_OUT_NAMED])
        more = len(self.left_out) - _LEFT_OUT_NAMED
        if more > 0:
            named += f"; and {more} more"
        them = "it" if len(self.left_out) == 1 else "them"
        return (
            f"Left out: {named}. The database cannot store {them}. Correct {them} on the "
            "firewall; the rest of this sync went through."
        )


# ── Writing what a firewall tells ────────────────────────────────────

_LEFT_OUT_NAMED = 10


@dataclass
class _Write:
    """One mirrored row to make, or (``row``) to change."""

    name: str
    row: Any
    values: dict[str, Any]


# The driver reads these as ``ipaddress`` objects, and a host without its ``/32``:
# a bare ``!=`` with what a firewall says is always true, so that every sync
# wrote every object with an address again (as #3596 for a gateway).
_INET_COLUMNS = frozenset({"resolved_cidr", "internal_ip", "external_ip"})


def _comparable(column: str, value: Any) -> Any:
    if value and column in _INET_COLUMNS:
        try:
            return ipaddress.ip_interface(str(value))
        except ValueError:
            return value  # a firewall's word that is no address: the database refuses it
    return value or None


def _changes(row: Any, values: dict[str, Any]) -> dict[str, Any]:
    return {
        column: value
        for column, value in values.items()
        if _comparable(column, getattr(row, column)) != _comparable(column, value)
    }


def _refused_value(exc: DBAPIError) -> bool:
    """Did the database refuse what the row holds: a value its column does not
    take (SQLSTATE class 22) or one past a limit (54)? A constraint is not that:
    another sync wrote the same row first, or the firewall was deleted."""
    return str(getattr(exc.orig, "sqlstate", None) or "").startswith(("22", "54"))


def _left_out(what: str, name: str, exc: DBAPIError) -> str:
    """``name`` and the reason, without what cannot be stored in them either."""
    reason = str(exc.orig).split("\n", 1)[0].split(">: ", 1)[-1]
    shown = "".join(c if c.isprintable() else "?" for c in name)
    if len(shown) > 80:
        shown = shown[:79] + "…"
    return f'{what} "{shown}" ({reason[:200]})'


async def _write_rows(
    db: AsyncSession, model: type[Any], writes: list[_Write], what: str, summary: MirrorSummary
) -> tuple[int, int]:
    """Store ``writes`` and return how many rows were made and changed (#6998).

    One value the database refuses must not end the sync of the whole firewall.
    So the rows go in under a savepoint, and when one is refused, by halves,
    until it stands alone and is left out. A row that was to be changed stays as
    it was. It is tried again at every sync. Any other fault of the database is
    raised as it is.
    """
    made = changed = 0
    parts = [writes] if writes else []
    while parts:
        part = parts.pop()
        try:
            async with db.begin_nested():
                for w in part:
                    if w.row is None:
                        db.add(model(**w.values))
                    else:
                        for column, value in w.values.items():
                            setattr(w.row, column, value)
        except DBAPIError as exc:
            if not _refused_value(exc):
                raise
            if len(part) == 1:
                summary.left_out.append(_left_out(what, part[0].name, exc))
            else:
                half = len(part) // 2
                parts += [part[half:], part[:half]]
            continue
        made += sum(w.row is None for w in part)
        changed += sum(w.row is not None for w in part)
    return made, changed


# ── Parse helpers ────────────────────────────────────────────────────


def readable_ranges(user: User, uncovered: list[tuple[uuid.UUID, str]]) -> list[str]:
    """The ranges, of ``(subnet_id, cidr)`` pairs, whose subnet the caller may
    read. A drift report is gated on the vendor's type, which says nothing
    about IPAM: it counts every uncovered subnet but names only these."""
    readable = permitted_resource_ids(user, "read", "subnet")
    return [cidr for sid, cidr in uncovered if readable is None or str(sid) in readable]


def parse_net(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except (ValueError, TypeError):
        return None


def _lan_total_ips(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    if isinstance(net, ipaddress.IPv6Network):
        return min(net.num_addresses, _BIGINT_MAX)
    if net.prefixlen >= 31:
        return net.num_addresses
    return net.num_addresses - 2


def resolved_cidr_for(kind: str, value: str) -> str | None:
    """Best-effort canonical IP/CIDR for the IPAM drift join (vendor-neutral).

    ``host``/``network`` → the CIDR (``10.0.0.5/32``); ``range`` → the first IP
    as ``/32``; ``fqdn``/``group`` → ``None``.
    """
    value = (value or "").strip()
    if not value:
        return None
    try:
        if kind in ("host", "network"):
            if "/" in value:
                return str(ipaddress.ip_interface(value))
            return f"{ipaddress.ip_address(value)}/32"
        if kind == "range":
            first = value.split("-", 1)[0].strip()
            ipaddress.ip_address(first)
            return f"{first}/32"
    except (ValueError, TypeError):
        return None
    return None


# ── FirewallObject mirror ────────────────────────────────────────────


async def _load_ipam_resolve_maps(
    db: AsyncSession, space_id: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Preload the in-space host→ip_id and cidr→subnet_id maps in two queries so
    the per-object drift resolve is a dict lookup, not an N+1 SELECT storm."""
    ip_rows = (
        await db.execute(
            select(IPAddress.id, IPAddress.address)
            .join(Subnet, IPAddress.subnet_id == Subnet.id)
            .where(Subnet.space_id == space_id)
        )
    ).all()
    ip_by_host = {str(addr): rid for rid, addr in ip_rows}
    subnet_rows = (
        await db.execute(select(Subnet.id, Subnet.network).where(Subnet.space_id == space_id))
    ).all()
    subnet_by_cidr = {str(net): sid for sid, net in subnet_rows}
    return ip_by_host, subnet_by_cidr


def _resolve_object_links(
    resolved_cidr: str | None,
    ip_by_host: dict[str, Any],
    subnet_by_cidr: dict[str, Any],
) -> tuple[Any, Any]:
    """Best-effort link a mirrored object to a live IPAM row using the preloaded
    maps. Returns ``(ip_address_id, subnet_id)`` — either/both may be None."""
    if not resolved_cidr:
        return None, None
    net = parse_net(resolved_cidr)
    if net is None:
        return None, None
    if net.prefixlen in (32, 128):
        ip_id = ip_by_host.get(str(net.network_address))
        if ip_id is not None:
            return ip_id, None
    return None, subnet_by_cidr.get(str(net))


async def apply_objects(
    db: AsyncSession,
    owner: FirewallOwner,
    target_id: Any,
    space_id: Any,
    desired: list[MirrorObject],
    summary: MirrorSummary,
) -> None:
    owner_col = getattr(FirewallObject, owner.fk_attr)
    existing_rows = (
        (await db.execute(select(FirewallObject).where(owner_col == target_id))).scalars().all()
    )
    existing = {r.name: r for r in existing_rows}
    desired_map = {d.name: d for d in desired if d.name}

    for name, row in existing.items():
        if name not in desired_map:
            await db.delete(row)
            summary.objects_deleted += 1

    ip_by_host, subnet_by_cidr = (
        await _load_ipam_resolve_maps(db, space_id) if desired_map else ({}, {})
    )
    writes: list[_Write] = []
    for name, d in desired_map.items():
        kind = d.kind if d.kind in FIREWALL_OBJECT_KINDS else "host"
        resolved = resolved_cidr_for(kind, d.value)
        ip_id, subnet_id = _resolve_object_links(resolved, ip_by_host, subnet_by_cidr)
        row = existing.get(name)
        values = {
            "kind": kind,
            "value": d.value,
            "description": d.description,
            "tags": list(d.tags),
            "resolved_cidr": resolved,
            "ip_address_id": ip_id,
            "subnet_id": subnet_id,
        }
        if row is None:
            values |= {"name": name, owner.fk_attr: target_id}
        else:
            values = _changes(row, values)
        if values:
            writes.append(_Write(name, row, values))
    made, changed = await _write_rows(db, FirewallObject, writes, "address object", summary)
    summary.objects_created += made
    summary.objects_updated += changed


# ── NAT mirror ───────────────────────────────────────────────────────


async def apply_nat(
    db: AsyncSession,
    owner: FirewallOwner,
    target_id: Any,
    target_name: str,
    desired: list[MirrorNat],
    summary: MirrorSummary,
) -> None:
    owner_col = getattr(NATMapping, owner.fk_attr)
    existing_rows = (
        (await db.execute(select(NATMapping).where(owner_col == target_id))).scalars().all()
    )
    existing = {r.name: r for r in existing_rows}
    desired_map: dict[str, MirrorNat] = {}
    for d in desired:
        if d.name and d.name not in desired_map:
            desired_map[d.name] = d

    for name, row in existing.items():
        if name not in desired_map:
            await db.delete(row)
            summary.nat_deleted += 1

    writes: list[_Write] = []
    for name, d in desired_map.items():
        row = existing.get(name)
        # A rule whose endpoints resolve to no bare IPs (named objects / 'any')
        # is a content-free mapping — don't mirror it; drop a stale row if a
        # prior sync created one while the rule still had a literal IP.
        if d.internal_ip is None and d.external_ip is None:
            if row is not None:
                await db.delete(row)
                summary.nat_deleted += 1
            continue
        values: dict[str, Any] = {
            "kind": d.kind,
            "internal_ip": d.internal_ip,
            "external_ip": d.external_ip,
            "description": d.description or f"NAT rule on {target_name}",
        }
        if row is None:
            values |= {
                "name": name,
                "protocol": "any",
                "device_label": target_name[:128],  # its column's length
                owner.fk_attr: target_id,
            }
        else:
            values = _changes(row, values)
        if values:
            writes.append(_Write(name, row, values))
    made, changed = await _write_rows(db, NATMapping, writes, "NAT rule", summary)
    summary.nat_created += made
    summary.nat_updated += changed


# ── Interface / VLAN → subnet mirror (opt-in) ────────────────────────


def _find_subnet_for_ip(subnets: list[Subnet], ip: str) -> Subnet | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best: Subnet | None = None
    best_prefix = -1
    for s in subnets:
        net = parse_net(str(s.network))
        if net is None:
            continue
        if addr in net and net.prefixlen > best_prefix:
            best, best_prefix = s, net.prefixlen
    return best


def _find_enclosing_operator_block(blocks: list[IPBlock], cidr: str) -> IPBlock | None:
    """The tightest unowned (operator) block that contains ``cidr`` — used as the
    subnet's parent so we don't create a redundant wrapper."""
    net = parse_net(cidr)
    if net is None:
        return None
    best: IPBlock | None = None
    best_prefix = -1
    for b in blocks:
        bnet = parse_net(str(b.network))
        if bnet is None or type(bnet) is not type(net):
            continue
        if net.subnet_of(bnet) and bnet.prefixlen > best_prefix:  # type: ignore[arg-type]
            best, best_prefix = b, bnet.prefixlen
    return best


async def plan_resized_subnets(
    db: AsyncSession,
    owner: FirewallOwner,
    target_id: Any,
    space_id: Any,
    desired_subnets: list[MirrorSubnet],
    summary: MirrorSummary,
) -> ResizePlan:
    """#6830 — resize or keep the subnets whose interface network changed its
    size. Call it before the pass writes anything, then hand the plan to
    :func:`apply_subnets`."""
    return await follow_resized_networks(
        db,
        owner.fk_attr,
        target_id,
        space_id,
        [ms.cidr for ms in desired_subnets if ms.cidr],
        summary=summary,
    )


async def apply_subnets(
    db: AsyncSession,
    owner: FirewallOwner,
    target_id: Any,
    space_id: Any,
    target_name: str,
    desired_subnets: list[MirrorSubnet],
    summary: MirrorSummary,
    plan: ResizePlan | None = None,
) -> None:
    """Mirror firewall interface / VLAN CIDRs as owner-owned subnets. Each subnet
    is parented on the tightest enclosing operator block, or — failing that — a
    per-CIDR wrapper block (``network == cidr``) so the parent always contains
    the subnet. A single shared wrapper would strand subnets in unrelated ranges
    under a wrong-CIDR parent."""
    plan = plan or ResizePlan()
    desired_subnets = [ms for ms in desired_subnets if ms.cidr not in plan.skip]
    desired_subnets = await claim_mirror_subnets(  # #6273
        db, space_id, desired_subnets, lambda ms: ms.cidr, summary.warnings
    )
    guard = other_ownership_fks(owner)
    all_subnets = (
        (await db.execute(select(Subnet).where(Subnet.space_id == space_id))).scalars().all()
    )
    fw_subnets = {str(s.network): s for s in all_subnets if getattr(s, owner.fk_attr) == target_id}
    operator_subnets = {
        str(s.network): s
        for s in all_subnets
        if getattr(s, owner.fk_attr) is None and all(getattr(s, fk) is None for fk in guard)
    }
    foreign_subnets = {
        str(s.network): s
        for s in all_subnets
        if getattr(s, owner.fk_attr) is None and str(s.network) not in operator_subnets
    }

    desired: dict[str, MirrorSubnet] = {}
    for ms in desired_subnets:
        if ms.cidr and ms.cidr not in desired:
            desired[ms.cidr] = ms

    blocks = list(
        (await db.execute(select(IPBlock).where(IPBlock.space_id == space_id))).scalars().all()
    )
    operator_blocks = [
        b
        for b in blocks
        if getattr(b, owner.fk_attr) is None and all(getattr(b, fk) is None for fk in guard)
    ]
    fw_wrappers = {str(b.network): b for b in blocks if getattr(b, owner.fk_attr) == target_id}

    # Delete owner-owned subnets no longer present (un-claim if operator
    # content — addresses, a DHCP scope live or in Trash, … — lives on, #3532).
    for cidr, row in list(fw_subnets.items()):
        if cidr in desired or row.id in plan.hold:
            continue
        if await retire_vanished_subnet(db, row, owner.fk_attr, warnings=summary.warnings):
            summary.subnets_updated += 1
        else:
            summary.subnets_deleted += 1

    used_wrapper_cidrs: set[str] = set()
    gw_subnets: list[Subnet] = []  # #3347 — subnets whose gateway row was synced
    for cidr, ms in desired.items():
        if cidr in operator_subnets:
            summary.subnets_matched += 1
            continue
        if cidr in foreign_subnets:
            summary.warnings.append(
                f"subnet {cidr} already exists, owned by another integration; not duplicating"
            )
            continue

        parent = _find_enclosing_operator_block(operator_blocks, cidr)
        if parent is None:
            wrapper = fw_wrappers.get(cidr)
            if wrapper is None:
                wrapper = IPBlock(
                    space_id=space_id,
                    network=cidr,
                    name=f"{target_name} {cidr}",
                    description=f"Auto-created for {owner.label} {target_name}",
                    **{owner.fk_attr: target_id},
                )
                db.add(wrapper)
                await db.flush()
                fw_wrappers[cidr] = wrapper
                summary.blocks_created += 1
            used_wrapper_cidrs.add(cidr)
            parent = wrapper

        net = parse_net(cidr)
        total = _lan_total_ips(net) if net is not None else 0
        existing = fw_subnets.get(cidr)
        if existing is None:
            existing = Subnet(
                space_id=space_id,
                block_id=parent.id,
                network=cidr,
                name=ms.name,
                description=ms.description,
                gateway=ms.gateway,
                total_ips=total,
                **{owner.fk_attr: target_id},
            )
            db.add(existing)
            await db.flush()
            summary.subnets_created += 1
            gw_subnets.append(existing)
            if ms.gateway:
                gw_problem = await sync_mirror_gateway_row(db, existing, ms.gateway)
                if gw_problem:
                    summary.warnings.append(gw_problem)
        else:
            changed = False
            gw_subnets.append(existing)
            if ms.gateway:
                gw_problem = await sync_mirror_gateway_row(db, existing, ms.gateway)
                if gw_problem:
                    summary.warnings.append(gw_problem)
            if existing.block_id != parent.id:
                existing.block_id, changed = parent.id, True
            if existing.name != ms.name:
                existing.name, changed = ms.name, True
            if existing.description != ms.description:
                existing.description, changed = ms.description, True
            if gateway_changed(existing.gateway, ms.gateway):
                existing.gateway, changed = ms.gateway, True
            if existing.total_ips != total:
                existing.total_ips, changed = total, True
            if changed:
                summary.subnets_updated += 1
    await db.flush()
    await recount_subnets_and_blocks(db, [s.id for s in gw_subnets])

    # Drop owner-owned wrapper blocks that no longer back a subnet.
    for cidr, wrapper in fw_wrappers.items():
        if cidr in used_wrapper_cidrs:
            continue
        if await drop_wrapper_block(db, wrapper, owner.fk_attr, warnings=summary.warnings):
            summary.blocks_deleted += 1


async def _leased_but_free(
    db: AsyncSession,
    owner: FirewallOwner,
    target_id: Any,
    subnets: list[Subnet],
    rows: list[IPAddress],
) -> tuple[list[IPAddress], set[uuid.UUID]]:
    """The ``rows``, all at an address the firewall reports, that read
    ``available`` and are the mirror's to take (#7040): its own ones, and
    nobody's in the subnet its own row would go into. And the ids of those
    among them that somebody else has locked, which this sync leaves alone."""

    def ours_to_take(row: IPAddress) -> bool:
        if row.status != "available":
            return False
        holder = getattr(row, owner.fk_attr)
        if holder is not None:
            return bool(holder == target_id)
        subnet = _find_subnet_for_ip(subnets, str(row.address))
        return (
            subnet is not None
            and subnet.id == row.subnet_id
            and not owned_by_other_integration(row, owner.fk_attr)
        )

    # Somebody may be allocating the address this moment. So the rows are locked,
    # and what counts is what they are then. A row that is locked already is not
    # waited for. A request locks the row first and takes the audit chain's lock
    # at its commit, and a sync that mirrors the interfaces has that lock since
    # it recounted the subnets, so each would wait for the other. The row stays
    # with the request, and the next sync looks at it again.
    ids = sorted(row.id for row in rows if ours_to_take(row))
    locked: list[IPAddress] = []
    for at in range(0, len(ids), _CHUNK):
        locked += await db.scalars(
            select(IPAddress)
            .where(IPAddress.id.in_(ids[at : at + _CHUNK]))
            .order_by(IPAddress.id)
            .with_for_update(key_share=True, skip_locked=True)
            .execution_options(populate_existing=True)
        )
    busy = set(ids) - {row.id for row in locked}
    return [row for row in locked if ours_to_take(row)], busy


async def apply_addresses(
    db: AsyncSession,
    owner: FirewallOwner,
    target_id: Any,
    space_id: Any,
    desired_addrs: list[MirrorAddress],
    summary: MirrorSummary,
) -> None:
    """Mirror DHCP leases / fixed reservations / clients as owner-owned IP rows.
    Takes a row that reads ``available`` at one of their addresses, and leaves
    any other row of somebody else's alone (#7040). Un-claims (rather than
    deletes) a row an operator has since edited
    (``integration_claim.release_vanished``), and frees (rather than deletes)
    one a registry entry names (#6952)."""
    subnets = list(
        (await db.execute(select(Subnet).where(Subnet.space_id == space_id))).scalars().all()
    )
    # #2577 — only rows inside the target's space are ours to update or
    # absence-delete; one carrying our FK elsewhere is released first.
    current_rows = await owned_addresses_in_space(
        db, owner.fk_attr, target_id, space_id, summary=summary
    )
    current = {str(a.address): a for a in current_rows}
    desired: dict[str, MirrorAddress] = {}
    for ma in desired_addrs:
        if ma.address and ma.address not in desired:
            desired[ma.address] = ma

    # Rows at a desired address that this target does not own: the subnet's
    # reserved gateway row (#3347), an operator's row, another integration's.
    # Inserting beside one would violate ``uq_ip_address_subnet_address`` and
    # fail the whole sync, so that address is skipped with a warning. Not one
    # that reads ``available``: IPAM would go on offering an address that is
    # leased (#7040).
    dirty: set[Any] = set()
    held = await addresses_in_space(db, space_id, [a for a in desired if a not in current])
    reported = [*held, *(row for addr, row in current.items() if addr in desired)]
    free, busy = await _leased_but_free(db, owner, target_id, subnets, reported)
    for row in free:
        dirty |= await claim_address(db, row, owner.fk_attr, target_id, desired, summary.warnings)
        current[str(row.address)] = row
    foreign_at = {(row.subnet_id, str(row.address)) for row in held}

    vanished = [row for addr, row in current.items() if addr not in desired]
    dirty.update(row.subnet_id for row in vanished)
    gone = await release_vanished(db, vanished, owner.fk_attr, summary, lease_mirror=True)
    gone = await without_freed_rows(db, gone)
    # #3200 — one retraction for the whole sweep, before the deletes flush.
    await retract_address_dns(db, [r.id for r in gone])
    for row in await free_registered_rows(db, gone, summary.warnings):
        await db.delete(row)
        summary.addresses_deleted += 1

    replaced: list[IPAddress] = []
    for addr, ma in desired.items():
        subnet = _find_subnet_for_ip(subnets, addr)
        if subnet is None:
            summary.skipped_no_subnet += 1
            continue
        row = current.get(addr)
        if row is None and (subnet.id, addr) in foreign_at:
            summary.warnings.append(
                f"address {addr} is already held by another row in subnet "
                f"{subnet.network}; not mirroring it"
            )
            continue
        if row is None:
            db.add(
                IPAddress(
                    subnet_id=subnet.id,
                    address=addr,
                    status=ma.status,
                    hostname=ma.hostname or "",
                    description=ma.description,
                    mac_address=ma.mac,
                    auto_from_lease=ma.auto_from_lease,
                    **{owner.fk_attr: target_id},
                )
            )
            dirty.add(subnet.id)
            summary.addresses_created += 1
        elif row.user_modified_at is None and row.id not in busy:
            changed = False
            if takes_another_mac(row, ma.mac):
                replaced.append(row)
            # A row freed before and reported again, or a free one just taken.
            if row.status == "available" and row.static_assignment_id is None:
                row.auto_from_lease = ma.auto_from_lease
            if row.status != ma.status:
                row.status, changed = ma.status, True
            if (row.hostname or "") != (ma.hostname or ""):
                row.hostname, changed = ma.hostname or "", True
            if (row.description or "") != ma.description:
                row.description, changed = ma.description, True
            if ma.mac and (row.mac_address or "") != ma.mac:
                row.mac_address, changed = ma.mac, True
            if changed:
                dirty.add(subnet.id)
                summary.addresses_updated += 1

    await release_bindings_of_replaced(db, replaced)
    if dirty:
        await recount_subnets_and_blocks(db, dirty)


__all__ = [
    "FirewallOwner",
    "INTEGRATION_OWNERSHIP_FKS",
    "MERAKI_OWNER",
    "FORTINET_OWNER",
    "PALOALTO_OWNER",
    "MirrorAddress",
    "MirrorNat",
    "MirrorObject",
    "MirrorSubnet",
    "MirrorSummary",
    "apply_addresses",
    "apply_nat",
    "apply_objects",
    "apply_subnets",
    "other_ownership_fks",
    "parse_net",
    "resolved_cidr_for",
]
