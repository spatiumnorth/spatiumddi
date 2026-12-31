"""Per-controller UniFi reconciler.

For one ``UnifiController`` row:

  1. Decrypt credentials and open a ``UnifiClient`` (sets up the
     httpx session, performs legacy login if ``auth_kind=user_password``).
  2. Probe ``info`` for the application version.
  3. List sites; filter by ``site_allowlist``.
  4. Per site (subject to ``mirror_*`` toggles):
        * ``rest/networkconf`` → desired ``Subnet`` rows (one per
          IPAM-relevant ``purpose``) with gateway from ``ip_subnet``.
        * ``stat/sta`` (active) → desired ``IPAddress`` rows keyed
          on the live ``ip``.
        * ``rest/user`` (known) → desired ``IPAddress`` rows for
          DHCP fixed-IP reservations (``status='reserved'``).
  5. Compute the desired-state set, load existing
     ``unifi_controller_id``-tagged rows, apply the diff.
  6. Persist ``last_synced_at`` / ``last_sync_error`` /
     ``controller_version`` / counts / ``last_discovery``,
     append an audit row, commit.

Diff semantics mirror the Proxmox + Docker reconcilers:
``user_modified_at`` rows are preserved (only ``subnet_id`` and the
unifi FK are updated; soft fields are never clobbered). Rows that
the operator has touched stay even when the underlying device
stops appearing in UniFi — the FK is released so the row is no
longer "owned" by the integration.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str
from app.models.audit import AuditLog
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress, IPBlock, Subnet
from app.models.unifi import UnifiController
from app.models.vlans import VLAN, Router
from app.services._mirror_hostname import normalize_desired_hostname
from app.services.dns.record_ops import retract_address_dns
from app.services.integration_claim import claim_address, release_vanished
from app.services.integration_ownership import (
    ResizePlan,
    SpaceRelease,
    addresses_in_space,
    drop_wrapper_block,
    follow_resized_networks,
    gateway_changed,
    move_stays_in_space,
    networks_to_mirror,
    owned_addresses_in_space,
    owned_by_other_integration,
    owned_subnets_in_space,
    owning_integration,
    refuse_sync_into_trashed_space,
    retire_vanished_subnet,
    subnet_for_address,
    unowned_subnets_at,
)
from app.services.ipam.mac_history import record_mac_history
from app.services.ipam.subnet_placeholders import sync_mirror_gateway_row
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.router_naming import pick_unique_router_name
from app.services.unifi.client import (
    UnifiClient,
    UnifiClientConfig,
    UnifiClientError,
    _ip_subnet_to_cidr,
    _ip_subnet_to_gateway,
    _is_ipam_relevant_purpose,
    _UnifiNetwork,
    _UnifiSite,
)
from app.services.unifi.client import (
    _UnifiClient as _UnifiClientRow,
)

logger = structlog.get_logger(__name__)

# Same private-supernet roster as the other integration reconcilers.
# When a UniFi network's CIDR has no enclosing operator block, we
# auto-create the supernet (10.0.0.0/8 / 172.16.0.0/12 / 192.168.0.0/16)
# as an unowned top-level block to keep the IPAM tree consistent.
_PRIVATE_SUPERNETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]
_BIGINT_MAX = 2**63 - 1


# ── Desired-state dataclasses ────────────────────────────────────────


@dataclass(frozen=True)
class _DesiredSubnet:
    network: str
    name: str
    description: str
    gateway: str | None
    site_name: str
    network_id: str  # UniFi network UUID, used to resolve client → subnet
    vlan_tag: int | None  # 802.1Q tag (None for untagged / VPN networks)
    vlan_name: str  # Friendly name carried into the VLAN row


@dataclass(frozen=True)
class _DesiredAddress:
    address: str
    status: str  # "unifi-client" | "reserved"
    hostname: str
    description: str
    mac: str | None
    network_id: str | None  # to find the matching subnet on insert

    def __post_init__(self) -> None:
        normalize_desired_hostname(self)


@dataclass
class ReconcileSummary:
    ok: bool
    error: str | None = None
    controller_version: str | None = None
    site_count: int = 0
    network_count: int = 0
    client_count: int = 0
    blocks_created: int = 0
    blocks_deleted: int = 0
    subnets_created: int = 0
    subnets_updated: int = 0
    subnets_deleted: int = 0
    # #2790: un-owned subnets reused at a desired CIDR instead of twinned.
    subnets_matched: int = 0
    addresses_created: int = 0
    addresses_updated: int = 0
    addresses_deleted: int = 0
    skipped_no_subnet: int = 0
    sites_skipped: int = 0
    vlans_created: int = 0
    vlans_updated: int = 0
    vlans_deleted: int = 0
    routers_created: int = 0
    # The controller's Router name — differs from the controller name when
    # an operator Router already held that name (#2140).
    router_name: str | None = None
    warnings: list[str] = field(default_factory=list)
    # #2577 — what this sync released outside the target's IP space
    # (``integration_ownership.release_outside_space``).
    released: SpaceRelease = field(default_factory=SpaceRelease)


# ── Helpers ──────────────────────────────────────────────────────────


def _parse_net(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except (ValueError, TypeError):
        return None


def _private_supernet_of(cidr: str) -> str | None:
    net = _parse_net(cidr)
    if net is None or not isinstance(net, ipaddress.IPv4Network):
        return None
    for parent in _PRIVATE_SUPERNETS:
        if net.subnet_of(parent) and net.prefixlen > parent.prefixlen:  # type: ignore[arg-type]
            return str(parent)
    return None


def _lan_total_ips(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    if isinstance(net, ipaddress.IPv6Network):
        return min(net.num_addresses, _BIGINT_MAX)
    if net.prefixlen >= 31:
        return net.num_addresses
    return net.num_addresses - 2


def _site_allowed(site: _UnifiSite, allowlist: list) -> bool:
    """``allowlist`` is the JSONB column from the row — empty list
    means all sites are allowed. Match on either short ``name`` or
    human ``desc`` so operators can write whichever is friendlier.
    """
    if not allowlist:
        return True
    return site.name in allowlist or site.desc in allowlist


def _network_allowed(
    network: _UnifiNetwork,
    site: _UnifiSite,
    allowlist: dict,
) -> bool:
    """Per-site VLAN allowlist. ``{"<site>": [10, 20]}`` means
    only VLAN tags 10 + 20 on that site mirror; missing sites
    default to "all networks allowed".
    """
    if not allowlist:
        return True
    by_name = allowlist.get(site.name) or allowlist.get(site.desc)
    if by_name is None:
        return True
    if not isinstance(by_name, list):
        return True
    if network.vlan is None:
        return 0 in by_name  # untagged
    return network.vlan in by_name


def _client_allowed(
    client: _UnifiClientRow,
    *,
    include_wired: bool,
    include_wireless: bool,
    include_vpn: bool,
) -> bool:
    if client.is_vpn and not include_vpn:
        return False
    # If the row is explicitly wired, gate on include_wired; otherwise
    # treat it as wireless. UniFi's flag is reliable for connected
    # clients; for known-but-offline DHCP reservations it can be
    # missing — we mirror those regardless because they're operator
    # config, not a transient device state.
    if client.fixed_ip:
        return True
    if client.is_wired:
        return include_wired
    return include_wireless


def _find_enclosing_operator_block(
    blocks: list[IPBlock], cidr: str, controller_id: Any
) -> IPBlock | None:
    """Find the deepest non-controller-owned block that encloses
    ``cidr``. Returns ``None`` when there's no operator block at all
    (caller will create a controller-owned wrapper).
    """
    net = _parse_net(cidr)
    if net is None:
        return None
    best: IPBlock | None = None
    best_prefix = -1
    for b in blocks:
        if b.unifi_controller_id == controller_id:
            continue
        bnet = _parse_net(str(b.network))
        if bnet is None or type(bnet) is not type(net):
            continue
        if net.subnet_of(bnet) and bnet.prefixlen > best_prefix:  # type: ignore[arg-type]
            best = b
            best_prefix = bnet.prefixlen
    return best


# ── Desired state computation ────────────────────────────────────────


def _compute_desired(
    controller: UnifiController,
    site_to_networks: dict[_UnifiSite, list[_UnifiNetwork]],
    site_to_clients: dict[_UnifiSite, list[_UnifiClientRow]],
) -> tuple[list[_DesiredSubnet], list[_DesiredAddress]]:
    subnets: list[_DesiredSubnet] = []
    seen_networks: set[str] = set()

    # ── Subnets — one per (site, network) with a parseable ``ip_subnet``.
    # Skip networks with non-IPAM-relevant purpose (wan / VPN unless we
    # explicitly want them) and disabled ones.
    for site, networks in site_to_networks.items():
        for n in networks:
            if not n.enabled:
                continue
            if not _is_ipam_relevant_purpose(n.purpose):
                continue
            cidr = _ip_subnet_to_cidr(n.ip_subnet)
            if cidr is None:
                continue
            if cidr in seen_networks:
                # Same CIDR on two sites — keep the first one. Mirroring
                # the same network twice would cause the second pass to
                # delete the first's rows; operators with this layout
                # should narrow ``site_allowlist`` until they unify the
                # IP plan.
                continue
            seen_networks.add(cidr)
            label_bits = [n.name or n.network_id]
            if n.vlan:
                label_bits.append(f"vlan {n.vlan}")
            label = " ".join(label_bits)
            desc_bits = [f"UniFi network {n.name or n.network_id} on site {site.desc or site.name}"]
            if n.purpose:
                desc_bits.append(f"purpose {n.purpose}")
            if n.dhcpd_enabled and n.dhcpd_start and n.dhcpd_stop:
                desc_bits.append(f"DHCP {n.dhcpd_start}–{n.dhcpd_stop}")
            subnets.append(
                _DesiredSubnet(
                    network=cidr,
                    name=label,
                    description=" — ".join(desc_bits),
                    gateway=_ip_subnet_to_gateway(n.ip_subnet),
                    site_name=site.name,
                    network_id=n.network_id,
                    vlan_tag=n.vlan,
                    vlan_name=n.name or n.network_id,
                )
            )

    # ── Addresses
    addresses: list[_DesiredAddress] = []
    seen_addrs: set[str] = set()
    if not controller.mirror_clients and not controller.mirror_fixed_ips:
        return subnets, addresses

    for site, clients in site_to_clients.items():
        for c in clients:
            if not _client_allowed(
                c,
                include_wired=controller.include_wired,
                include_wireless=controller.include_wireless,
                include_vpn=controller.include_vpn,
            ):
                continue
            if not c.ip:
                continue
            if c.ip in seen_addrs:
                continue
            # Distinguish fixed (DHCP reservation) from active.
            if c.fixed_ip:
                if not controller.mirror_fixed_ips:
                    continue
                status = "reserved"
            else:
                if not controller.mirror_clients:
                    continue
                status = "unifi-client"
            seen_addrs.add(c.ip)
            hostname = c.name or c.hostname or ""
            desc_bits = [f"UniFi client on site {site.desc or site.name}"]
            if c.is_wired:
                desc_bits.append("wired")
            elif c.is_vpn:
                desc_bits.append("vpn")
            else:
                desc_bits.append("wireless")
            if c.is_guest:
                desc_bits.append("guest")
            if c.oui:
                desc_bits.append(f"oui {c.oui}")
            addresses.append(
                _DesiredAddress(
                    address=c.ip,
                    status=status,
                    hostname=hostname,
                    description=" — ".join(desc_bits),
                    mac=c.mac,
                    network_id=c.network_id,
                )
            )

    return subnets, addresses


# ── Apply: router + VLANs ────────────────────────────────────────────
#
# One Router per controller; one VLAN row per (router, tag) for
# every UniFi network that carries a 802.1Q tag. The mapping returned
# here is consumed by ``_apply_blocks_and_subnets`` to stamp
# ``vlan_ref_id`` (and the denormalised integer ``vlan_id``) on each
# Subnet so the IPAM page's VLAN column lights up automatically.
#
# Untagged networks (``vlan_tag IS NULL``) get no VLAN row — they're
# either the native VLAN on the trunk or a remote-user-VPN pool that
# doesn't carry a tag. The Subnet still mirrors; it just isn't
# linked to a VLAN entry.


def _management_ip_for(controller: UnifiController) -> str | None:
    """The address to record as the Router's ``management_ip``, or None.

    ``Router.management_ip`` is an INET column. A local controller added by
    host NAME must not have the name written there: the insert fails and
    the whole reconcile rolls back on every pass (#2797). Only an IP
    literal (v4 or v6, optionally bracketed) is recorded; a name leaves it
    NULL (the name stays on the controller row), because resolving it here
    would add a DNS lookup to every sync for a cosmetic field.
    """
    if controller.mode != "local" or not controller.host:
        return None
    host = controller.host.strip().strip("[]")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


async def _apply_router_and_vlans(
    db: AsyncSession,
    controller: UnifiController,
    desired_subnets: list[_DesiredSubnet],
    summary: ReconcileSummary,
) -> dict[int, VLAN]:
    """Upsert the controller's Router + VLAN rows.

    Returns ``{vlan_tag: VLAN}`` so the subnet apply pass can wire up
    each subnet's ``vlan_ref_id``. Tags absent from this map (i.e.
    untagged subnets) leave the FK as NULL.
    """
    # Find or create the Router. We key on ``unifi_controller_id``,
    # not ``name``, so renaming the controller doesn't orphan the
    # Router on the next reconcile.
    router = (
        await db.execute(select(Router).where(Router.unifi_controller_id == controller.id))
    ).scalar_one_or_none()

    desired_router_name = controller.name
    desired_management_ip = _management_ip_for(controller)
    desired_description = f"Auto-created from UniFi controller {controller.name}" + (
        f" ({controller.controller_version})" if controller.controller_version else ""
    )
    if router is None:
        # Ownership is ``unifi_controller_id`` only: never adopt an
        # operator Router that merely shares the name — the VLAN pass below
        # renames and deletes VLANs on the Router it owns (#2140).
        #
        # Check-then-insert can still race a concurrent pass that picks the
        # same free name. That is left to fail on ``uq_router_name``, not
        # retried under a new name: ``unifi_controller_id`` is not unique,
        # so when the racer is a second pass for THIS controller (beat sweep
        # vs Sync Now) a retry would give one controller two Routers. The
        # task records the crash and the next pass finds or names the Router.
        router_name = await pick_unique_router_name(db, desired_router_name, tag="UniFi")
        if router_name != desired_router_name:
            logger.info(
                "unifi_router_name_disambiguated",
                controller=str(controller.id),
                wanted=desired_router_name,
                chosen=router_name,
            )
        router = Router(
            name=router_name,
            description=desired_description,
            vendor="Ubiquiti",
            model="UniFi Network Controller",
            management_ip=desired_management_ip,
            unifi_controller_id=controller.id,
        )
        db.add(router)
        await db.flush()
        summary.routers_created += 1
    else:
        # Refresh the pieces that can drift across syncs. Leave
        # ``name`` alone — it is chosen once at create (possibly
        # disambiguated, #2140) and an operator may have renamed it — and
        # ``location`` / ``notes`` — those are operator fields
        # the integration shouldn't clobber.
        if router.description != desired_description:
            router.description = desired_description
        if router.vendor != "Ubiquiti":
            router.vendor = "Ubiquiti"
        if router.model != "UniFi Network Controller":
            router.model = "UniFi Network Controller"
        if router.management_ip != desired_management_ip:
            router.management_ip = desired_management_ip
    summary.router_name = router.name

    # Compute the desired VLAN set. Tag → friendly name, picking the
    # last-seen name when two networks share a tag (rare; unique
    # constraint on (router, tag) means we'd 500 otherwise).
    desired_by_tag: dict[int, str] = {}
    for d in desired_subnets:
        if d.vlan_tag is None:
            continue
        desired_by_tag[d.vlan_tag] = d.vlan_name or f"VLAN {d.vlan_tag}"

    existing_vlans = (
        (await db.execute(select(VLAN).where(VLAN.router_id == router.id))).scalars().all()
    )
    by_tag: dict[int, VLAN] = {v.vlan_id: v for v in existing_vlans}

    # #6835 — a network whose VLAN ID was changed: its row takes the new tag
    # rather than being replaced, which keeps its id and what refers to it (an
    # E911 binding). Only when the name says so without doubt: one row of that
    # name whose tag is gone, one new tag of that name.
    gone = [row for tag, row in by_tag.items() if tag not in desired_by_tag]
    new_tags = [tag for tag in desired_by_tag if tag not in by_tag]
    for tag in new_tags:
        name = desired_by_tag[tag]
        rows = [r for r in gone if r.name.removesuffix(f" (vlan {r.vlan_id})") == name]
        if len(rows) != 1 or [t for t in new_tags if desired_by_tag[t] == name] != [tag]:
            continue
        row = rows[0]
        gone.remove(row)
        del by_tag[row.vlan_id]
        row.vlan_id = tag
        by_tag[tag] = row
        summary.vlans_updated += 1
        # Trash included, as when the tag is edited by hand (#5416).
        subnets = await db.scalars(
            select(Subnet)
            .where(Subnet.vlan_ref_id == row.id)
            .execution_options(include_deleted=True)
        )
        for subnet in subnets.unique():
            subnet.vlan_id = tag

    # Drop VLANs whose tag is no longer in the desired set. Subnets
    # that referenced them get their ``vlan_ref_id`` cleared by the
    # FK ON DELETE SET NULL. A VLAN an E911 binding is keyed to is kept:
    # the binding would CASCADE with it, and a network switched off for an
    # hour must not lose its emergency location (#6834, #3899). It is taken
    # up again by its tag when the network is back.
    bound = await _e911_bound_vlans(db, gone)
    kept_names: set[str] = set()
    for row in gone:
        if row.id in bound:
            kept_names.add(row.name)
            summary.warnings.append(
                f"VLAN {row.vlan_id} ({row.name}) was kept: an E911 location binding points at it"
            )
            continue
        await db.delete(row)
        summary.vlans_deleted += 1
        del by_tag[row.vlan_id]

    # The deletes before any name or INSERT: the unit of work sends them last,
    # and ``uq_vlan_router_name`` would see two VLANs of one name (#6835).
    await db.flush()

    names = _vlan_names(by_tag, desired_by_tag, kept_names)
    renamed = [
        (row, names[tag]) for tag, row in by_tag.items() if tag in names and row.name != names[tag]
    ]
    # In two steps: networks that trade names would otherwise collide on the
    # first UPDATE, in whichever order the rows are written (#6835).
    for row, _ in renamed:
        row.name = f"renaming-{row.id}"
    await db.flush()
    for row, wanted_name in renamed:
        row.name = wanted_name
    await db.flush()

    renamed_ids = {row.id for row, _ in renamed}
    for tag, name in desired_by_tag.items():
        existing = by_tag.get(tag)
        wanted_desc = f"Mirrored from UniFi network “{name}”"
        if existing is None:
            v = VLAN(router_id=router.id, vlan_id=tag, name=names[tag], description=wanted_desc)
            db.add(v)
            await db.flush()
            by_tag[tag] = v
            summary.vlans_created += 1
            continue
        changed = existing.id in renamed_ids
        if existing.description != wanted_desc:
            existing.description = wanted_desc
            changed = True
        if changed:
            summary.vlans_updated += 1

    return by_tag


def _vlan_names(
    by_tag: dict[int, VLAN], desired_by_tag: dict[int, str], kept_names: set[str]
) -> dict[int, str]:
    """The name each desired tag's VLAN is to have. ``vlan`` carries a
    ``unique(router_id, name)`` constraint, so two UniFi networks that share
    a name (e.g. ``"LAN"`` on different sites) get it once plain and then
    suffixed with the tag. A row that has the plain name keeps it, so the
    names do not swap between syncs. ``kept_names`` are taken by VLANs this
    pass leaves as they are."""
    taken = set(kept_names)
    names: dict[int, str] = {}
    for tag, name in desired_by_tag.items():
        row = by_tag.get(tag)
        if row is not None and row.name == name and name not in taken:
            names[tag] = name
            taken.add(name)
    for tag, name in desired_by_tag.items():
        if tag in names:
            continue
        wanted, n = name, 1
        while wanted in taken:
            wanted = f"{name} (vlan {tag})" if n == 1 else f"{name} (vlan {tag}) {n}"
            n += 1
        names[tag] = wanted
        taken.add(wanted)
    return names


async def _e911_bound_vlans(db: AsyncSession, vlans: list[VLAN]) -> set[Any]:
    """The ids among ``vlans`` that an E911 binding is keyed to."""
    if not vlans:
        return set()
    res = await db.execute(
        select(ERLBinding.vlan_ref_id).where(ERLBinding.vlan_ref_id.in_([v.id for v in vlans]))
    )
    return set(res.scalars().all())


# ── Apply: blocks + subnets ──────────────────────────────────────────


async def _apply_blocks_and_subnets(
    db: AsyncSession,
    controller: UnifiController,
    desired_subnets: list[_DesiredSubnet],
    vlan_by_tag: dict[int, VLAN],
    summary: ReconcileSummary,
    plan: ResizePlan | None = None,
) -> None:
    plan = plan or ResizePlan()
    desired_subnets = [d for d in desired_subnets if d.network not in plan.skip]
    desired_subnets = await networks_to_mirror(
        db,
        "unifi_controller_id",
        controller.id,
        controller.ipam_space_id,
        desired_subnets,
        lambda d: d.network,
        summary.warnings,
        plan.hold,
    )
    block_rows = (
        (await db.execute(select(IPBlock).where(IPBlock.space_id == controller.ipam_space_id)))
        .scalars()
        .all()
    )
    blocks = list(block_rows)
    controller_owned_wrappers = {
        str(b.network): b for b in blocks if b.unifi_controller_id == controller.id
    }
    existing_networks = {str(b.network): b for b in blocks}

    for d in desired_subnets:
        supernet = _private_supernet_of(d.network)
        if supernet is None or supernet in existing_networks:
            continue
        parent = IPBlock(
            space_id=controller.ipam_space_id,
            network=supernet,
            name=f"Private {supernet}",
            description=f"Auto-created as the private-address parent for {d.network}",
        )
        db.add(parent)
        await db.flush()
        blocks.append(parent)
        existing_networks[supernet] = parent
        summary.blocks_created += 1

    # #2577 — only subnets in the controller's own space; anything it owns
    # in another (its old space, after a space change) is released first.
    current_subnets = {
        str(s.network): s
        for s in await owned_subnets_in_space(
            db,
            "unifi_controller_id",
            controller.id,
            controller.ipam_space_id,
            summary=summary,
        )
    }

    desired_map = {d.network: d for d in desired_subnets}
    used_wrapper_cidrs: set[str] = set()
    gw_subnets: list[Subnet] = []  # #3347 — subnets whose gateway row was synced

    for net_str, row in current_subnets.items():
        if net_str in desired_map or row.id in plan.hold:
            continue
        # #1558 / #3532: a blind delete cascades to every address and DHCP
        # scope (live or in Trash) on the subnet. Hand it back (un-claim)
        # when it carries operator content; either way it is audited.
        if await retire_vanished_subnet(db, row, "unifi_controller_id", warnings=summary.warnings):
            summary.subnets_updated += 1
        else:
            summary.subnets_deleted += 1

    # #2790: an un-owned subnet at exactly a desired CIDR is reused as it
    # stands, never twinned, as the Docker reconciler does (#2601). It is one
    # the loop above un-claimed when its network left (#1558), one a
    # controller delete kept for its operator content (#2287), or one an
    # operator made. It is neither claimed nor rewritten, and the address
    # pass still mirrors into it.
    kept = await unowned_subnets_at(
        db, controller.ipam_space_id, [n for n in desired_map if n not in current_subnets]
    )

    for net_str, d in desired_map.items():
        if net_str in kept:
            summary.subnets_matched += 1
            continue

        parent_block = _find_enclosing_operator_block(blocks, d.network, controller.id)

        if parent_block is None:
            wrapper = controller_owned_wrappers.get(net_str)
            if wrapper is None:
                wrapper = IPBlock(
                    space_id=controller.ipam_space_id,
                    network=d.network,
                    name=f"{controller.name} {d.network}",
                    description=f"Auto-created for UniFi controller {controller.name}",
                    unifi_controller_id=controller.id,
                )
                db.add(wrapper)
                await db.flush()
                blocks.append(wrapper)
                controller_owned_wrappers[net_str] = wrapper
                summary.blocks_created += 1
            used_wrapper_cidrs.add(net_str)
            parent_block = wrapper

        net_parsed = _parse_net(d.network)
        expected_total = _lan_total_ips(net_parsed) if net_parsed is not None else 0

        # Resolve the matching VLAN row if the UniFi network has a tag.
        vlan_row = vlan_by_tag.get(d.vlan_tag) if d.vlan_tag is not None else None
        vlan_ref_id = vlan_row.id if vlan_row is not None else None

        existing = current_subnets.get(net_str)
        if existing is None:
            existing = Subnet(
                space_id=controller.ipam_space_id,
                block_id=parent_block.id,
                network=d.network,
                name=d.name,
                description=d.description,
                gateway=d.gateway,
                unifi_controller_id=controller.id,
                total_ips=expected_total,
                vlan_ref_id=vlan_ref_id,
                vlan_id=d.vlan_tag,
            )
            db.add(existing)
            await db.flush()
            summary.subnets_created += 1
            gw_subnets.append(existing)
            if d.gateway:
                gw_problem = await sync_mirror_gateway_row(db, existing, d.gateway)
                if gw_problem:
                    summary.warnings.append(gw_problem)
        else:
            changed = False
            gw_subnets.append(existing)
            if d.gateway:
                gw_problem = await sync_mirror_gateway_row(db, existing, d.gateway)
                if gw_problem:
                    summary.warnings.append(gw_problem)
            if existing.block_id != parent_block.id:
                existing.block_id = parent_block.id
                changed = True
            if existing.name != d.name:
                existing.name = d.name
                changed = True
            if existing.description != d.description:
                existing.description = d.description
                changed = True
            if gateway_changed(existing.gateway, d.gateway):
                existing.gateway = d.gateway
                changed = True
            # VLAN linkage is integration-derived. We refresh it on
            # every pass even when the operator has touched soft
            # fields — the VLAN tag is an authoritative network
            # property, not an operator preference.
            if existing.vlan_ref_id != vlan_ref_id:
                existing.vlan_ref_id = vlan_ref_id
                changed = True
            if existing.vlan_id != d.vlan_tag:
                existing.vlan_id = d.vlan_tag
                changed = True
                changed = True
            if existing.total_ips != expected_total:
                existing.total_ips = expected_total
                changed = True
            if changed:
                summary.subnets_updated += 1

    await db.flush()
    await recount_subnets_and_blocks(db, [s.id for s in gw_subnets])

    for net_str, wrapper in controller_owned_wrappers.items():
        if net_str in used_wrapper_cidrs:
            continue
        if await drop_wrapper_block(db, wrapper, "unifi_controller_id", warnings=summary.warnings):
            summary.blocks_deleted += 1


# ── Apply: addresses ──────────────────────────────────────────────────


async def _apply_addresses(
    db: AsyncSession,
    controller: UnifiController,
    desired: list[_DesiredAddress],
    summary: ReconcileSummary,
) -> None:
    subnet_rows = (
        (await db.execute(select(Subnet).where(Subnet.space_id == controller.ipam_space_id)))
        .scalars()
        .all()
    )
    subnets = list(subnet_rows)
    space_subnet_ids = {s.id for s in subnets}

    desired_map: dict[str, _DesiredAddress] = {}
    for d in desired:
        desired_map.setdefault(d.address, d)

    # Phase 0 — dedupe stale unifi-owned rows at the same address but
    # in different subnets BEFORE the adoption pass. The race that
    # creates these:
    #   * SNMP discovery (cross-reference task) writes IPAddress rows
    #     into whatever subnet currently encloses the IP. If routes
    #     shift across two passes, the same IP can land in different
    #     subnets across runs.
    #   * Both rows are then adopted by the next UniFi reconcile.
    #     Phase 3 tries to move both to the same target subnet and
    #     hits the (subnet_id, address) unique violation.
    # Keep the most-recently-modified row, soft-delete the rest. Done
    # before adoption so the adopted set is already deduped.
    # #2577 — only rows inside the controller's space; a unifi-owned row in
    # another space is released (never moved or deduped across spaces) by
    # ``owned_addresses_in_space`` before this sees anything.
    pre_owned = await owned_addresses_in_space(
        db,
        "unifi_controller_id",
        controller.id,
        controller.ipam_space_id,
        summary=summary,
    )
    pre_groups: dict[str, list[IPAddress]] = {}
    for row in pre_owned:
        pre_groups.setdefault(str(row.address), []).append(row)
    pre_dedup_dirty = False
    for rows in pre_groups.values():
        if len(rows) > 1:
            rows.sort(key=lambda r: r.modified_at or datetime.min, reverse=True)
            for stale in rows[1:]:
                await retract_address_dns(db, [stale.id])
                await db.delete(stale)
                summary.addresses_deleted += 1
                pre_dedup_dirty = True
    if pre_dedup_dirty:
        await db.flush()

    claimed_dirty: set[Any] = set()
    desired_addrs = list(desired_map.keys())
    if desired_addrs:
        # #2577 — adoption candidates come from the controller's own space
        # only. The same address in another space is a different host.
        existing = await addresses_in_space(db, controller.ipam_space_id, desired_addrs)
        # Group by address so we can detect "multiple operator-owned
        # rows at this address" before adopting any of them. Adopting
        # both would re-create the duplicate we just cleaned up.
        existing_by_addr: dict[str, list[IPAddress]] = {}
        for row in existing:
            existing_by_addr.setdefault(str(row.address), []).append(row)

        already_adopted: set[str] = {
            str(r.address) for r in pre_owned if r.unifi_controller_id == controller.id
        }
        for addr, rows in existing_by_addr.items():
            # If we already own a row at this address (after the
            # phase 0 dedup), skip the entire adoption group — we'd
            # only end up with two unifi-owned rows again.
            if addr in already_adopted:
                for row in rows:
                    if row.unifi_controller_id == controller.id:
                        claimed_dirty |= await claim_address(
                            db,
                            row,
                            "unifi_controller_id",
                            controller.id,
                            desired_map,
                            summary.warnings,
                        )
                continue
            # Otherwise pick the most-recently-modified candidate
            # that's eligible for adoption (not owned by another
            # integration / another unifi controller). Adopt only it.
            eligible = [r for r in rows if owning_integration(r) is None]
            if not eligible:
                if any(
                    r.unifi_controller_id and r.unifi_controller_id != controller.id for r in rows
                ):
                    summary.warnings.append(
                        f"address {addr} owned by another UniFi controller; not claiming"
                    )
                elif any(owned_by_other_integration(r, "unifi_controller_id") for r in rows):
                    summary.warnings.append(
                        f"address {addr} owned by another integration; not claiming"
                    )
                continue
            eligible.sort(key=lambda r: r.modified_at or datetime.min, reverse=True)
            winner = eligible[0]
            claimed_dirty |= await claim_address(
                db, winner, "unifi_controller_id", controller.id, desired_map, summary.warnings
            )
        await db.flush()

    current = {
        str(a.address): a
        for a in await owned_addresses_in_space(
            db,
            "unifi_controller_id",
            controller.id,
            controller.ipam_space_id,
            summary=summary,
        )
    }

    dirty_subnets: set[Any] = claimed_dirty | {
        s.id for s in subnets if s.unifi_controller_id == controller.id
    }

    vanished = [row for addr, row in current.items() if addr not in desired_map]
    dirty_subnets.update(row.subnet_id for row in vanished)
    gone = await release_vanished(db, vanished, "unifi_controller_id", summary)
    summary.addresses_deleted += len(gone)
    # #3200 — one retraction for the whole sweep, before the deletes flush.
    await retract_address_dns(db, [r.id for r in gone])
    for row in gone:
        await db.delete(row)

    for addr, d in desired_map.items():
        # #2790: the controller's own subnet first, then the longest prefix,
        # with a fixed tie-break (never the order the rows came back in);
        # an operator-edited row stays in its subnet, so it is neither moved
        # nor dropped as a duplicate below.
        subnet = subnet_for_address(
            subnets, d.address, "unifi_controller_id", controller.id, held=current.get(addr)
        )
        if subnet is None:
            summary.skipped_no_subnet += 1
            continue
        if addr in current:
            row = current[addr]
            changed = False
            if row.subnet_id != subnet.id:
                # #2577 — never re-parent a row across IP spaces.
                if not move_stays_in_space(row.subnet_id, space_subnet_ids):
                    summary.warnings.append(
                        f"address {addr}: current subnet is outside this target's "
                        f"IP space; not moving"
                    )
                    continue
                # Before moving the row, check whether the target
                # (subnet_id, address) tuple is already occupied by a
                # different row — typically one written by SNMP
                # discovery or hand-typed by an operator into the
                # subnet that *now* encloses this IP. Moving in that
                # case would hit ``uq_ip_address_subnet_address``.
                # Drop the unifi-owned row (we'll re-claim the
                # incumbent on the next reconcile pass via the
                # adoption phase) instead of crashing the whole
                # sweep.
                conflict = (
                    await db.execute(
                        select(IPAddress).where(
                            IPAddress.subnet_id == subnet.id,
                            IPAddress.address == d.address,
                            IPAddress.id != row.id,
                        )
                    )
                ).scalar_one_or_none()
                if conflict is not None:
                    dirty_subnets.add(row.subnet_id)
                    dirty_subnets.add(subnet.id)
                    await retract_address_dns(db, [row.id])
                    await db.delete(row)
                    summary.addresses_deleted += 1
                    summary.warnings.append(
                        f"address {addr}: target subnet already has a row; "
                        f"dropped unifi-owned duplicate (will re-adopt next pass)"
                    )
                    continue
                dirty_subnets.add(row.subnet_id)
                row.subnet_id = subnet.id
                changed = True
            if row.user_modified_at is None:
                if row.status != d.status:
                    row.status = d.status
                    changed = True
                if (row.hostname or "") != d.hostname:
                    row.hostname = d.hostname
                    changed = True
                if (row.description or "") != d.description:
                    row.description = d.description
                    changed = True
                if d.mac and (row.mac_address or "") != d.mac.lower():
                    row.mac_address = d.mac.lower()
                    await record_mac_history(db, row.id, row.mac_address, source="unifi")
                    changed = True
            if changed:
                dirty_subnets.add(subnet.id)
                summary.addresses_updated += 1
        else:
            # New-to-unifi address. The adoption phase already claimed
            # eligible existing rows at this address; if a row still
            # exists at (target_subnet, address) it's owned by another
            # integration (warned earlier) — don't try to insert
            # alongside it, that would hit
            # ``uq_ip_address_subnet_address``.
            occupied = (
                await db.execute(
                    select(IPAddress.id).where(
                        IPAddress.subnet_id == subnet.id,
                        IPAddress.address == d.address,
                    )
                )
            ).scalar_one_or_none()
            if occupied is not None:
                continue
            new_row = IPAddress(
                subnet_id=subnet.id,
                address=d.address,
                status=d.status,
                hostname=d.hostname,
                description=d.description,
                mac_address=d.mac.lower() if d.mac else None,
                unifi_controller_id=controller.id,
            )
            db.add(new_row)
            if new_row.mac_address:
                await db.flush()
                await record_mac_history(db, new_row.id, new_row.mac_address, source="unifi")
            dirty_subnets.add(subnet.id)
            summary.addresses_created += 1

    if dirty_subnets:
        await recount_subnets_and_blocks(db, dirty_subnets)


# ── Discovery payload ───────────────────────────────────────────────


def _build_discovery_payload(
    site_to_networks: dict[_UnifiSite, list[_UnifiNetwork]],
    site_to_clients: dict[_UnifiSite, list[_UnifiClientRow]],
    desired_subnets: list[_DesiredSubnet],
    desired_addresses: list[_DesiredAddress],
) -> dict[str, Any]:
    """Per-site rollup the admin "Discovery" modal renders.

    Shape:

    ``{
      "summary": {
        "site_total": 2,
        "network_total": 12,
        "network_mirrored": 8,
        "client_total": 134,
        "client_mirrored": 126,
        "addresses_skipped_no_subnet": 0,
      },
      "sites": [
        {"name": "default", "desc": "Default", "networks": 6, "mirrored": 6, "clients": 100},
        ...
      ],
    }``
    """
    desired_subnet_set = {(d.network_id) for d in desired_subnets}
    desired_addr_set = {d.address for d in desired_addresses}

    sites: list[dict[str, Any]] = []
    network_total = 0
    network_mirrored = 0
    client_total = 0
    client_mirrored = 0

    for site, nets in site_to_networks.items():
        clients = site_to_clients.get(site, [])
        site_mirrored = sum(1 for n in nets if n.network_id in desired_subnet_set)
        site_clients_mirrored = sum(1 for c in clients if c.ip and c.ip in desired_addr_set)
        sites.append(
            {
                "name": site.name,
                "desc": site.desc,
                "networks": len(nets),
                "mirrored": site_mirrored,
                "clients": len(clients),
                "clients_mirrored": site_clients_mirrored,
            }
        )
        network_total += len(nets)
        network_mirrored += site_mirrored
        client_total += len(clients)
        client_mirrored += site_clients_mirrored

    sites.sort(key=lambda s: s["name"])

    skipped = sum(
        1
        for d in desired_addresses
        if not any(_addr_in_subnet(d.address, s.network) for s in desired_subnets)
    )

    return {
        "summary": {
            "site_total": len(site_to_networks),
            "network_total": network_total,
            "network_mirrored": network_mirrored,
            "client_total": client_total,
            "client_mirrored": client_mirrored,
            "addresses_skipped_no_subnet": skipped,
        },
        "sites": sites,
        "generated_at": datetime.now(UTC).isoformat(),
    }


def _addr_in_subnet(addr: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(cidr, strict=False)
    except (ValueError, TypeError):
        return False


# ── Entry point ──────────────────────────────────────────────────────


def _decrypt_or_empty(blob: bytes) -> str:
    if not blob:
        return ""
    try:
        return decrypt_str(blob)
    except ValueError as exc:  # noqa: BLE001 — surface the message
        raise ValueError(f"decrypt failed: {exc}") from exc


async def reconcile_controller(db: AsyncSession, controller: UnifiController) -> ReconcileSummary:
    summary = ReconcileSummary(ok=False)
    # #2577 — a target whose IP space is in Trash syncs nothing: it would
    # rebuild its rows as live rows inside the trashed space.
    if await refuse_sync_into_trashed_space(db, controller, summary):
        return summary

    try:
        api_key = _decrypt_or_empty(controller.api_key_encrypted)
        username = _decrypt_or_empty(controller.username_encrypted)
        password = _decrypt_or_empty(controller.password_encrypted)
    except ValueError as exc:
        summary.error = str(exc)
        controller.last_sync_error = summary.error
        controller.last_synced_at = datetime.now(UTC)
        await db.commit()
        return summary

    cfg = UnifiClientConfig(
        mode=controller.mode,
        host=controller.host,
        port=controller.port,
        cloud_host_id=controller.cloud_host_id,
        verify_tls=controller.verify_tls,
        ca_bundle_pem=controller.ca_bundle_pem or "",
        auth_kind=controller.auth_kind,
        api_key=api_key,
        username=username,
        password=password,
    )

    site_to_networks: dict[_UnifiSite, list[_UnifiNetwork]] = {}
    site_to_clients: dict[_UnifiSite, list[_UnifiClientRow]] = {}
    version_str = ""

    try:
        async with UnifiClient(cfg) as client:
            version = await client.get_version()
            version_str = version.version
            sites = await client.list_sites()
            allowlist = list(controller.site_allowlist or [])
            net_allow = dict(controller.network_allowlist or {})

            for site in sites:
                if not _site_allowed(site, allowlist):
                    summary.sites_skipped += 1
                    continue
                if controller.mirror_networks:
                    try:
                        nets = await client.list_networks(site.name)
                    except UnifiClientError as exc:
                        # #430 — abort the whole reconcile on a per-site fetch
                        # failure (matches the Proxmox per-node pattern). The
                        # absence-delete pass is controller-wide and unions
                        # desired rows across ALL sites, so treating one
                        # throttled/5xx site as "zero networks" would
                        # mass-delete that site's subnets (and cascade its
                        # addresses). A transient 429 self-heals next pass.
                        raise UnifiClientError(
                            f"site {site.name}: list_networks failed — {exc}"
                        ) from exc
                    nets = [n for n in nets if _network_allowed(n, site, net_allow)]
                    site_to_networks[site] = nets
                else:
                    site_to_networks[site] = []

                clients_combined: list[_UnifiClientRow] = []
                if controller.mirror_clients:
                    try:
                        clients_combined.extend(await client.list_active_clients(site.name))
                    except UnifiClientError as exc:
                        # #430 — abort, don't swallow (see list_networks above).
                        # list_active_clients (stat/sta) is the heaviest, most
                        # rate-limited call; a routine 429 here would otherwise
                        # mass-delete every active-client address on the site.
                        raise UnifiClientError(
                            f"site {site.name}: list_active_clients failed — {exc}"
                        ) from exc
                if controller.mirror_fixed_ips:
                    try:
                        for known in await client.list_known_clients(site.name):
                            if known.fixed_ip and known.ip:
                                clients_combined.append(known)
                    except UnifiClientError as exc:
                        # #430 — abort, don't swallow (see list_networks above).
                        raise UnifiClientError(
                            f"site {site.name}: list_known_clients failed — {exc}"
                        ) from exc
                site_to_clients[site] = clients_combined
    except UnifiClientError as exc:
        summary.error = str(exc)
        controller.last_sync_error = summary.error
        controller.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "unifi_reconcile_fetch_failed", controller=str(controller.id), error=summary.error
        )
        return summary

    summary.controller_version = version_str
    summary.site_count = len(site_to_networks)
    summary.network_count = sum(len(v) for v in site_to_networks.values())
    summary.client_count = sum(len(v) for v in site_to_clients.values())

    desired_subnets, desired_addresses = _compute_desired(
        controller, site_to_networks, site_to_clients
    )

    # Router + VLAN rows must land before subnets so the subnet
    # apply pass can stamp ``vlan_ref_id`` from the returned map.
    # #6830 — before anything is written: a network that changed its size is
    # resized or kept, never doubled.
    plan = await follow_resized_networks(
        db,
        "unifi_controller_id",
        controller.id,
        controller.ipam_space_id,
        [d.network for d in desired_subnets],
        summary=summary,
    )
    vlan_by_tag = await _apply_router_and_vlans(db, controller, desired_subnets, summary)
    await _apply_blocks_and_subnets(db, controller, desired_subnets, vlan_by_tag, summary, plan)
    await _apply_addresses(db, controller, desired_addresses, summary)

    controller.last_synced_at = datetime.now(UTC)
    controller.last_sync_error = None
    controller.controller_version = summary.controller_version
    controller.site_count = summary.site_count
    controller.network_count = summary.network_count
    controller.client_count = summary.client_count
    controller.last_discovery = _build_discovery_payload(
        site_to_networks, site_to_clients, desired_subnets, desired_addresses
    )

    db.add(
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action="unifi.reconcile",
            resource_type="unifi_controller",
            resource_id=str(controller.id),
            resource_display=controller.name,
            new_value={
                # #2577 — what the sync released outside the target's IP space.
                "released": summary.released.as_dict(),
                "blocks": {
                    "created": summary.blocks_created,
                    "deleted": summary.blocks_deleted,
                },
                "subnets": {
                    "created": summary.subnets_created,
                    "updated": summary.subnets_updated,
                    "deleted": summary.subnets_deleted,
                    "matched": summary.subnets_matched,
                },
                "addresses": {
                    "created": summary.addresses_created,
                    "updated": summary.addresses_updated,
                    "deleted": summary.addresses_deleted,
                    "skipped_no_subnet": summary.skipped_no_subnet,
                },
                "vlans": {
                    "created": summary.vlans_created,
                    "updated": summary.vlans_updated,
                    "deleted": summary.vlans_deleted,
                },
                "routers_created": summary.routers_created,
                "router_name": summary.router_name,
                "sites_skipped": summary.sites_skipped,
            },
        )
    )
    await db.commit()
    summary.ok = True
    logger.info(
        "unifi_reconcile_ok",
        **summary.released.log_fields(),
        controller=str(controller.id),
        version=summary.controller_version,
        sites=summary.site_count,
        networks=summary.network_count,
        clients=summary.client_count,
        subnets_created=summary.subnets_created,
        subnets_matched=summary.subnets_matched,
        addresses_created=summary.addresses_created,
        addresses_deleted=summary.addresses_deleted,
    )
    return summary


__all__ = ["ReconcileSummary", "reconcile_controller"]
