"""Per-instance NetBird reconciler.

For one ``NetbirdInstance`` row:

  1. Fetch peers from the NetBird management API.
  2. Auto-create the overlay block + subnet under the bound space if
     they don't already exist (FK-stamped to this instance).
  3. Compute desired IP rows from each peer's ``ip``. Skip peers whose
     NetBird login has expired when the instance has
     ``skip_expired=True``.
  4. Apply diff: claim pre-existing operator rows, write new rows,
     update changed soft fields (gated by ``user_modified_at`` lock),
     un-claim or delete rows that disappeared upstream.
  5. Phase 2 — synthesise the mesh's DNS domain as a read-only zone in
     the bound DNS group (A records only; NetBird peers are IPv4).
  6. Persist ``last_synced_at`` / ``last_sync_error`` / ``dns_domain`` /
     ``peer_count``.

NetBird overlaps Tailscale on the default CGNAT range (100.64.0.0/10),
so the cross-integration ownership guard here checks *every* sibling
integration FK — a peer and a tailnet device could legitimately land on
the same address.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str
from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, IPBlock, Subnet
from app.models.netbird import NetbirdInstance
from app.services._mirror_hostname import normalize_desired_hostname
from app.services.dns.cname_conflict import find_record_insert_conflict
from app.services.dns.mirror_record_ops import (
    MirrorRecordChanges,
    queue_mirror_record_changes,
    release_unbound_mirror_zones,
    remove_mirror_names,
)
from app.services.dns.record_ops import (
    provision_zone_at_agentless_servers,
    retract_address_dns,
)
from app.services.integration_claim import (
    claim_address,
    merged_custom_fields,
    release_vanished,
)
from app.services.integration_ownership import (
    SpaceRelease,
    address_taken,
    addresses_in_space,
    move_stays_in_space,
    networks_to_mirror,
    owned_addresses_in_space,
    owned_by_other_integration,
    owned_subnets_in_space,
    refuse_sync_into_trashed_space,
    subnet_for_address,
    unowned_subnets_at,
)
from app.services.ipam.utilization import counts_toward_utilization
from app.services.netbird.client import (
    NetbirdClient,
    NetbirdClientError,
    _NetbirdPeer,
    derive_netbird_domain,
)

logger = structlog.get_logger(__name__)

_BIGINT_MAX = 2**63 - 1
_STATUS = "netbird-peer"


@dataclass(frozen=True)
class _DesiredAddress:
    address: str
    hostname: str
    description: str
    custom_fields: dict[str, Any]

    def __post_init__(self) -> None:
        normalize_desired_hostname(self)


@dataclass
class ReconcileSummary:
    ok: bool
    error: str | None = None
    dns_domain: str | None = None
    peer_count: int = 0
    blocks_created: int = 0
    subnets_created: int = 0
    # #2790: an un-owned subnet reused at the instance's CIDR instead of twinned.
    subnets_matched: int = 0
    addresses_created: int = 0
    addresses_updated: int = 0
    addresses_deleted: int = 0
    skipped_expired: int = 0
    skipped_no_subnet: int = 0
    # Phase 2: synthetic DNS zone + records.
    dns_zones_created: int = 0
    dns_records_created: int = 0
    dns_records_updated: int = 0
    dns_records_deleted: int = 0
    dns_skipped: bool = False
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


def _lan_total_ips(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    if isinstance(net, ipaddress.IPv6Network):
        return min(net.num_addresses, _BIGINT_MAX)
    # The overlay is a routed mesh — no broadcast, every host usable.
    return net.num_addresses


async def _recompute_subnet_utilization(db: AsyncSession, subnet_id: Any) -> None:
    allocated = (
        await db.scalar(
            select(func.count())
            .select_from(IPAddress)
            .where(IPAddress.subnet_id == subnet_id)
            .where(counts_toward_utilization())
        )
        or 0
    )
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        return
    subnet.allocated_ips = allocated
    subnet.utilization_percent = (
        round(allocated / subnet.total_ips * 100, 2) if subnet.total_ips > 0 else 0.0
    )


def _is_expired(instance: NetbirdInstance, peer: _NetbirdPeer) -> bool:
    """A peer is filtered only when the instance opts in AND the peer
    actually has login-expiration enabled AND it has expired. Long-lived
    setup keys / service peers commonly disable expiration entirely."""
    return bool(instance.skip_expired and peer.login_expiration_enabled and peer.login_expired)


# ── Desired state computation ────────────────────────────────────────


def _compute_desired(
    instance: NetbirdInstance,
    peers: list[_NetbirdPeer],
    summary: ReconcileSummary,
) -> list[_DesiredAddress]:
    out: list[_DesiredAddress] = []
    for p in peers:
        if _is_expired(instance, p):
            summary.skipped_expired += 1
            continue
        if not p.ip:
            continue
        os_label = p.os or "unknown"
        version_label = p.version or ""
        description = f"{os_label} {version_label}".strip()
        cf: dict[str, Any] = {
            "netbird_id": p.id,
            "os": p.os,
            "version": p.version,
            "hostname": p.hostname,
            "dns_label": p.dns_label,
            "groups": list(p.groups),
            "connected": p.connected,
            "last_seen": p.last_seen,
            "login_expired": p.login_expired,
            "ssh_enabled": p.ssh_enabled,
            "approval_required": p.approval_required,
            "user_id": p.user_id,
        }
        cf = {k: v for k, v in cf.items() if v not in (None, "", [], False)}
        # Host label only in ``hostname`` (#1557): ``dns_label`` is an
        # FQDN and IPAM publishing appends the zone to hostname, which
        # doubled the suffix. The full label stays in custom_fields
        # above (``dns_label``).
        hostname = (p.dns_label or "").split(".")[0] or p.hostname or p.name
        out.append(
            _DesiredAddress(
                address=p.ip,
                hostname=hostname,
                description=description,
                custom_fields=cf,
            )
        )
    return out


# ── Apply: block + subnet ────────────────────────────────────────────


async def _ensure_block_and_subnet(
    db: AsyncSession,
    instance: NetbirdInstance,
    cidr: str,
    label: str,
    summary: ReconcileSummary,
) -> Subnet | None:
    net = _parse_net(cidr)
    if net is None:
        summary.warnings.append(f"unparseable CIDR on instance: {cidr!r}")
        return None
    cidr_norm = str(net)
    if not await networks_to_mirror(
        db,
        "netbird_instance_id",
        instance.id,
        instance.ipam_space_id,
        [cidr_norm],
        str,
        summary.warnings,
    ):
        return None

    # #2577 — the overlay subnet in the instance's own space only; one it owns
    # in another space (its old space, after a space change) is released.
    existing_subnet = next(
        (
            s
            for s in await owned_subnets_in_space(
                db,
                "netbird_instance_id",
                instance.id,
                instance.ipam_space_id,
                summary=summary,
            )
            if str(s.network) == cidr_norm
        ),
        None,
    )
    if existing_subnet is None:
        # #2790: an un-owned subnet at exactly this CIDR, one an instance
        # delete kept for its operator content (#2287) or one an operator
        # made, is reused as it stands, with no block or subnet put beside
        # it, as the Docker reconciler does (#2601). The address pass mirrors
        # into it.
        kept = (await unowned_subnets_at(db, instance.ipam_space_id, [cidr_norm])).get(cidr_norm)
        if kept is not None:
            summary.subnets_matched += 1
            return kept

    existing_block = (
        await db.execute(
            select(IPBlock).where(
                IPBlock.netbird_instance_id == instance.id,
                IPBlock.space_id == instance.ipam_space_id,
                IPBlock.network == cidr_norm,
            )
        )
    ).scalar_one_or_none()
    if existing_block is None:
        existing_block = IPBlock(
            space_id=instance.ipam_space_id,
            network=cidr_norm,
            name=f"{instance.name} {cidr_norm}",
            description=f"Auto-created for NetBird instance {instance.name} ({label})",
            netbird_instance_id=instance.id,
        )
        db.add(existing_block)
        await db.flush()
        summary.blocks_created += 1

    if existing_subnet is None:
        existing_subnet = Subnet(
            space_id=instance.ipam_space_id,
            block_id=existing_block.id,
            network=cidr_norm,
            name=f"netbird:{label}",
            description=f"NetBird {label} for instance {instance.name}",
            netbird_instance_id=instance.id,
            total_ips=_lan_total_ips(net),
        )
        db.add(existing_subnet)
        await db.flush()
        summary.subnets_created += 1
    return existing_subnet


# ── Apply: addresses ──────────────────────────────────────────────────


async def _apply_addresses(
    db: AsyncSession,
    instance: NetbirdInstance,
    desired: list[_DesiredAddress],
    summary: ReconcileSummary,
) -> None:
    subnet_rows = (
        (await db.execute(select(Subnet).where(Subnet.space_id == instance.ipam_space_id)))
        .scalars()
        .all()
    )
    subnets = list(subnet_rows)
    space_subnet_ids = {s.id for s in subnets}

    desired_map: dict[str, _DesiredAddress] = {}
    for d in desired:
        if d.address in desired_map:
            continue
        desired_map[d.address] = d

    # Claim pre-existing operator rows at desired addresses.
    desired_addrs = list(desired_map.keys())
    claimed_dirty: set[Any] = set()
    if desired_addrs:
        # #2577 — adoption candidates come from this target's own space
        # only. The same address in another space is a different host.
        existing = await addresses_in_space(db, instance.ipam_space_id, desired_addrs)
        for row in existing:
            if row.netbird_instance_id == instance.id:
                claimed_dirty |= await claim_address(
                    db, row, "netbird_instance_id", instance.id, desired_map, summary.warnings
                )
                continue
            if row.netbird_instance_id is not None:
                summary.warnings.append(
                    f"address {row.address} owned by another NetBird instance; not claiming"
                )
                continue
            if owned_by_other_integration(row, "netbird_instance_id"):
                summary.warnings.append(
                    f"address {row.address} owned by another integration; not claiming"
                )
                continue
            claimed_dirty |= await claim_address(
                db, row, "netbird_instance_id", instance.id, desired_map, summary.warnings
            )
        await db.flush()

    # #2577 — the rows we may update, move and absence-delete: ours AND in
    # our space. One carrying our FK in another space is released first (#2577).
    current = {
        str(a.address): a
        for a in await owned_addresses_in_space(
            db,
            "netbird_instance_id",
            instance.id,
            instance.ipam_space_id,
            summary=summary,
        )
    }

    dirty_subnets: set[Any] = {
        s.id for s in subnets if s.netbird_instance_id == instance.id
    } | claimed_dirty

    vanished = [row for addr, row in current.items() if addr not in desired_map]
    dirty_subnets.update(row.subnet_id for row in vanished)
    gone = await release_vanished(db, vanished, "netbird_instance_id", summary)
    summary.addresses_deleted += len(gone)
    # #3200 — one retraction for the whole sweep, before the deletes flush.
    await retract_address_dns(db, [r.id for r in gone])
    for row in gone:
        await db.delete(row)

    for addr, d in desired_map.items():
        # #2790: the instance's own subnet first, then the longest prefix,
        # with a fixed tie-break (never the order the rows came back in);
        # an operator-edited row stays in its subnet.
        subnet = subnet_for_address(
            subnets, d.address, "netbird_instance_id", instance.id, held=current.get(addr)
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
                # Another integration's row (or another NetBird instance's) may
                # already sit at the target (subnet, address); moving onto
                # it would hit ``uq_ip_address_subnet_address`` and roll
                # back the whole sync. Leave our row where it is.
                if await address_taken(db, subnet.id, d.address, exclude_id=row.id):
                    summary.warnings.append(
                        f"address {addr}: subnet {subnet.network} already has a row "
                        f"for it; not moving"
                    )
                    continue
                dirty_subnets.add(row.subnet_id)
                row.subnet_id = subnet.id
                changed = True
            if row.user_modified_at is None:
                if row.status != _STATUS:
                    row.status = _STATUS
                    changed = True
                if (row.hostname or "") != d.hostname:
                    row.hostname = d.hostname
                    changed = True
                if (row.description or "") != d.description:
                    row.description = d.description
                    changed = True
                # Peer metadata (last_seen / version / groups) refreshes
                # alongside the other soft fields on non-locked rows so it
                # stays current.
                wanted = merged_custom_fields(row, d.custom_fields, "netbird_instance_id")
                if (row.custom_fields or {}) != wanted:
                    row.custom_fields = wanted
                    changed = True
            if changed:
                dirty_subnets.add(subnet.id)
                summary.addresses_updated += 1
        else:
            # The claim pass above took every row we may claim; one
            # still at this (subnet, address) has another owner
            # (warned there). Inserting next to it would hit
            # ``uq_ip_address_subnet_address``.
            if await address_taken(db, subnet.id, d.address):
                continue
            db.add(
                IPAddress(
                    subnet_id=subnet.id,
                    address=d.address,
                    status=_STATUS,
                    hostname=d.hostname,
                    description=d.description,
                    custom_fields=d.custom_fields,
                    netbird_instance_id=instance.id,
                )
            )
            dirty_subnets.add(subnet.id)
            summary.addresses_created += 1

    if dirty_subnets:
        await db.flush()
        for subnet_id in dirty_subnets:
            await _recompute_subnet_utilization(db, subnet_id)


# ── Phase 2: synthetic DNS zone + records ────────────────────────────


_SYNTHESISED_RECORD_TTL = 300


def _peer_records(
    instance: NetbirdInstance,
    peers: list[_NetbirdPeer],
    zone_name: str,
) -> list[tuple[str, str, str]]:
    """Desired (label, "A", value) tuples — one A record per peer IP.

    Label is the peer's short name (its FQDN minus the zone suffix).
    Peers with no FQDN, or whose FQDN doesn't end in our zone, are
    skipped. Expired peers are filtered the same way the IPAM mirror
    filters them so the two surfaces stay consistent.
    """
    suffix = "." + zone_name
    out: list[tuple[str, str, str]] = []
    for p in peers:
        if _is_expired(instance, p):
            continue
        name = (p.dns_label or "").strip().rstrip(".")
        if not name or not name.endswith(suffix):
            continue
        label = name[: -len(suffix)] or "@"
        if not p.ip:
            continue
        try:
            addr = ipaddress.ip_address(p.ip)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            out.append((label, "A", str(addr)))
    return out


async def _apply_synthetic_dns(
    db: AsyncSession,
    instance: NetbirdInstance,
    peers: list[_NetbirdPeer],
    summary: ReconcileSummary,
) -> None:
    """Materialise the mesh DNS domain zone + per-peer A records.

    Skips silently when the instance has no ``dns_group_id`` bound
    (Phase 2 is opt-in) or when no peer carries a usable FQDN. Refuses
    to claim a pre-existing operator-managed zone of the same name in
    the bound group — surfaced as a warning.
    """
    if instance.dns_group_id is None:
        summary.dns_skipped = True
        return
    if not summary.dns_domain:
        # No machine has a name: the names of the last sync go (#7395).
        summary.dns_records_deleted += await remove_mirror_names(
            db, own_fk="netbird_instance_id", target_id=instance.id, group_id=instance.dns_group_id
        )
        summary.dns_skipped = True
        return
    # #7395 — a zone of a domain the source has left is handed to the operator.
    await release_unbound_mirror_zones(
        db,
        own_fk="netbird_instance_id",
        target_id=instance.id,
        bound_group_id=instance.dns_group_id,
        domain=summary.dns_domain,
        host_names=[p.dns_label or "" for p in peers],
    )

    zone_name = summary.dns_domain.rstrip(".") + "."

    res = await db.execute(
        select(DNSZone).where(
            DNSZone.group_id == instance.dns_group_id,
            DNSZone.name == zone_name,
        )
    )
    zone = res.scalar_one_or_none()
    if zone is not None and zone.netbird_instance_id is None:
        summary.warnings.append(
            f"DNS zone {zone_name!r} already exists in the bound group and is "
            f"operator-managed; not synthesising. Delete it or rename to "
            f"unblock the NetBird Phase 2 surface."
        )
        summary.dns_skipped = True
        return
    if zone is not None and zone.netbird_instance_id != instance.id:
        summary.warnings.append(
            f"DNS zone {zone_name!r} owned by another NetBird instance; not synthesising."
        )
        summary.dns_skipped = True
        return

    if zone is None:
        zone = DNSZone(
            group_id=instance.dns_group_id,
            name=zone_name,
            zone_type="primary",
            kind="forward",
            ttl=_SYNTHESISED_RECORD_TTL,
            primary_ns=zone_name,
            admin_email=f"hostmaster.{zone_name}",
            is_auto_generated=True,
            netbird_instance_id=instance.id,
        )
        db.add(zone)
        await db.flush()
        # A server without an agent has to be given the zone before its records.
        await provision_zone_at_agentless_servers(db, zone)
        summary.dns_zones_created += 1

    desired = _peer_records(instance, peers, summary.dns_domain)
    desired_keys: set[tuple[str, str, str]] = set(desired)

    rec_res = await db.execute(
        select(DNSRecord).where(
            DNSRecord.zone_id == zone.id,
            DNSRecord.netbird_instance_id == instance.id,
        )
    )
    current_by_key: dict[tuple[str, str, str], DNSRecord] = {}
    for r in rec_res.scalars().all():
        current_by_key.setdefault((r.name, r.record_type, r.value), r)

    changes = MirrorRecordChanges()
    for key, row in current_by_key.items():
        if key in desired_keys:
            continue
        changes.delete(row)
        await db.delete(row)
        summary.dns_records_deleted += 1

    for key in desired_keys - current_by_key.keys():
        label, rtype, value = key
        # #1561: never insert beside a non-owned record at the same
        # name — skip + warn instead.
        conflict = await find_record_insert_conflict(
            db,
            zone.id,
            name=label,
            record_type=rtype,
            own_fk="netbird_instance_id",
            own_id=instance.id,
        )
        if conflict is not None:
            summary.warnings.append(
                f"DNS record {label} ({rtype}) in zone {zone_name!r} conflicts with "
                f"existing {conflict.record_type} record at the same name, not owned "
                f"by this instance; skipping insert"
            )
            continue
        fqdn = zone_name.rstrip(".") if label == "@" else f"{label}.{zone_name.rstrip('.')}"
        new_row = DNSRecord(
            zone_id=zone.id,
            name=label,
            fqdn=fqdn,
            record_type=rtype,
            value=value,
            ttl=_SYNTHESISED_RECORD_TTL,
            auto_generated=True,
            netbird_instance_id=instance.id,
        )
        db.add(new_row)
        changes.creates.append(new_row)
        summary.dns_records_created += 1

    await queue_mirror_record_changes(db, changes)


# ── Entry point ───────────────────────────────────────────────────────


async def reconcile_instance(db: AsyncSession, instance: NetbirdInstance) -> ReconcileSummary:
    summary = ReconcileSummary(ok=False)
    # #7395 — zones left behind by an unbind or a rebind. Needs nothing from the
    # source, so it comes first, and commits before the fetch.
    if await release_unbound_mirror_zones(
        db,
        own_fk="netbird_instance_id",
        target_id=instance.id,
        bound_group_id=instance.dns_group_id,
    ):
        await db.commit()
    # #2577 — a target whose IP space is in Trash syncs nothing: it would
    # rebuild its rows as live rows inside the trashed space.
    if await refuse_sync_into_trashed_space(db, instance, summary):
        return summary

    api_key = ""
    if instance.api_key_encrypted:
        try:
            api_key = decrypt_str(instance.api_key_encrypted)
        except ValueError as exc:
            summary.error = f"api-key decrypt failed: {exc}"
            instance.last_sync_error = summary.error
            instance.last_synced_at = datetime.now(UTC)
            await db.commit()
            return summary
    if not api_key:
        summary.error = "no API key configured"
        instance.last_sync_error = summary.error
        instance.last_synced_at = datetime.now(UTC)
        await db.commit()
        return summary

    try:
        async with NetbirdClient(
            api_key=api_key, api_url=instance.api_url, verify=instance.verify_tls
        ) as client:
            peers = await client.list_peers()
    except NetbirdClientError as exc:
        summary.error = str(exc)
        instance.last_sync_error = summary.error
        instance.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "netbird_reconcile_fetch_failed", instance=str(instance.id), error=summary.error
        )
        return summary

    summary.peer_count = len(peers)
    summary.dns_domain = derive_netbird_domain(peers)

    await _ensure_block_and_subnet(db, instance, instance.network_cidr, "peers", summary)

    desired = _compute_desired(instance, peers, summary)
    await _apply_addresses(db, instance, desired, summary)

    # Phase 2 — synthesise the mesh DNS surface in the bound group.
    # Skipped when no group is bound; an operator-managed same-name zone
    # is left alone (warning surfaced via summary.warnings).
    # The group as it is now: it may have been changed during the fetch (#7395).
    await db.refresh(instance, ["dns_group_id"])
    await _apply_synthetic_dns(db, instance, peers, summary)

    instance.last_synced_at = datetime.now(UTC)
    instance.last_sync_error = None
    instance.dns_domain = summary.dns_domain
    instance.peer_count = summary.peer_count

    db.add(
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action="netbird.reconcile",
            resource_type="netbird_instance",
            resource_id=str(instance.id),
            resource_display=instance.name,
            new_value={
                # #2577 — what the sync released outside the target's IP space.
                "released": summary.released.as_dict(),
                "blocks_created": summary.blocks_created,
                "subnets_created": summary.subnets_created,
                "subnets_matched": summary.subnets_matched,
                "addresses": {
                    "created": summary.addresses_created,
                    "updated": summary.addresses_updated,
                    "deleted": summary.addresses_deleted,
                    "skipped_expired": summary.skipped_expired,
                    "skipped_no_subnet": summary.skipped_no_subnet,
                },
                "dns": {
                    "zones_created": summary.dns_zones_created,
                    "records_created": summary.dns_records_created,
                    "records_updated": summary.dns_records_updated,
                    "records_deleted": summary.dns_records_deleted,
                    "skipped": summary.dns_skipped,
                },
            },
        )
    )
    await db.commit()
    summary.ok = True
    logger.info(
        "netbird_reconcile_ok",
        **summary.released.log_fields(),
        instance=str(instance.id),
        dns_domain=summary.dns_domain,
        peers=summary.peer_count,
        blocks_created=summary.blocks_created,
        subnets_created=summary.subnets_created,
        subnets_matched=summary.subnets_matched,
        addresses_created=summary.addresses_created,
        addresses_updated=summary.addresses_updated,
        addresses_deleted=summary.addresses_deleted,
        dns_zones_created=summary.dns_zones_created,
        dns_records_created=summary.dns_records_created,
        dns_records_deleted=summary.dns_records_deleted,
    )
    return summary


__all__ = ["ReconcileSummary", "reconcile_instance"]
