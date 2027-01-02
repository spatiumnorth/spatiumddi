"""Per-tenant Tailscale reconciler.

For one ``TailscaleTenant`` row:

  1. Fetch devices from the Tailscale REST API.
  2. Auto-create the CGNAT IPv4 + IPv6 ULA blocks under the bound
     space if they don't already exist (FK-stamped to this tenant).
  3. Auto-create one subnet per block (the whole CGNAT slice as a
     single subnet — the tailnet is a flat overlay, not subdivided
     LAN segments).
  4. Compute desired IP rows from each device's ``addresses[]``.
     Skip devices whose ``expires`` has passed when the tenant has
     ``skip_expired=True``.
  5. Apply diff: claim pre-existing operator rows, write new rows,
     update changed soft fields (gated by ``user_modified_at``
     lock), un-claim or delete rows that disappeared upstream.
  6. Persist ``last_synced_at`` / ``last_sync_error`` /
     ``tailnet_domain`` / ``device_count``.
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
from app.models.tailscale import TailscaleTenant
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
from app.services.tailscale.client import (
    TailscaleClient,
    TailscaleClientError,
    _TailscaleDevice,
    derive_tailnet_domain,
)

logger = structlog.get_logger(__name__)

_BIGINT_MAX = 2**63 - 1


# ── Desired-state dataclasses ────────────────────────────────────────


@dataclass(frozen=True)
class _DesiredAddress:
    address: str  # IPv4 or IPv6
    hostname: str  # FQDN (`<host>.<tailnet>.ts.net`)
    description: str
    custom_fields: dict[str, Any]

    def __post_init__(self) -> None:
        normalize_desired_hostname(self)


@dataclass
class ReconcileSummary:
    ok: bool
    error: str | None = None
    tailnet_domain: str | None = None
    device_count: int = 0
    blocks_created: int = 0
    subnets_created: int = 0
    # #2790: an un-owned subnet reused at the tenant's CIDR instead of twinned.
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
    if net.prefixlen >= 31:
        return net.num_addresses
    # Tailnet CGNAT block is a routed overlay — no broadcast, every
    # host in the block is usable. Same logic as Kubernetes pod CIDR.
    return net.num_addresses


def _expires_in_past(iso: str | None) -> bool:
    """True when ``iso`` is non-empty and earlier than now (UTC).

    Tailscale uses ISO 8601 with a trailing ``Z``; the ``0001-01-01``
    sentinel means "never expires" and is in the past, so we
    explicitly guard for that and treat it as not-expired.
    """
    if not iso:
        return False
    try:
        # ``fromisoformat`` accepts ``Z`` only on Python 3.11+, which
        # is what we ship. Strip it just in case.
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return False
    if dt.year <= 1:
        # 0001-01-01T00:00:00Z is Tailscale's "never" sentinel.
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt < datetime.now(UTC)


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


# ── Desired state computation ────────────────────────────────────────


def _compute_desired(
    tenant: TailscaleTenant,
    devices: list[_TailscaleDevice],
    summary: ReconcileSummary,
) -> list[_DesiredAddress]:
    """One ``_DesiredAddress`` per (device, address) tuple.

    Description carries OS + client version + user (the bits an
    operator scanning IPAM wants to see at a glance). Custom fields
    carry the rest — tags, expires, last_seen, routes, etc.
    """
    out: list[_DesiredAddress] = []
    for d in devices:
        # ``expires`` is stamped on every Tailscale device but it's
        # only enforced when ``keyExpiryDisabled`` is false. When
        # the operator has turned key expiry off (a common pattern
        # for long-lived servers / appliances), the timestamp may
        # still sit in the past — the device is operationally fine
        # and must not be filtered out.
        if tenant.skip_expired and not d.key_expiry_disabled and _expires_in_past(d.expires):
            summary.skipped_expired += 1
            continue
        if not d.addresses:
            continue
        os_label = d.os or "unknown"
        version_label = d.client_version or "unknown"
        user_label = d.user or "unknown"
        desc_bits = [f"{os_label} {version_label}".strip()]
        if user_label != "unknown":
            desc_bits.append(f"— {user_label}")
        description = " ".join(desc_bits).strip()
        cf: dict[str, Any] = {
            "tailscale_id": d.id,
            "tailscale_node_id": d.node_id,
            # #1557: the device name is an FQDN — keep it here, NOT in
            # ``hostname`` (IPAM publishing appends the zone to hostname,
            # which doubled the suffix: host.tailnet.ts.net.<zone>).
            "fqdn": d.name,
            "os": d.os,
            "client_version": d.client_version,
            "user": d.user,
            "tags": list(d.tags),
            "authorized": d.authorized,
            "last_seen": d.last_seen,
            "expires": d.expires,
            "key_expiry_disabled": d.key_expiry_disabled,
            "update_available": d.update_available,
            "advertised_routes": list(d.advertised_routes),
            "enabled_routes": list(d.enabled_routes),
        }
        # Drop nulls / empties so the JSON column stays compact in
        # the UI (operators looking at the IPAM row don't need to
        # squint past empty arrays).
        cf = {k: v for k, v in cf.items() if v not in (None, "", [], False)}
        for ip in d.addresses:
            out.append(
                _DesiredAddress(
                    address=ip,
                    # Host label only (#1557) — the short hostname the
                    # client reports, else the FQDN's first label.
                    hostname=d.hostname or d.name.split(".")[0],
                    description=description,
                    custom_fields=cf,
                )
            )
    return out


# ── Apply: blocks + subnets ──────────────────────────────────────────


async def _ensure_block_and_subnet(
    db: AsyncSession,
    tenant: TailscaleTenant,
    cidr: str,
    label: str,
    summary: ReconcileSummary,
) -> Subnet | None:
    """Ensure a tenant-owned block + subnet exist for ``cidr``, unless an
    un-owned subnet already sits there (#2790), which is reused instead.

    Returns the subnet row, or ``None`` if the CIDR is unparseable
    (operator typo on the tenant config). Idempotent — safe to call
    on every reconcile pass.
    """
    net = _parse_net(cidr)
    if net is None:
        summary.warnings.append(f"unparseable CIDR on tenant: {cidr!r}")
        return None
    cidr_norm = str(net)
    if not await networks_to_mirror(
        db,
        "tailscale_tenant_id",
        tenant.id,
        tenant.ipam_space_id,
        [cidr_norm],
        str,
        summary.warnings,
    ):
        return None

    # #2577 — the overlay subnet in the tenant's own space only; one it owns
    # in another space (its old space, after a space change) is released.
    existing_subnet = next(
        (
            s
            for s in await owned_subnets_in_space(
                db,
                "tailscale_tenant_id",
                tenant.id,
                tenant.ipam_space_id,
                summary=summary,
            )
            if str(s.network) == cidr_norm
        ),
        None,
    )
    if existing_subnet is None:
        # #2790: an un-owned subnet at exactly this CIDR, one a tenant delete
        # kept for its operator content (#2287) or one an operator made, is
        # reused as it stands, with no block or subnet put beside it, as the
        # Docker reconciler does (#2601). The address pass mirrors into it.
        kept = (await unowned_subnets_at(db, tenant.ipam_space_id, [cidr_norm])).get(cidr_norm)
        if kept is not None:
            summary.subnets_matched += 1
            return kept

    existing_block = (
        await db.execute(
            select(IPBlock).where(
                IPBlock.tailscale_tenant_id == tenant.id,
                IPBlock.space_id == tenant.ipam_space_id,
                IPBlock.network == cidr_norm,
            )
        )
    ).scalar_one_or_none()
    if existing_block is None:
        existing_block = IPBlock(
            space_id=tenant.ipam_space_id,
            network=cidr_norm,
            name=f"{tenant.name} {cidr_norm}",
            description=f"Auto-created for Tailscale tenant {tenant.name} ({label})",
            tailscale_tenant_id=tenant.id,
        )
        db.add(existing_block)
        await db.flush()
        summary.blocks_created += 1

    if existing_subnet is None:
        existing_subnet = Subnet(
            space_id=tenant.ipam_space_id,
            block_id=existing_block.id,
            network=cidr_norm,
            name=f"tailscale:{label}",
            description=f"Tailscale {label} for tenant {tenant.name}",
            tailscale_tenant_id=tenant.id,
            total_ips=_lan_total_ips(net),
        )
        db.add(existing_subnet)
        await db.flush()
        summary.subnets_created += 1
    return existing_subnet


# ── Apply: addresses ──────────────────────────────────────────────────


async def _apply_addresses(
    db: AsyncSession,
    tenant: TailscaleTenant,
    desired: list[_DesiredAddress],
    summary: ReconcileSummary,
) -> None:
    subnet_rows = (
        (await db.execute(select(Subnet).where(Subnet.space_id == tenant.ipam_space_id)))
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
        existing = await addresses_in_space(db, tenant.ipam_space_id, desired_addrs)
        for row in existing:
            if row.tailscale_tenant_id == tenant.id:
                claimed_dirty |= await claim_address(
                    db, row, "tailscale_tenant_id", tenant.id, desired_map, summary.warnings
                )
                continue
            if row.tailscale_tenant_id is not None:
                summary.warnings.append(
                    f"address {row.address} owned by another Tailscale tenant; not claiming"
                )
                continue
            if owned_by_other_integration(row, "tailscale_tenant_id"):
                summary.warnings.append(
                    f"address {row.address} owned by another integration; not claiming"
                )
                continue
            claimed_dirty |= await claim_address(
                db, row, "tailscale_tenant_id", tenant.id, desired_map, summary.warnings
            )
        await db.flush()

    # #2577 — the rows we may update, move and absence-delete: ours AND in
    # our space. One carrying our FK in another space is released first (#2577).
    current = {
        str(a.address): a
        for a in await owned_addresses_in_space(
            db, "tailscale_tenant_id", tenant.id, tenant.ipam_space_id, summary=summary
        )
    }

    dirty_subnets: set[Any] = {
        s.id for s in subnets if s.tailscale_tenant_id == tenant.id
    } | claimed_dirty

    vanished = [row for addr, row in current.items() if addr not in desired_map]
    dirty_subnets.update(row.subnet_id for row in vanished)
    gone = await release_vanished(db, vanished, "tailscale_tenant_id", summary)
    summary.addresses_deleted += len(gone)
    # #3200 — one retraction for the whole sweep, before the deletes flush.
    await retract_address_dns(db, [r.id for r in gone])
    for row in gone:
        await db.delete(row)

    for addr, d in desired_map.items():
        # #2790: the tenant's own subnet first, then the longest prefix,
        # with a fixed tie-break (never the order the rows came back in);
        # an operator-edited row stays in its subnet.
        subnet = subnet_for_address(
            subnets, d.address, "tailscale_tenant_id", tenant.id, held=current.get(addr)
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
                # Another integration's row (or another Tailscale tenant's) may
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
                if row.status != "tailscale-node":
                    row.status = "tailscale-node"
                    changed = True
                if (row.hostname or "") != d.hostname:
                    row.hostname = d.hostname
                    changed = True
                if (row.description or "") != d.description:
                    row.description = d.description
                    changed = True
                # Custom fields are reconciler-owned — operator
                # edits to soft fields don't lock these, since the
                # tailnet metadata (last_seen, version, tags) is
                # most useful when fresh.
                wanted = merged_custom_fields(row, d.custom_fields, "tailscale_tenant_id")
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
                    status="tailscale-node",
                    hostname=d.hostname,
                    description=d.description,
                    custom_fields=d.custom_fields,
                    tailscale_tenant_id=tenant.id,
                )
            )
            dirty_subnets.add(subnet.id)
            summary.addresses_created += 1

    if dirty_subnets:
        await db.flush()
        for subnet_id in dirty_subnets:
            await _recompute_subnet_utilization(db, subnet_id)


# ── Phase 2: synthetic DNS zone + records ────────────────────────────


# TTL on synthesised records. Short by design — devices come and go,
# IP assignments shift after re-auth, etc. 300 s lets a stale record
# fall out of resolver caches within five minutes of the next sync.
_SYNTHESISED_RECORD_TTL = 300


def _device_records_for_tenant(
    devices: list[_TailscaleDevice],
    zone_name: str,
    tenant: TailscaleTenant,
) -> list[tuple[str, str, str]]:
    """Compute the desired (label, record_type, value) tuples.

    One A record per IPv4 address, one AAAA record per IPv6 address.
    The label is the device's short hostname (the leading part of
    its FQDN before the tailnet zone). Devices with no FQDN, or
    whose FQDN doesn't end in our zone, are skipped — Tailscale
    sometimes returns devices with truncated names while they're
    being onboarded.

    Devices with expired keys (and ``skip_expired=True``) are
    filtered out the same way the IPAM mirror handles them, so the
    DNS surface and the IPAM surface stay consistent.
    """
    suffix = "." + zone_name
    out: list[tuple[str, str, str]] = []
    for d in devices:
        if tenant.skip_expired and not d.key_expiry_disabled and _expires_in_past(d.expires):
            continue
        name = (d.name or "").strip().rstrip(".")
        if not name:
            continue
        if not name.endswith(suffix):
            # Belongs to a different tailnet (or the FQDN hasn't
            # converged yet) — skip rather than crash.
            continue
        label = name[: -len(suffix)] or "@"
        for ip in d.addresses:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if isinstance(addr, ipaddress.IPv4Address):
                out.append((label, "A", str(addr)))
            else:
                out.append((label, "AAAA", str(addr)))
    return out


async def _apply_synthetic_dns(
    db: AsyncSession,
    tenant: TailscaleTenant,
    devices: list[_TailscaleDevice],
    summary: ReconcileSummary,
) -> None:
    """Materialise ``<tailnet>.ts.net`` zone + per-device records.

    Skips silently when:

    * the tenant has no ``dns_group_id`` bound (operator opt-in;
      Phase 2 is on the form but not required);
    * we can't derive the tailnet domain from the device list (no
      device has a usable FQDN — empty tailnet, agent first-boot, etc).

    Refuses to claim a pre-existing operator-managed zone with the
    same name in the bound group: that would silently overwrite
    operator records every reconcile pass. The collision lands as a
    summary warning so the UI / audit log surface it.
    """
    if tenant.dns_group_id is None:
        summary.dns_skipped = True
        return
    if not summary.tailnet_domain:
        # No machine has a name: the names of the last sync go (#7395).
        summary.dns_records_deleted += await remove_mirror_names(
            db, own_fk="tailscale_tenant_id", target_id=tenant.id, group_id=tenant.dns_group_id
        )
        summary.dns_skipped = True
        return
    # #7395 — a zone of a domain the source has left is handed to the operator.
    await release_unbound_mirror_zones(
        db,
        own_fk="tailscale_tenant_id",
        target_id=tenant.id,
        bound_group_id=tenant.dns_group_id,
        domain=summary.tailnet_domain,
        host_names=[d.name or "" for d in devices],
    )

    # BIND9 zone names canonically end with a trailing dot. Other
    # subsystems in this repo round-trip both shapes; we follow the
    # template's convention so the zone renders cleanly in
    # ``named.conf``.
    zone_name = summary.tailnet_domain.rstrip(".") + "."

    # Look for an existing zone in this tenant's bound group.
    res = await db.execute(
        select(DNSZone).where(
            DNSZone.group_id == tenant.dns_group_id,
            DNSZone.name == zone_name,
        )
    )
    zone = res.scalar_one_or_none()
    if zone is not None and zone.tailscale_tenant_id is None:
        summary.warnings.append(
            f"DNS zone {zone_name!r} already exists in the bound group and is "
            f"operator-managed; not synthesising. Delete it or rename to "
            f"unblock the Tailscale Phase 2 surface."
        )
        summary.dns_skipped = True
        return
    if zone is not None and zone.tailscale_tenant_id != tenant.id:
        summary.warnings.append(
            f"DNS zone {zone_name!r} owned by another Tailscale tenant; " f"not synthesising."
        )
        summary.dns_skipped = True
        return

    if zone is None:
        zone = DNSZone(
            group_id=tenant.dns_group_id,
            name=zone_name,
            zone_type="primary",
            kind="forward",
            ttl=_SYNTHESISED_RECORD_TTL,
            primary_ns=zone_name,
            admin_email=f"hostmaster.{zone_name}",
            is_auto_generated=True,
            tailscale_tenant_id=tenant.id,
        )
        db.add(zone)
        await db.flush()
        # A server without an agent has to be given the zone before its records.
        await provision_zone_at_agentless_servers(db, zone)
        summary.dns_zones_created += 1

    # Compute desired records.
    desired = _device_records_for_tenant(devices, summary.tailnet_domain, tenant)
    desired_keys: set[tuple[str, str, str]] = set(desired)

    rec_res = await db.execute(
        select(DNSRecord).where(
            DNSRecord.zone_id == zone.id,
            DNSRecord.tailscale_tenant_id == tenant.id,
        )
    )
    current: list[DNSRecord] = list(rec_res.scalars().all())
    current_by_key: dict[tuple[str, str, str], DNSRecord] = {}
    for r in current:
        key = (r.name, r.record_type, r.value)
        # Multiple devices could in theory clash on (label, type, value)
        # — a duplicate IP claim across hosts. Keep the first; the
        # second won't show up in `desired_keys` and will be deleted.
        current_by_key.setdefault(key, r)

    changes = MirrorRecordChanges()
    # Delete records no longer in the desired set.
    for key, row in current_by_key.items():
        if key in desired_keys:
            continue
        changes.delete(row)
        await db.delete(row)
        summary.dns_records_deleted += 1

    # Insert records that are new. #1561: never insert beside a
    # non-owned record at the same name — skip + warn instead.
    for key in desired_keys - current_by_key.keys():
        label, rtype, value = key
        conflict = await find_record_insert_conflict(
            db,
            zone.id,
            name=label,
            record_type=rtype,
            own_fk="tailscale_tenant_id",
            own_id=tenant.id,
        )
        if conflict is not None:
            summary.warnings.append(
                f"DNS record {label} ({rtype}) in zone {zone_name!r} conflicts with "
                f"existing {conflict.record_type} record at the same name, not owned "
                f"by this tenant; skipping insert"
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
            tailscale_tenant_id=tenant.id,
        )
        db.add(new_row)
        changes.creates.append(new_row)
        summary.dns_records_created += 1

    await queue_mirror_record_changes(db, changes)


# ── Entry point ───────────────────────────────────────────────────────


async def reconcile_tenant(db: AsyncSession, tenant: TailscaleTenant) -> ReconcileSummary:
    summary = ReconcileSummary(ok=False)
    # #7395 — zones left behind by an unbind or a rebind. Needs nothing from the
    # source, so it comes first, and commits before the fetch.
    if await release_unbound_mirror_zones(
        db,
        own_fk="tailscale_tenant_id",
        target_id=tenant.id,
        bound_group_id=tenant.dns_group_id,
    ):
        await db.commit()
    # #2577 — a target whose IP space is in Trash syncs nothing: it would
    # rebuild its rows as live rows inside the trashed space.
    if await refuse_sync_into_trashed_space(db, tenant, summary):
        return summary

    api_key = ""
    if tenant.api_key_encrypted:
        try:
            api_key = decrypt_str(tenant.api_key_encrypted)
        except ValueError as exc:
            summary.error = f"api-key decrypt failed: {exc}"
            tenant.last_sync_error = summary.error
            tenant.last_synced_at = datetime.now(UTC)
            await db.commit()
            return summary
    if not api_key:
        summary.error = "no API key configured"
        tenant.last_sync_error = summary.error
        tenant.last_synced_at = datetime.now(UTC)
        await db.commit()
        return summary

    try:
        async with TailscaleClient(api_key=api_key, tailnet=tenant.tailnet) as client:
            devices = await client.list_devices()
    except TailscaleClientError as exc:
        summary.error = str(exc)
        tenant.last_sync_error = summary.error
        tenant.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "tailscale_reconcile_fetch_failed", tenant=str(tenant.id), error=summary.error
        )
        return summary

    summary.device_count = len(devices)
    summary.tailnet_domain = derive_tailnet_domain(devices)

    # Ensure the IPv4 CGNAT + IPv6 ULA blocks exist. We always
    # create both — even on an IPv4-only tailnet, the IPv6 block is
    # cheap and ready when devices come online with v6.
    await _ensure_block_and_subnet(db, tenant, tenant.cgnat_cidr, "ipv4", summary)
    await _ensure_block_and_subnet(db, tenant, tenant.ipv6_cidr, "ipv6", summary)

    desired = _compute_desired(tenant, devices, summary)
    await _apply_addresses(db, tenant, desired, summary)

    # Phase 2 — synthesise the tailnet's DNS surface in the bound
    # DNS group. Skipped silently when the operator hasn't bound a
    # group; an existing operator-managed zone with the same name
    # is left alone (warning surfaced via summary.warnings).
    # The group as it is now: it may have been changed during the fetch (#7395).
    await db.refresh(tenant, ["dns_group_id"])
    await _apply_synthetic_dns(db, tenant, devices, summary)

    tenant.last_synced_at = datetime.now(UTC)
    tenant.last_sync_error = None
    tenant.tailnet_domain = summary.tailnet_domain
    tenant.device_count = summary.device_count

    db.add(
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action="tailscale.reconcile",
            resource_type="tailscale_tenant",
            resource_id=str(tenant.id),
            resource_display=tenant.name,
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
        "tailscale_reconcile_ok",
        **summary.released.log_fields(),
        tenant=str(tenant.id),
        tailnet_domain=summary.tailnet_domain,
        devices=summary.device_count,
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


__all__ = ["ReconcileSummary", "reconcile_tenant"]
