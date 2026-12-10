"""Dangling-record report — A / AAAA records pointing at an IP nobody holds (#4723).

IPAM and DNS drift apart over time: a host is decommissioned and its IPAM row
freed or deprecated, but a forward record that arrived through an import, DDNS
or a direct zone edit keeps resolving to the address. This module reads the
IPAM side of each A / AAAA record's value and says which ones point at an
address that is:

* ``no_subnet``       — in no (live) subnet at all, so IPAM knows nothing of it;
* ``unallocated``     — in a subnet, but no IPAM row, or one marked ``available``;
* ``decommissioned``  — the row is ``deprecated``, or its ``decom_date`` (#46)
  has arrived;
* ``dead``            — the row is ``allocated`` but discovery (#23 / the
  stale-IP report #45) has not seen it for ``stale_days``.

A record is flagged only when **no** IPAM row holding that address is healthy
(the same address can live in two spaces / VRFs). The report is a read: the
cleanup is the existing per-zone ``records/bulk-delete``, which soft-deletes
(Trash), pushes the wire retraction and audits, so nothing here deletes.

Records mirrored from an integration or a DNS pool are left out: the next sync
or health pass would re-create them, so deleting one is never the fix.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Collection
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSView, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.ipam.stale_ips import STALE_CANDIDATE_STATUSES, STALE_IP_DEFAULT_DAYS

REASONS: tuple[str, ...] = ("no_subnet", "unallocated", "decommissioned", "dead")

# Worst first: when every row for an address is unhealthy, the most
# decisive reason is the one reported.
_REASON_RANK = {"decommissioned": 0, "unallocated": 1, "dead": 2}

# Address lookups go in chunks so one huge estate does not build one huge
# ``IN`` list.
_LOOKUP_CHUNK = 5000


def _row_reason(
    status: str,
    decom_date: date | None,
    last_seen_at: datetime | None,
    *,
    today: date,
    stale_cutoff: datetime,
    include_never_seen: bool,
    auto_from_lease: bool = False,
    do_not_probe: bool = False,
) -> str | None:
    """The reason one IPAM row makes a record dangling, or ``None`` if healthy."""
    if status == "deprecated" or (decom_date is not None and decom_date <= today):
        return "decommissioned"
    if status == "available":
        return "unallocated"
    # A DHCP-lease mirror comes and goes with the server (the stale-IP report
    # leaves it out too), and discovery never probes a do_not_probe subnet
    # (#722), so "never seen" there says nothing about the host.
    if status in STALE_CANDIDATE_STATUSES and not auto_from_lease:
        if last_seen_at is None:
            return "dead" if include_never_seen and not do_not_probe else None
        if last_seen_at < stale_cutoff:
            return "dead"
    return None


def _addr_key(raw: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_interface(str(raw)).ip
    except ValueError:
        return None


def _covered(addr: Any, networks: dict[tuple[int, int], set[int]]) -> bool:
    bits = addr.max_prefixlen
    for (version, plen), nets in networks.items():
        if version != addr.version:
            continue
        mask = ((1 << plen) - 1) << (bits - plen)
        if (int(addr) & mask) in nets:
            return True
    return False


async def build_dangling_record_report(
    db: AsyncSession,
    *,
    stale_days: int = STALE_IP_DEFAULT_DAYS,
    include_never_seen: bool = False,
    group_id: uuid.UUID | None = None,
    zone_id: uuid.UUID | None = None,
    reason: str | None = None,
    zone_ids: Collection[uuid.UUID] | None = None,
    include_ipam_detail: bool = True,
    page: int = 1,
    page_size: int = 100,
) -> dict[str, Any]:
    """Paginated report of A / AAAA records whose IP is unallocated or dead.

    ``zone_ids`` limits the scan to those zones (a zone-bound token); ``None``
    applies no limit. ``include_ipam_detail=False`` blanks the IPAM evidence
    (row / subnet ids, subnet, status, dates) for a caller who may not read
    IPAM; the reason stays. ``counts`` tallies every flagged record per reason
    before ``reason`` and paging narrow the list, so the filter chips can
    show what each would hold.
    """
    now = datetime.now(UTC)
    today = now.date()
    stale_cutoff = now - timedelta(days=stale_days)

    stmt = (
        select(DNSRecord, DNSZone)
        .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
        .where(
            DNSRecord.deleted_at.is_(None),
            DNSZone.deleted_at.is_(None),
            DNSRecord.record_type.in_(("A", "AAAA")),
            DNSRecord.tailscale_tenant_id.is_(None),
            DNSRecord.netbird_instance_id.is_(None),
            DNSRecord.pool_member_id.is_(None),
            DNSRecord.kubernetes_cluster_id.is_(None),
        )
    )
    if group_id is not None:
        stmt = stmt.where(DNSZone.group_id == group_id)
    if zone_id is not None:
        stmt = stmt.where(DNSRecord.zone_id == zone_id)
    if zone_ids is not None:
        stmt = stmt.where(DNSRecord.zone_id.in_(list(zone_ids)))
    stmt = stmt.order_by(DNSRecord.fqdn, DNSRecord.record_type, DNSRecord.id)
    candidates = [
        (rec, zone, key)
        for rec, zone in (await db.execute(stmt)).all()
        if (key := _addr_key(rec.value)) is not None
    ]

    # IPAM rows holding each distinct address (live subnets only).
    addresses = sorted({key for _, _, key in candidates}, key=lambda a: (a.version, int(a)))
    rows_by_addr: dict[Any, list[tuple[IPAddress, Subnet]]] = {}
    for i in range(0, len(addresses), _LOOKUP_CHUNK):
        chunk = [str(a) for a in addresses[i : i + _LOOKUP_CHUNK]]
        found = await db.execute(
            select(IPAddress, Subnet)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(Subnet.deleted_at.is_(None), IPAddress.address.in_(chunk))
        )
        for ip_row, subnet in found.all():
            addr = _addr_key(ip_row.address)
            if addr is not None:
                rows_by_addr.setdefault(addr, []).append((ip_row, subnet))

    # Addresses with no row: is any live subnet around them? Loaded once, and
    # only when at least one address needs it.
    uncovered = [a for a in addresses if a not in rows_by_addr]
    # Containment is a masked lookup per distinct prefix length, not a scan of
    # every subnet per address.
    networks: dict[tuple[int, int], set[int]] = {}
    if uncovered:
        for (cidr,) in (
            await db.execute(select(Subnet.network).where(Subnet.deleted_at.is_(None)))
        ).all():
            try:
                net = ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                continue  # an unparseable stored CIDR contains nothing
            networks.setdefault((net.version, net.prefixlen), set()).add(int(net.network_address))

    view_ids = {rec.view_id for rec, _, _ in candidates if rec.view_id is not None}
    view_names: dict[uuid.UUID, str] = {}
    if view_ids:
        view_names = {
            v.id: v.name
            for v in (await db.execute(select(DNSView).where(DNSView.id.in_(view_ids))))
            .scalars()
            .all()
        }

    flagged: list[dict[str, Any]] = []
    for rec, zone, addr in candidates:
        ip_rows = rows_by_addr.get(addr, [])
        found_reason: str | None
        picked: tuple[IPAddress, Subnet] | None = None
        if ip_rows:
            reasons = [
                _row_reason(
                    r.status,
                    r.decom_date,
                    r.last_seen_at,
                    today=today,
                    stale_cutoff=stale_cutoff,
                    include_never_seen=include_never_seen,
                    auto_from_lease=r.auto_from_lease,
                    do_not_probe=sn.do_not_probe,
                )
                for r, sn in ip_rows
            ]
            bad = [(x, r) for x, r in zip(reasons, ip_rows, strict=True) if x is not None]
            if len(bad) < len(ip_rows):
                continue  # one healthy row is enough
            bad.sort(key=lambda t: _REASON_RANK[t[0]])
            found_reason, picked = bad[0]
        elif _covered(addr, networks):
            found_reason = "unallocated"
        else:
            found_reason = "no_subnet"
        ip_row = picked[0] if picked else None
        if not include_ipam_detail:
            ip_row, picked = None, None
        flagged.append(
            {
                "record_id": str(rec.id),
                "group_id": str(zone.group_id),
                "zone_id": str(zone.id),
                "zone_name": zone.name,
                "view_id": str(rec.view_id) if rec.view_id else None,
                "view_name": view_names.get(rec.view_id) if rec.view_id else None,
                "name": rec.name,
                "fqdn": rec.fqdn,
                "record_type": rec.record_type,
                "value": rec.value,
                "reason": found_reason,
                "ip_address_id": str(ip_row.id) if ip_row else None,
                "subnet_id": str(picked[1].id) if picked else None,
                "subnet": str(picked[1].network) if picked else None,
                "ip_status": ip_row.status if ip_row else None,
                "decom_date": (
                    ip_row.decom_date.isoformat() if ip_row and ip_row.decom_date else None
                ),
                "last_seen_at": (
                    ip_row.last_seen_at.isoformat() if ip_row and ip_row.last_seen_at else None
                ),
                "days_stale": (
                    max(0, (now - ip_row.last_seen_at).days)
                    if ip_row and ip_row.last_seen_at
                    else None
                ),
            }
        )

    counts = {r: 0 for r in REASONS}
    for item in flagged:
        counts[item["reason"]] += 1
    if reason is not None:
        flagged = [i for i in flagged if i["reason"] == reason]
    start = (page - 1) * page_size
    return {
        "generated_at": now.isoformat(),
        "stale_days": stale_days,
        "include_never_seen": include_never_seen,
        "counts": counts,
        "total": len(flagged),
        "page": page,
        "page_size": page_size,
        "items": flagged[start : start + page_size],
    }
