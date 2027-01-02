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

import uuid
from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, case, cast, exists, func, literal, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSView, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.ipam.probe_policy import effective_do_not_probe_clause
from app.services.ipam.stale_ips import STALE_CANDIDATE_STATUSES, STALE_IP_DEFAULT_DAYS

REASONS: tuple[str, ...] = ("no_subnet", "unallocated", "decommissioned", "dead")

# Rank of an IPAM row's verdict; the lowest rank among an address's rows is
# the reported one (the most decisive reason), and a row with no rank is healthy.
_RANK_NAME = {0: "decommissioned", 1: "unallocated", 2: "dead"}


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

    Classified entirely in SQL: the records, the IPAM rows holding each
    address and the subnet containment test run as one statement, the per-reason
    ``counts`` are one ``GROUP BY`` over it and the page is ``LIMIT/OFFSET``, so
    memory is bounded by ``page_size`` whatever the estate size.

    ``zone_ids`` limits the scan to those zones (a zone-bound token); ``None``
    applies no limit. ``include_ipam_detail=False`` blanks the IPAM evidence
    (row / subnet ids, subnet, status, dates) for a caller who may not read
    IPAM; the reason stays. ``counts`` tallies every flagged record per reason
    before ``reason`` and paging narrow the list.
    """
    now = datetime.now(UTC)
    today = now.date()
    stale_cutoff = now - timedelta(days=stale_days)

    # The record's value as an inet host address, or NULL when it is not one
    # (``pg_input_is_valid`` keeps a malformed value from failing the cast).
    value_ip = case(
        (
            func.pg_input_is_valid(DNSRecord.value, "inet"),
            cast(func.host(cast(DNSRecord.value, INET)), INET),
        ),
        else_=None,
    )
    cand_stmt = (
        select(
            DNSRecord.id.label("id"),
            DNSRecord.name.label("name"),
            DNSRecord.fqdn.label("fqdn"),
            DNSRecord.record_type.label("record_type"),
            DNSRecord.value.label("value"),
            DNSRecord.view_id.label("view_id"),
            DNSZone.id.label("zone_id"),
            DNSZone.name.label("zone_name"),
            DNSZone.group_id.label("group_id"),
            value_ip.label("ip"),
        )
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
        cand_stmt = cand_stmt.where(DNSZone.group_id == group_id)
    if zone_id is not None:
        cand_stmt = cand_stmt.where(DNSRecord.zone_id == zone_id)
    if zone_ids is not None:
        cand_stmt = cand_stmt.where(DNSRecord.zone_id.in_(list(zone_ids)))
    cand = cand_stmt.cte("cand")
    cand_ip = cand.c.ip

    # One verdict per IPAM row (live subnets only); NULL rank = healthy.
    # A DHCP-lease mirror comes and goes with the server (the stale-IP report
    # leaves it out too), and discovery never probes a do_not_probe subnet
    # (#722), so "never seen" there says nothing about the host.
    seen_evidence = or_(
        and_(IPAddress.last_seen_at.is_not(None), IPAddress.last_seen_at < stale_cutoff),
        and_(
            IPAddress.last_seen_at.is_(None),
            literal(include_never_seen),
            ~effective_do_not_probe_clause(),
        ),
    )
    rank = case(
        (
            or_(
                IPAddress.status == "deprecated",
                and_(IPAddress.decom_date.is_not(None), IPAddress.decom_date <= today),
            ),
            0,
        ),
        (IPAddress.status == "available", 1),
        (
            and_(
                IPAddress.status.in_(sorted(STALE_CANDIDATE_STATUSES)),
                IPAddress.auto_from_lease.is_(False),
                seen_evidence,
            ),
            2,
        ),
        else_=None,
    )
    rows = (
        select(
            IPAddress.address.label("address"),
            IPAddress.id.label("ip_id"),
            IPAddress.status.label("status"),
            IPAddress.decom_date.label("decom_date"),
            IPAddress.last_seen_at.label("last_seen_at"),
            Subnet.id.label("subnet_id"),
            Subnet.network.label("subnet"),
            rank.label("rank"),
            func.bool_or(rank.is_(None)).over(partition_by=IPAddress.address).label("healthy"),
        )
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .where(Subnet.deleted_at.is_(None), IPAddress.address.in_(select(cand_ip)))
        .cte("rows")
    )
    # The most decisive row per address (a healthy address is excluded below).
    ev = (
        select(rows)
        .distinct(rows.c.address)
        .order_by(rows.c.address, rows.c.rank.asc().nulls_last())
        .cte("ev")
    )

    # No IPAM row: is any live subnet around the address? One indexed equality
    # per distinct prefix length, not a scan of every subnet per record.
    prefixes = (
        select(func.family(Subnet.network).label("fam"), func.masklen(Subnet.network).label("pl"))
        .where(Subnet.deleted_at.is_(None))
        .distinct()
        .subquery("prefixes")
    )
    covered = exists(
        select(1)
        .select_from(prefixes)
        .join(
            Subnet,
            and_(
                Subnet.deleted_at.is_(None),
                Subnet.network
                == case(
                    (
                        prefixes.c.fam == func.family(cand_ip),
                        func.network(func.set_masklen(cand_ip, prefixes.c.pl)),
                    ),
                    else_=None,
                ),
            ),
        )
    )

    reason_expr = case(
        (cand_ip.is_(None), None),
        (ev.c.address.is_(None), case((covered, "unallocated"), else_="no_subnet")),
        (ev.c.healthy.is_(True), None),
        (ev.c.rank == 0, "decommissioned"),
        (ev.c.rank == 1, "unallocated"),
        else_="dead",
    )
    flagged = (
        select(
            cand,
            ev.c.ip_id,
            ev.c.status,
            ev.c.decom_date,
            ev.c.last_seen_at,
            ev.c.subnet_id,
            ev.c.subnet,
            reason_expr.label("reason"),
        )
        .select_from(cand.outerjoin(ev, ev.c.address == cand_ip))
        .cte("flagged")
    )

    # ``include_deleted``: a trashed block or space still carries its
    # do-not-probe flag (#722). Every other soft-deletable table read above
    # filters ``deleted_at`` explicitly.
    counts = {r: 0 for r in REASONS}
    for name, n in (
        await db.execute(
            select(flagged.c.reason, func.count())
            .where(flagged.c.reason.is_not(None))
            .group_by(flagged.c.reason)
            .execution_options(include_deleted=True)
        )
    ).all():
        counts[name] = n

    page_stmt = (
        select(flagged)
        .where(flagged.c.reason.is_not(None))
        .order_by(flagged.c.fqdn, flagged.c.record_type, flagged.c.id)
        .limit(page_size)
        .offset((page - 1) * page_size)
        .execution_options(include_deleted=True)
    )
    if reason is not None:
        page_stmt = page_stmt.where(flagged.c.reason == reason)
    page_rows = (await db.execute(page_stmt)).mappings().all()

    view_ids = {r["view_id"] for r in page_rows if r["view_id"] is not None}
    view_names: dict[uuid.UUID, str] = {}
    if view_ids:
        view_names = {
            v.id: v.name
            for v in (await db.execute(select(DNSView).where(DNSView.id.in_(view_ids))))
            .scalars()
            .all()
        }

    items: list[dict[str, Any]] = []
    for r in page_rows:
        detail = include_ipam_detail and r["ip_id"] is not None
        last_seen = r["last_seen_at"] if detail else None
        decom = r["decom_date"] if detail else None
        items.append(
            {
                "record_id": str(r["id"]),
                "group_id": str(r["group_id"]),
                "zone_id": str(r["zone_id"]),
                "zone_name": r["zone_name"],
                "view_id": str(r["view_id"]) if r["view_id"] else None,
                "view_name": view_names.get(r["view_id"]) if r["view_id"] else None,
                "name": r["name"],
                "fqdn": r["fqdn"],
                "record_type": r["record_type"],
                "value": r["value"],
                "reason": r["reason"],
                "ip_address_id": str(r["ip_id"]) if detail else None,
                "subnet_id": str(r["subnet_id"]) if detail else None,
                "subnet": str(r["subnet"]) if detail else None,
                "ip_status": r["status"] if detail else None,
                "decom_date": decom.isoformat() if decom else None,
                "last_seen_at": last_seen.isoformat() if last_seen else None,
                "days_stale": max(0, (now - last_seen).days) if last_seen else None,
            }
        )
    return {
        "generated_at": now.isoformat(),
        "stale_days": stale_days,
        "include_never_seen": include_never_seen,
        "counts": counts,
        "total": counts[reason] if reason is not None else sum(counts.values()),
        "page": page,
        "page_size": page_size,
        "items": items,
    }
