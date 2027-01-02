"""Per-pool DHCP occupancy — live, driver-agnostic (issue #339).

Occupancy is computed from the mirrored ``DHCPLease`` rows rather than a
per-driver statistics call, so it works identically for Kea and Windows
DHCP (both pull active leases into ``dhcp_lease``) with no agent-protocol
change. A dynamic pool's *assigned* count is the number of distinct
addresses it serves (its range, less the scope's ``excluded`` / ``reserved``
ranges, #6198) that are unavailable to a dynamic
client: active-lease IPs **union** in-pool static reservations. Reservations
are counted even when the reserved device is currently offline (no active
lease) — the address is still withheld from the dynamic set, so counting
leases alone under-reports exhaustion (#631). The union (not a sum) keeps a
reserved-and-currently-online device from being double-counted. *Total* is
the count of served addresses.

This is the data source for both the ``find_dhcp_pool_occupancy`` MCP tool
and the ``dhcp_pool_exhaustion`` alert evaluator.
"""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, NamedTuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dhcp_pool_segments import WITHHELD_POOL_TYPES, served_segments
from app.models.dhcp import DHCPLease, DHCPPool, DHCPStaticAssignment

# Lease and reservation rows read between two turns of the event loop.
_LEASE_BATCH = 2000


class _PoolBounds(NamedTuple):
    id: uuid.UUID
    scope_id: uuid.UUID
    start_ip: Any
    end_ip: Any


@dataclass(frozen=True)
class PoolOccupancy:
    assigned: int
    total: int

    @property
    def free(self) -> int:
        return max(0, self.total - self.assigned)

    @property
    def percent(self) -> float:
        """Occupancy as a 0..100 float; 0.0 for a zero-size pool."""
        return (self.assigned / self.total * 100.0) if self.total > 0 else 0.0


def pool_total_addresses(start_ip: str, end_ip: str) -> int:
    """Inclusive address count of ``[start_ip, end_ip]``.

    Returns 0 if the range is malformed or inverted (start > end) or the two
    ends are different families, so a bad pool can't make occupancy blow up.
    """
    try:
        start = ipaddress.ip_address(str(start_ip))
        end = ipaddress.ip_address(str(end_ip))
    except ValueError:
        return 0
    if start.version != end.version:
        return 0
    n = int(end) - int(start) + 1
    return n if n > 0 else 0


async def compute_pool_occupancy(db: AsyncSession, pool: DHCPPool) -> PoolOccupancy:
    """Return live occupancy for one pool. See :func:`compute_pool_occupancy_batch`."""
    return (await compute_pool_occupancy_batch(db, [pool]))[pool.id]


async def compute_pool_occupancy_batch(
    db: AsyncSession, pools: Sequence[Any]
) -> dict[uuid.UUID, PoolOccupancy]:
    """Occupancy for many pools in a single lease query (no N+1).

    ``total`` is what the pool serves: the scope's ``excluded`` / ``reserved``
    ranges inside it are not leasable, so they count in neither number (#6198).
    ``assigned`` is the count of distinct served addresses that are unavailable
    to a dynamic client: active-lease IPs union in-pool static reservations
    (#631). Reservations are soft-delete-filtered by the global ORM listener.
    Range membership is checked in Python (ints) rather than via an INET SQL
    cast so leases + reservations share one comparison path.

    ``pools`` are ``DHCPPool`` rows, or plain result rows carrying their
    ``id``, ``scope_id``, ``start_ip`` and ``end_ip``. The counting runs in a
    worker thread: it grows with pools times leases, and the API calls this
    from its event loop (#6716).

    Fetches the distinct active-lease ``(scope_id, ip)`` pairs for every
    scope the pools live in with one query, then buckets them into pool
    ranges in memory. Use this in hot paths (the 60s alert tick, the MCP
    tool) instead of calling :func:`compute_pool_occupancy` per pool.
    """
    if not pools:
        return {}

    # Plain values only cross into the thread, never an ORM object.
    bounds = [_PoolBounds(p.id, p.scope_id, p.start_ip, p.end_ip) for p in pools]
    scope_ids = {p.scope_id for p in bounds}
    # One row per leased address, so read in batches: the event loop runs
    # between them. One statement each, so every batch is of one snapshot.
    lease_rows = await _read_in_batches(
        db,
        select(DHCPLease.scope_id, DHCPLease.ip_address)
        .where(DHCPLease.scope_id.in_(scope_ids))
        .where(DHCPLease.state == "active")
        .distinct(),
    )
    # In-pool static reservations withhold their address from the dynamic set
    # too (#631). Soft-delete-filtered by the global ORM listener. As many as
    # there are leases on an estate that reserves its addresses, so batched too.
    reservation_rows = await _read_in_batches(
        db,
        select(DHCPStaticAssignment.scope_id, DHCPStaticAssignment.ip_address).where(
            DHCPStaticAssignment.scope_id.in_(scope_ids)
        ),
    )
    withheld_rows = (
        await db.execute(
            select(DHCPPool.scope_id, DHCPPool.pool_type, DHCPPool.start_ip, DHCPPool.end_ip).where(
                DHCPPool.scope_id.in_(scope_ids),
                DHCPPool.pool_type.in_(WITHHELD_POOL_TYPES),
            )
        )
    ).all()
    return await asyncio.to_thread(
        _count_occupied, bounds, lease_rows, reservation_rows, withheld_rows
    )


async def _read_in_batches(db: AsyncSession, statement: Any) -> list[Any]:
    """Every row of ``statement``, fetched ``_LEASE_BATCH`` at a time."""
    stream = await db.stream(statement.execution_options(yield_per=_LEASE_BATCH))
    rows: list[Any] = []
    async for batch in stream.partitions():
        rows.extend(batch)
    return rows


def _count_occupied(
    pools: Sequence[_PoolBounds],
    lease_rows: Sequence[Any],
    reservation_rows: Sequence[Any],
    withheld_rows: Sequence[Any],
) -> dict[uuid.UUID, PoolOccupancy]:
    result: dict[uuid.UUID, PoolOccupancy] = {}
    totals = {p.id: pool_total_addresses(p.start_ip, p.end_ip) for p in pools}
    # Bucket occupied IPs (as ints) into a per-scope set so a reserved-and-
    # currently-leased address is counted once, not twice.
    by_scope: dict[uuid.UUID, set[int]] = {}

    def _bucket(rows: Iterable[Any]) -> None:
        for scope_id, ip in rows:
            try:
                by_scope.setdefault(scope_id, set()).add(int(ipaddress.ip_address(str(ip))))
            except (ValueError, TypeError):
                continue

    _bucket(lease_rows)
    _bucket(reservation_rows)

    withheld: dict[uuid.UUID, list[Any]] = {}
    for row in withheld_rows:
        withheld.setdefault(row.scope_id, []).append(row)

    for pool in pools:
        if totals[pool.id] == 0:
            result[pool.id] = PoolOccupancy(assigned=0, total=0)
            continue
        segments = served_segments(pool, withheld.get(pool.scope_id, []))
        if segments is None:
            start = int(ipaddress.ip_address(str(pool.start_ip)))
            end = int(ipaddress.ip_address(str(pool.end_ip)))
            segments = [(start, end)]
        assigned = sum(
            1 for v in by_scope.get(pool.scope_id, ()) if any(s <= v <= e for s, e in segments)
        )
        total = sum(e - s + 1 for s, e in segments)
        result[pool.id] = PoolOccupancy(assigned=assigned, total=total)
    return result


__all__ = [
    "PoolOccupancy",
    "compute_pool_occupancy",
    "compute_pool_occupancy_batch",
    "pool_total_addresses",
]
