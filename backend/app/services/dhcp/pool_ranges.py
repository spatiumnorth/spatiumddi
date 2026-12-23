"""The addresses a scope's dynamic pools actually serve (#6198).

A Windows scope is one range with exclusion ranges cut out of it, and the
importer and the Windows sync store exactly that: a ``dynamic`` pool with
``excluded`` pools inside it. Kea has no exclusions, so whatever renders the
pool, or reasons about what a DHCP server may hand out, takes the ``excluded``
and ``reserved`` ranges of the same scope off the dynamic ones.

``agent/dhcp/spatium_dhcp_agent/render_kea.py`` carries the same arithmetic;
the agent ships without the backend.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import replace
from typing import Any, TypeVar

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPPool, DHCPScope

WITHHELD_POOL_TYPES = ("excluded", "reserved")

_PoolT = TypeVar("_PoolT", bound=Any)


def _bounds(pool: Any) -> tuple[int, int] | None:
    """``(start, end)`` of a pool as ints, or None when it does not parse."""
    try:
        a = int(ipaddress.ip_address(str(pool.start_ip)))
        b = int(ipaddress.ip_address(str(pool.end_ip)))
    except ValueError:
        return None
    return min(a, b), max(a, b)


def subtract_ranges(
    start: int, end: int, withheld: Iterable[tuple[int, int]]
) -> list[tuple[int, int]]:
    """What is left of ``start``-``end`` once every withheld range is cut out."""
    out: list[tuple[int, int]] = []
    low = start
    for ws, we in sorted(withheld):
        if we < low or ws > end:
            continue
        if ws > low:
            out.append((low, ws - 1))
        low = we + 1
    if low <= end:
        out.append((low, end))
    return out


def served_segments(pool: Any, pools: Sequence[Any]) -> list[tuple[int, int]] | None:
    """The parts of dynamic ``pool`` that ``pools`` (its scope's) do not withhold.

    None when nothing is cut out of it, so a renderer can keep the pool exactly
    as stored; an empty list when the whole pool is withheld.
    """
    bounds = _bounds(pool)
    if bounds is None:
        return None
    start, end = bounds
    withheld = [
        b
        for p in pools
        if p.pool_type in WITHHELD_POOL_TYPES
        and (b := _bounds(p)) is not None
        and b[0] <= end
        and b[1] >= start
    ]
    if not withheld:
        return None
    return subtract_ranges(start, end, withheld)


def cut_pools(pools: Sequence[_PoolT]) -> list[_PoolT]:
    """``pools`` (dataclasses) with each dynamic one replaced by what it serves.

    Used on the agent bundle: an agent older than the renderer fix drops the
    ``excluded`` rows and renders every dynamic pool as sent, so the ranges
    have to arrive already cut (#6198). The other pool types pass through.
    """
    out: list[_PoolT] = []
    for pool in pools:
        segments = served_segments(pool, pools) if pool.pool_type == "dynamic" else None
        if segments is None:
            out.append(pool)
            continue
        address = type(ipaddress.ip_address(pool.start_ip))
        out.extend(
            replace(pool, start_ip=str(address(s)), end_ip=str(address(e))) for s, e in segments
        )
    return out


def served_dynamic(pools: Sequence[Any]) -> list[tuple[int, int, Any]]:
    """``[(start, end, pool)]`` for what one scope's dynamic pools serve."""
    out: list[tuple[int, int, Any]] = []
    for pool in pools:
        if pool.pool_type != "dynamic":
            continue
        bounds = _bounds(pool)
        if bounds is None:
            continue
        segments = served_segments(pool, pools)
        out.extend((s, e, pool) for s, e in ([bounds] if segments is None else segments))
    return sorted(out, key=lambda r: r[0])


async def subnet_served_ranges(db: AsyncSession, subnet_id: uuid.UUID) -> list[tuple[int, int]]:
    """``[(start, end)]`` any DHCP scope on the subnet may lease from.

    Worked out scope by scope: one server group's exclusion takes nothing from
    another group's pool.
    """
    rows = await db.execute(
        select(DHCPPool)
        .join(DHCPScope, DHCPScope.id == DHCPPool.scope_id)
        .where(DHCPScope.subnet_id == subnet_id)
    )
    by_scope: dict[uuid.UUID, list[DHCPPool]] = {}
    for pool in rows.scalars().all():
        by_scope.setdefault(pool.scope_id, []).append(pool)
    return [(s, e) for pools in by_scope.values() for s, e, _ in served_dynamic(pools)]
