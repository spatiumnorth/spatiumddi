"""What an ``excluded`` or ``reserved`` range takes off a dynamic DHCP pool.

Pure arithmetic, here because the Kea driver and the DHCP services both need
it: a driver that imports ``app.services.dhcp`` goes round in a circle, and the
Celery worker then fails to load its tasks. The rest of #6198 is in
:mod:`app.services.dhcp.pool_ranges`.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from typing import Any

WITHHELD_POOL_TYPES = ("excluded", "reserved")


def pool_bounds(pool: Any) -> tuple[int, int] | None:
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
    bounds = pool_bounds(pool)
    if bounds is None:
        return None
    start, end = bounds
    withheld = [
        b
        for p in pools
        if p.pool_type in WITHHELD_POOL_TYPES
        and (b := pool_bounds(p)) is not None
        and b[0] <= end
        and b[1] >= start
    ]
    if not withheld:
        return None
    return subtract_ranges(start, end, withheld)
