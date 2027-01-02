"""A large permanent address delete holds its DNS zones until it commits
(#6259). A write to one of them that runs out of time waiting is told that,
with a 423, and not that a backend dependency failed.

The delete marks each zone with a transaction advisory lock, shared: nothing
takes it exclusively, so it makes no one wait and adds no edge to
``lock_order``. The marker is only ever read, from ``pg_locks``, after a
timeout.
"""

from __future__ import annotations

import asyncio
import re
import zlib
from collections.abc import Iterable
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.timed_out_statement  # noqa: F401 — registers the error listener
from app.db import AsyncSessionLocal

logger = structlog.get_logger(__name__)

#: Advisory-lock namespace of the marker, "ZDEL".
ZONE_DELETE_NS = 0x5A44454C

DETAIL = "This zone is being changed by a large delete. Try again shortly."

RETRY_AFTER_S = "30"

session_factory: Any = AsyncSessionLocal

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _key(zone_id: Any) -> int:
    key = zlib.crc32(str(zone_id).encode("utf-8"))
    return key - 2**32 if key >= 2**31 else key


async def mark_zones_held_by_delete(db: AsyncSession, zone_ids: Iterable[Any]) -> None:
    """Mark ``zone_ids`` to the end of the transaction. Call it before the
    zone rows are locked, so a writer that waits for one finds the marker."""
    for key in sorted({_key(z) for z in zone_ids if z is not None}):
        await db.execute(
            text("SELECT pg_advisory_xact_lock_shared(:ns, :key)"),
            {"ns": ZONE_DELETE_NS, "key": key},
        )


async def _marked(values: str) -> bool:
    named = {_key(z) & 0xFFFFFFFF for z in _UUID.findall(values)}
    if not named:
        return False
    async with session_factory() as db:
        held = await db.scalars(
            text(
                "SELECT objid::bigint FROM pg_locks WHERE locktype = 'advisory' "
                "AND classid = CAST(:ns AS oid) AND objsubid = 2 AND granted "
                "AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
            ),
            {"ns": ZONE_DELETE_NS},
        )
        return not named.isdisjoint(held.all())


async def zone_delete_hold_detail(exc: BaseException) -> str | None:
    """The text for a change whose statement timed out while it named a zone a
    large delete holds, or None."""
    values = getattr(exc, "statement_values", "")
    if not values:
        return None
    try:
        return DETAIL if await asyncio.wait_for(_marked(values), timeout=5) else None
    except Exception as err:  # noqa: BLE001 — the generic answer stands
        logger.info("zone_delete_hold_check_failed", error_class=type(err).__name__)
        return None
