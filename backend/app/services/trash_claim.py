"""Restore, "Delete permanently" and the nightly purge exclude each other (#7488).

All three read a row in the Trash and act on it later: Delete permanently and
the purge delete it by id, after calls to a DNS provider that take seconds, and
a Restore un-stamps it. Unclaimed, a Restore saved in between answered 200 and
the delete then took the restored rows. Two transaction-scoped advisory locks
keep them apart, and each side reads ``deleted_at`` again once it holds its
lock. A commit releases both, so a caller that commits in between claims and
reads again.

* The **batch claim**, per deletion batch (the unit a Restore brings back):
  taken by a Restore, by a Delete permanently for every batch it destroys rows
  of, and by the purge for each zone at that zone's turn.
* The **purge lock**: the nightly purge holds it exclusively for its whole run,
  and a Restore of a batch the run may delete shares it. One lock rather than
  a claim per expired batch, which could fill Postgres's lock table. A batch
  that is only a zone and its records does not share it: the purge claims such
  a zone at its turn, so a Restore that gets there first keeps it.

Order (``app.services.lock_order``): both come before every other lock of the
transaction. A taker that already holds other locks only tries, and never
waits, so neither lock can close a deadlock cycle.
"""

from __future__ import annotations

import uuid
import zlib
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy import any_, func, literal, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from app.models.settings import PlatformSettings
from app.services.soft_delete import TYPE_TO_MODEL

#: Advisory-lock namespace of the batch claim, "TRBA".
TRASH_BATCH_NS = 0x54524241
#: Advisory-lock namespace of the purge lock, "TRPU".
TRASH_PURGE_NS = 0x54525055

#: How long a request waits for the other side. Below the engine's 30 s
#: ``command_timeout``, so a slow DNS server gives an answer, not a 500.
CLAIM_TIMEOUT = "20s"

BUSY_DETAIL = (
    "This is being restored or permanently deleted right now (by another request or the "
    "nightly Trash purge). Nothing was changed. Try again in a minute."
)


def _busy() -> HTTPException:
    return HTTPException(status_code=423, detail=BUSY_DETAIL, headers={"Retry-After": "60"})


def _key(batch_id: Any) -> int:
    """Signed 32-bit crc32 of the batch id. A collision only costs a wait."""
    key = zlib.crc32(str(batch_id).encode("utf-8"))
    return key - 2**32 if key >= 2**31 else key


def batch_key(row: Any) -> uuid.UUID:
    """What a claim on ``row`` is named after: its batch, or itself without one."""
    return row.deletion_batch_id or row.id


async def _wait(db: AsyncSession, statement: str, params: dict[str, int]) -> None:
    previous = await db.scalar(text("SELECT current_setting('lock_timeout')"))
    set_timeout = text("SELECT set_config('lock_timeout', :value, true)")
    await db.execute(set_timeout, {"value": CLAIM_TIMEOUT})
    try:
        await db.execute(text(statement), params)
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) != "55P03":  # lock_not_available
            raise
        raise _busy() from exc
    await db.execute(set_timeout, {"value": previous})


async def try_claim_batch(db: AsyncSession, batch_id: Any) -> bool:
    """Claim ``batch_id`` without waiting; False while another side holds it."""
    return bool(
        await db.scalar(
            text("SELECT pg_try_advisory_xact_lock(:ns, :key)"),
            {"ns": TRASH_BATCH_NS, "key": _key(batch_id)},
        )
    )


async def claim_batches(db: AsyncSession, batch_ids: Iterable[Any], *, wait: bool) -> None:
    """Claim every batch, ascending key. ``wait`` only while the transaction
    holds no other lock; 423 when one is not to be had."""
    for key in sorted({_key(b) for b in batch_ids}):
        params = {"ns": TRASH_BATCH_NS, "key": key}
        if wait:
            await _wait(db, "SELECT pg_advisory_xact_lock(:ns, :key)", params)
        elif not await db.scalar(text("SELECT pg_try_advisory_xact_lock(:ns, :key)"), params):
            raise _busy()


async def lock_purge_run(db: AsyncSession) -> None:
    """The nightly purge's lock, before anything else it does: waits for the
    Restores in flight that share it."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:ns, 0)"), {"ns": TRASH_PURGE_NS})


async def _purge_may_delete(db: AsyncSession, batch_id: uuid.UUID) -> bool:
    """Whether a purge run may delete rows of ``batch_id`` other than a zone and
    that zone's records: something in it is past, or within an hour of, the
    retention window."""
    configured = await db.scalar(select(PlatformSettings.soft_delete_purge_days).limit(1))
    days = configured if isinstance(configured, int) else 30
    if days <= 0:
        return False
    horizon = datetime.now(UTC) - timedelta(days=days) + timedelta(hours=1)
    # Records last, and not for a batch holding a zone: they are that zone's
    # then, or something above already answered.
    models = [m for m in TYPE_TO_MODEL.values() if m not in (DNSZone, DNSRecord)]
    for model in (*models, DNSRecord):
        if model is DNSRecord:
            zone = await db.execute(
                select(DNSZone.id)
                .where(DNSZone.deletion_batch_id == batch_id)
                .limit(1)
                .execution_options(include_deleted=True)
            )
            if zone.first() is not None:
                break
        found = await db.execute(
            select(model.id)  # type: ignore[attr-defined]
            .where(model.deletion_batch_id == batch_id, model.deleted_at < horizon)  # type: ignore[attr-defined]
            .limit(1)
            .execution_options(include_deleted=True)
        )
        if found.first() is not None:
            return True
    return False


async def _batch_rows(db: AsyncSession, batch_id: uuid.UUID) -> dict[Any, set[uuid.UUID]]:
    """The ids of ``batch_id``'s rows in the Trash, per model."""
    out: dict[Any, set[uuid.UUID]] = {}
    for model in TYPE_TO_MODEL.values():
        found = await db.execute(
            select(model.id)  # type: ignore[attr-defined]
            .where(model.deletion_batch_id == batch_id)  # type: ignore[attr-defined]
            .execution_options(include_deleted=True)
        )
        if ids := set(found.scalars().all()):
            out[model] = ids
    return out


async def _gone(db: AsyncSession, left: dict[Any, set[uuid.UUID]]) -> int:
    """How many of the rows ``left`` no longer exist at all. One that only left
    its batch was restored, by another request."""
    gone = 0
    for model, ids in left.items():
        wanted = literal(list(ids), ARRAY(PG_UUID(as_uuid=True)))
        there = await db.scalar(
            select(func.count())
            .select_from(model)
            .where(model.id == any_(wanted))
            .execution_options(include_deleted=True)
        )
        gone += len(ids) - int(there or 0)
    return gone


async def claim_for_restore(db: AsyncSession, batch_id: uuid.UUID) -> None:
    """Claim ``batch_id`` for a Restore, first thing in its transaction.

    A permanent delete of one member, or a nightly purge that keeps another,
    leaves the rest restorable. The Restore that had to wait for it is refused
    rather than answering 200 for less than was asked for. The caller reads its
    row again afterwards: 404 when the delete took it.
    """
    before: dict[Any, set[uuid.UUID]] | None = None
    if await _purge_may_delete(db, batch_id):
        params = {"ns": TRASH_PURGE_NS}
        if not await db.scalar(text("SELECT pg_try_advisory_xact_lock_shared(:ns, 0)"), params):
            # Read before each wait, while the other side's commit does not show.
            before = await _batch_rows(db, batch_id)
            await _wait(db, "SELECT pg_advisory_xact_lock_shared(:ns, 0)", params)
    if not await try_claim_batch(db, batch_id):
        if before is None:
            before = await _batch_rows(db, batch_id)
        await claim_batches(db, [batch_id], wait=True)
    if before is None:
        return
    after = await _batch_rows(db, batch_id)
    left = {m: ids - after.get(m, set()) for m, ids in before.items()}
    gone = await _gone(db, {m: ids for m, ids in left.items() if ids})
    if gone and after:
        raise HTTPException(
            status_code=409,
            detail=(
                f"{gone} row{'' if gone == 1 else 's'} deleted with this one "
                f"{'was' if gone == 1 else 'were'} permanently deleted just now. Nothing was "
                "restored. Restore again to bring back the rest."
            ),
        )
