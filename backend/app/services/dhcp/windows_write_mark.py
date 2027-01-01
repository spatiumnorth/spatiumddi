"""A lease pull never merges what it read while SpatiumDDI was writing (#7443).

A write-through sends a change to Windows one cmdlet at a time and commits
afterwards. A pull that reads the server in between sees a half-made change and
stores it: it deleted the reservations not yet sent, and brought back ones
deleted during the read (#6657). So every writer says so before its first
cmdlet, and a pull drops its read when a write overlapped it.

Two things are needed, both in PostgreSQL, so they hold across API pods and
workers:

* **A shared advisory lock per server, in the writer's transaction.** A write
  is under way until its rows are committed. The lock ends with the
  transaction or with the connection, so a writer that dies leaves nothing
  behind.
* **A counter per server** (``dhcp_windows_write_mark``), raised on a
  connection of its own and committed at once. It shows a write that began and
  ended within one read, which no lock can.

**Lock order.** The lock is only ever taken SHARED, and no code takes it any
other way: the pull looks it up in ``pg_locks`` and locks nothing. A writer
therefore never waits for it, whatever rows it holds and in whatever order it
reaches the two servers of a failover pair, and it cannot be part of a
deadlock. The counter's row is held for one statement, by a transaction that
holds nothing else. Within one server the order matters: lock first, then
count. A pull reads the count first and looks for the lock second, so a writer
it does not find yet raises the count after that read.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.db import task_connect_args
from app.models.dhcp import DHCPWindowsWriteMark

# The first key of the two-int advisory lock; the second is hashtext(server id).
_WRITING_LOCK_NS = 0x7443_D4C9

_LOCK = text("SELECT pg_advisory_xact_lock_shared(:ns, hashtext(:sid))")
_WRITER_HOLDS = text(
    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted "
    "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) "
    "AND classid = CAST(CAST(:ns AS integer) AS oid) "
    "AND objid = CAST(hashtext(:sid) AS oid) AND objsubid = 2)"
)

# One engine per database. No pool: a writer already holds a pooled connection,
# and waiting on the pool for a second one could run it dry.
_ENGINES: dict[str, AsyncEngine] = {}


def _own_engine(db: AsyncSession) -> AsyncEngine:
    bind: Any = db.bind
    url = (bind.engine if isinstance(bind, AsyncConnection) else bind).url
    key = url.render_as_string(hide_password=False)
    engine = _ENGINES.get(key)
    if engine is None:
        engine = _ENGINES[key] = create_async_engine(
            url, poolclass=NullPool, connect_args=task_connect_args()
        )
    return engine


async def _count(engine: AsyncEngine, server_id: Any) -> None:
    stmt = pg_insert(DHCPWindowsWriteMark).values(server_id=server_id, writes=1)
    async with engine.begin() as conn:
        await conn.execute(
            stmt.on_conflict_do_update(
                index_elements=[DHCPWindowsWriteMark.server_id],
                set_={"writes": DHCPWindowsWriteMark.writes + 1},
            )
        )


async def note_writing(db: AsyncSession, servers: Iterable[Any]) -> None:
    """Call before the first cmdlet that changes any of ``servers``.

    They count as being written until ``db``'s transaction ends.
    """
    engine = _own_engine(db)
    for server_id in sorted({s.id for s in servers}, key=str):
        await db.execute(_LOCK, {"ns": _WRITING_LOCK_NS, "sid": str(server_id)})
        await _count(engine, server_id)


@asynccontextmanager
async def writing_now(db: AsyncSession, servers: Iterable[Any]) -> AsyncIterator[None]:
    """The same for a write made after ``db`` has committed, or after it failed.

    The lock is held by a transaction of its own, for the block only.
    """
    engine = _own_engine(db)
    ids = sorted({s.id for s in servers}, key=str)
    async with engine.begin() as conn:
        for server_id in ids:
            await conn.execute(_LOCK, {"ns": _WRITING_LOCK_NS, "sid": str(server_id)})
            await _count(engine, server_id)
        yield


@dataclass(frozen=True)
class WriteMark:
    """What a pull noted about a server before it read it."""

    server_id: Any
    writes: int
    writing: bool


async def _writes(db: AsyncSession, server_id: Any) -> int:
    found = await db.scalar(
        select(func.max(DHCPWindowsWriteMark.writes)).where(
            DHCPWindowsWriteMark.server_id == server_id
        )
    )
    return int(found or 0)


async def read_write_mark(db: AsyncSession, server_id: Any) -> WriteMark:
    """Take this BEFORE the read of the server."""
    writes = await _writes(db, server_id)  # first, see the module docstring
    writing = await db.scalar(_WRITER_HOLDS, {"ns": _WRITING_LOCK_NS, "sid": str(server_id)})
    return WriteMark(server_id, writes, bool(writing))


async def written_since(db: AsyncSession, mark: WriteMark) -> bool:
    """Did a write overlap anything read since ``mark`` was taken?"""
    return mark.writing or await _writes(db, mark.server_id) != mark.writes
