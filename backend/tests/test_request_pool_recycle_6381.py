"""What keeps the request pool's Postgres backends small (#6381).

A Postgres backend grows with the work it has done. The request engine kept
its pooled connections for good, so a long bulk import grew every backend
until the database primary was killed by its memory limit. So a connection is
closed once it is ten minutes old, and runs without JIT.

SQLAlchemy checks a connection's age when it is checked out, so these age the
pooled connection by hand and look at which backend answers next.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import AsyncSessionLocal, engine

_PID = text("SELECT pg_backend_pid()")


async def _age(session: AsyncSession, seconds: float) -> None:
    """Make the connection the session holds look ``seconds`` older."""
    conn = await session.connection()
    raw = await conn.get_raw_connection()
    raw._connection_record.starttime -= seconds


async def test_a_ten_minute_old_connection_is_replaced_at_the_next_checkout() -> None:
    """A long job that commits as it goes gets a new backend; one transaction
    keeps the one it has, however old."""
    await engine.dispose()
    try:
        async with AsyncSessionLocal() as db:
            first = await db.scalar(_PID)
            await db.commit()
            # A young connection is reused.
            assert await db.scalar(_PID) == first

            await _age(db, 601)
            # In use: not cut in the middle of its transaction.
            assert await db.scalar(_PID) == first
            await db.commit()

            assert await db.scalar(_PID) != first
    finally:
        await engine.dispose()


async def test_the_request_pool_runs_without_jit() -> None:
    """A JIT-compiled query leaves its memory in the backend, which a young
    connection gains within seconds (#6381). Off on a new connection, after
    the pool's rollback, and on the one that replaces it."""
    # ``session``: set by the api on this connection, whatever the server's own
    # default is (some test servers already start with jit off).
    setting = text("SELECT setting || ' ' || source FROM pg_settings WHERE name = 'jit'")
    await engine.dispose()
    try:
        async with AsyncSessionLocal() as db:
            assert await db.scalar(setting) == "off session"
            await db.rollback()
            assert await db.scalar(setting) == "off session"
            first = await db.scalar(_PID)

            await _age(db, 601)
            await db.commit()
            assert await db.scalar(_PID) != first
            assert await db.scalar(setting) == "off session"
    finally:
        await engine.dispose()
