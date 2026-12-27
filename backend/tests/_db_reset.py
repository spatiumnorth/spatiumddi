"""Empty the test database after a test, without rewriting every table's files.

``TRUNCATE`` gives each table and each of its indexes a new file, whether the
table held a row or not: about 1,200 files, 0.6 to 1.1 s, after every one of
more than 21,000 tests. That was 60 % of the suite's time. Deleting the rows
of the few tables a test wrote to takes about 0.02 s.

What ``TRUNCATE ... RESTART IDENTITY CASCADE`` gave is kept:

* It waited for a transaction still open on any table, so nothing could be
  committed behind it. The same ``ACCESS EXCLUSIVE`` locks are taken here.
* Foreign keys do not matter: with ``session_replication_role = replica`` they
  are not checked, and every mapped table is emptied.
* The sequences a column owns start again.

* The planner starts from no statistics. TRUNCATE forgets a table's row count,
  DELETE does not, and a test that asks which index a plan takes then gets
  another plan. So autovacuum, which would count the rows at any moment, is
  off for these tables (:func:`stop_autovacuum`), and a table a test analyzed
  sends the reset back to TRUNCATE.

* The few rows a test writes come back in the order they were written. Many
  tests read without an ORDER BY, which an empty file makes work. In the space left by deleted rows a
  later row can land in an earlier page, so the emptied tables are vacuumed,
  which gives their pages back. It counts the rows too, and that is undone.

A table that grew past ``_MAX_BYTES`` sends the whole reset back to
``TRUNCATE``, which starts all of them afresh. So does a role that may not set
``session_replication_role`` (a superuser may, and CI's and the dev
container's are).
"""

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.models.base import Base

_MAX_BYTES = 1024 * 1024

# Tables that hold a page, or that something counted (``reltuples`` is -1 until
# then). A table no test wrote to since its last TRUNCATE has no page. TOAST
# pages count: a small row can carry a large value there.
_USED_TABLES = text("""
    SELECT c.relname, pg_table_size(c.oid) AS bytes, c.reltuples >= 0 AS counted
      FROM pg_class c
     WHERE c.relnamespace = 'public'::regnamespace
       AND c.relkind IN ('r', 'p')
       AND c.relname = ANY(:names)
       AND (c.relkind = 'p' OR pg_relation_size(c.oid) > 0 OR c.reltuples >= 0)
    """)

# Sequences owned by a column of those tables (serial and identity), which is
# what RESTART IDENTITY restarts. ``setval(..., false)`` and not ALTER
# SEQUENCE, which writes a new file.
_RESTART_OWNED = text("""
    SELECT setval(s.seqrelid::regclass, s.seqstart, false)
      FROM pg_sequence s
      JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.seqrelid
                      AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
      JOIN pg_class t ON t.oid = d.refobjid
     WHERE t.relnamespace = 'public'::regnamespace AND t.relname = ANY(:names)
    """)


def _tables() -> list[str]:
    return [t.name for t in reversed(Base.metadata.sorted_tables)]


def _quoted(names: list[str]) -> str:
    return ", ".join(f'"{n}"' for n in names)


async def _truncate(conn: AsyncConnection, names: list[str]) -> None:
    await conn.execute(text(f"TRUNCATE {_quoted(names)} RESTART IDENTITY CASCADE"))


# What VACUUM wrote about the tables' size, back to "never counted".
_FORGET_COUNT = text("""
    UPDATE pg_class SET reltuples = -1, relpages = 0, relallvisible = 0
     WHERE relnamespace = 'public'::regnamespace AND relname = ANY(:names)
    """)


async def _delete(conn: AsyncConnection, names: list[str]) -> list[str]:
    """Returns the tables whose pages are still to be given back."""
    await conn.execute(text("SET LOCAL session_replication_role = replica"))
    await conn.execute(text(f"LOCK TABLE {_quoted(names)} IN ACCESS EXCLUSIVE MODE"))
    used = (await conn.execute(_USED_TABLES, {"names": names})).all()
    if any(row.counted or row.bytes > _MAX_BYTES for row in used):
        await _truncate(conn, names)
        return []
    for row in used:
        await conn.execute(text(f'DELETE FROM "{row.relname}"'))
    await conn.execute(_RESTART_OWNED, {"names": names})
    return [row.relname for row in used]


async def stop_autovacuum(conn: AsyncConnection) -> None:
    """Once, on the new schema. It analyzes as well, which is what matters."""
    for name in _tables():
        await conn.execute(text(f'ALTER TABLE "{name}" SET (autovacuum_enabled = false)'))


async def empty_database(engine: AsyncEngine) -> None:
    names = _tables()
    if not names:
        return
    try:
        async with engine.begin() as conn:
            emptied = await _delete(conn, names)
        if emptied:
            async with engine.connect() as conn:
                # VACUUM refuses to run inside a transaction.
                conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
                await conn.execute(text(f"VACUUM {_quoted(emptied)}"))
                await conn.execute(_FORGET_COUNT, {"names": emptied})
    except DBAPIError as exc:
        # 42501 insufficient_privilege. Anything else is a real failure.
        if getattr(exc.orig, "sqlstate", None) != "42501":
            raise
        async with engine.begin() as conn:
            await _truncate(conn, names)
