"""#6411 — an exact MAC lookup on ``ip_address`` must not read the whole table."""

from __future__ import annotations

import importlib.util
import pathlib
from collections.abc import AsyncIterator, Callable
from contextlib import nullcontext
from types import ModuleType
from typing import Any

import pytest
import pytest_asyncio
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from tests.conftest import _TEST_DATABASE_URL

pytestmark = pytest.mark.asyncio

INDEX = "ix_ip_address_mac_address"
_VERSIONS = pathlib.Path(__file__).resolve().parents[1] / "alembic" / "versions"


def _migration() -> ModuleType:
    path = _VERSIONS / "e3a9c5d17f48_ip_address_mac_index.py"
    spec = importlib.util.spec_from_file_location("e3a9c5d17f48", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(sync_conn: Any, step: Callable[[], None]) -> None:
    """Run a revision step on an AUTOCOMMIT connection, which is what its
    ``autocommit_block`` gives it under ``alembic upgrade``."""
    ctx = MigrationContext.configure(connection=sync_conn)
    ctx.autocommit_block = nullcontext  # type: ignore[method-assign]
    with Operations.context(ctx):
        step()


@pytest_asyncio.fixture
async def conn() -> AsyncIterator[AsyncConnection]:
    engine = create_async_engine(_TEST_DATABASE_URL, poolclass=NullPool)
    try:
        async with engine.connect() as c:
            yield await c.execution_options(isolation_level="AUTOCOMMIT")
    finally:
        await engine.dispose()


async def _index_state(conn: AsyncConnection) -> tuple[bool, str] | None:
    row = (
        await conn.execute(
            sa.text(
                "SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
                "WHERE i.indexrelid = to_regclass(:name)"
            ),
            {"name": INDEX},
        )
    ).first()
    return None if row is None else (row[0], row[1])


@pytest.mark.parametrize(
    "where", ["mac_address = '02:00:00:00:00:01'", "mac_address IN ('02:00:00:00:00:01')"]
)
async def test_an_exact_mac_lookup_is_served_by_an_index(
    db_session: AsyncSession, where: str
) -> None:
    # The table is empty, so rule the sequential scan out to ask whether any
    # index can serve the lookup at all.
    await db_session.execute(sa.text("SET LOCAL enable_seqscan = off"))
    plan = await db_session.execute(
        sa.text(f"EXPLAIN SELECT id FROM ip_address WHERE {where}")  # noqa: S608
    )
    assert INDEX in "\n".join(plan.scalars().all())


async def test_migration_builds_the_index_and_replaces_an_invalid_leftover(
    conn: AsyncConnection,
) -> None:
    migration = _migration()
    model_index = await _index_state(conn)
    assert model_index is not None
    await conn.run_sync(_run, migration.downgrade)
    assert await _index_state(conn) is None

    # What an interrupted CONCURRENTLY build leaves: an INVALID index under the
    # name. This one lacks the predicate, so keeping it would show below.
    await conn.execute(sa.text(f"CREATE INDEX {INDEX} ON ip_address (mac_address)"))
    await conn.execute(
        sa.text("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass(:name)"),
        {"name": INDEX},
    )

    await conn.run_sync(_run, migration.upgrade)
    await conn.run_sync(_run, migration.upgrade)  # a retried upgrade

    assert await _index_state(conn) == model_index
