"""``e7c3a95d1b60`` (#6998): the index on a firewall object's value goes, and
going back is possible with a group in the table that is longer than an index
row may be.

Each test runs the migration on its own connection, in one transaction that is
rolled back.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import pathlib
import uuid
from collections.abc import AsyncIterator, Callable
from types import ModuleType
from typing import Any

import pytest
import pytest_asyncio
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models.panos import FirewallObject
from tests.test_fortinet_reconcile import _make_fw, _make_space

_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "e7c3a95d1b60_firewall_object_value_index.py"
)
INDEX = "ix_firewall_object_value"
SHORT = "10.40.1.10/32"
LONG = ", ".join(hashlib.sha256(str(n).encode()).hexdigest()[:16] for n in range(1000))


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("e7c3a95d1b60", _PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(sync_conn: Any, step: Callable[[], None]) -> None:
    with Operations.context(MigrationContext.configure(connection=sync_conn)):
        step()


@pytest_asyncio.fixture
async def conn() -> AsyncIterator[AsyncConnection]:
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    try:
        async with engine.connect() as c:
            trans = await c.begin()
            try:
                yield c
            finally:
                await trans.rollback()
    finally:
        await engine.dispose()


async def _index(conn: AsyncConnection) -> str | None:
    return await conn.scalar(
        sa.text("SELECT indexdef FROM pg_indexes WHERE indexname = :name"), {"name": INDEX}
    )


async def _firewall(conn: AsyncConnection) -> uuid.UUID:
    async with AsyncSession(bind=conn, join_transaction_mode="create_savepoint") as db:
        firewall = (await _make_fw(db, await _make_space(db))).id
        await db.commit()
    return firewall


async def _store(conn: AsyncConnection, firewall: uuid.UUID, value: str) -> None:
    await conn.execute(
        sa.insert(FirewallObject).values(
            fortinet_firewall_id=firewall, name=uuid.uuid4().hex, kind="group", value=value
        )
    )


@pytest.mark.asyncio
async def test_the_index_goes_and_a_long_group_goes_in(conn: AsyncConnection) -> None:
    migration = _migration()
    # As the release before leaves it.
    await conn.execute(sa.text(f"DROP INDEX IF EXISTS {INDEX}"))
    await conn.execute(sa.text(f"CREATE INDEX {INDEX} ON firewall_endpoint_object (value)"))
    firewall = await _firewall(conn)
    with pytest.raises(DBAPIError, match="index row requires"):
        async with conn.begin_nested():
            await _store(conn, firewall, LONG)

    for _ in range(2):  # an upgrade that was broken off runs again
        await conn.run_sync(_run, migration.upgrade)
        assert await _index(conn) is None
    await _store(conn, firewall, LONG)


@pytest.mark.asyncio
async def test_the_way_back_takes_a_long_group(conn: AsyncConnection) -> None:
    migration = _migration()
    await conn.run_sync(_run, migration.upgrade)
    firewall = await _firewall(conn)
    await _store(conn, firewall, LONG)
    await _store(conn, firewall, LONG[:2600])  # the longest that the index takes

    for _ in range(2):
        await conn.run_sync(_run, migration.downgrade)
        assert await _index(conn) is not None
    # The release before writes both kinds.
    await _store(conn, firewall, SHORT)
    await _store(conn, firewall, LONG)

    await conn.run_sync(_run, migration.upgrade)
    assert await _index(conn) is None
