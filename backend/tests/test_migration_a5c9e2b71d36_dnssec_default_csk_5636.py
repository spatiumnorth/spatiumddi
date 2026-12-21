"""``a5c9e2b71d36`` (#5636) — the built-in DNSSEC policy is a CSK.

The built-in row loses its ZSK rollover period and the "KSK + 90-day ZSK"
wording (what ``GET /dns/dnssec-policies`` serves), and a custom policy is
untouched.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
from collections.abc import AsyncIterator
from types import ModuleType

import pytest_asyncio
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

_PATH = next(
    (pathlib.Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("a5c9e2b71d36_*.py")
)


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("a5c9e2b71d36", _PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def _run(sync_conn: object, fn: str) -> None:
    with Operations.context(MigrationContext.configure(connection=sync_conn)):
        getattr(_migration(), fn)()


async def _seed(conn: AsyncConnection) -> None:
    """The rows as f2b6d4a91c37 left them, plus a custom policy."""
    await conn.execute(sa.text("DELETE FROM dnssec_policy WHERE name IN ('default', 'mine-5636')"))
    await conn.execute(
        sa.text(
            "INSERT INTO dnssec_policy (id, name, description, is_builtin, "
            "ksk_lifetime_days, zsk_lifetime_days) VALUES "
            "(gen_random_uuid(), 'default', 'BIND9 built-in default policy: "
            "ECDSAP256SHA256, NSEC, unlimited KSK + 90-day auto-rolled ZSK.', "
            "true, 0, 90), "
            "(gen_random_uuid(), 'mine-5636', 'custom', false, 365, 90)"
        )
    )


async def _rows(conn: AsyncConnection) -> dict[str, tuple[str, int, int]]:
    res = await conn.execute(
        sa.text(
            "SELECT name, description, ksk_lifetime_days, zsk_lifetime_days "
            "FROM dnssec_policy WHERE name IN ('default', 'mine-5636')"
        )
    )
    return {r[0]: (r[1], r[2], r[3]) for r in res}


async def test_upgrade_rewrites_only_the_builtin_row(conn: AsyncConnection) -> None:
    await _seed(conn)
    await conn.run_sync(lambda c: _run(c, "upgrade"))
    rows = await _rows(conn)
    desc, ksk, zsk = rows["default"]
    assert "CSK" in desc and "ZSK" not in desc and "90" not in desc
    assert (ksk, zsk) == (0, 0)
    assert rows["mine-5636"] == ("custom", 365, 90)


async def test_downgrade_restores_the_seed(conn: AsyncConnection) -> None:
    await _seed(conn)
    before = (await _rows(conn))["default"]
    await conn.run_sync(lambda c: _run(c, "upgrade"))
    assert (await _rows(conn))["default"] != before  # the upgrade really moved it
    await conn.run_sync(lambda c: _run(c, "downgrade"))
    rows = await _rows(conn)
    assert rows["default"] == before
    assert rows["mine-5636"] == ("custom", 365, 90)
