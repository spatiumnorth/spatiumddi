"""#6821 — the address search must not read the whole ``ip_address`` table."""

from __future__ import annotations

import importlib.util
import pathlib
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import nullcontext
from types import ModuleType
from typing import Any

import pytest
import pytest_asyncio
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace, Subnet
from tests.conftest import _TEST_DATABASE_URL

pytestmark = pytest.mark.asyncio

_VERSIONS = pathlib.Path(__file__).resolve().parents[1] / "alembic" / "versions"
NEW_INDEXES = (
    "ix_trgm_ip_address_host",
    "ix_trgm_ip_address_fqdn",
    "ix_trgm_ip_address_mac_text",
)


def _migration(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, _VERSIONS / f"{name}.py")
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


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Search",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest_asyncio.fixture
async def conn() -> AsyncIterator[AsyncConnection]:
    engine = create_async_engine(_TEST_DATABASE_URL, poolclass=NullPool)
    try:
        async with engine.connect() as c:
            yield await c.execution_options(isolation_level="AUTOCOMMIT")
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def search_indexes(conn: AsyncConnection) -> AsyncIterator[None]:
    """The test schema comes from ``create_all``, which has no trigram indexes:
    build them with the migrations that build them on an install."""
    try:
        await conn.execute(sa.text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    except sa.exc.DBAPIError:
        pytest.skip("pg_trgm is not creatable here")
    steps = [
        _migration("f4b91d38a70c_search_trigram_indexes"),
        _migration("a7d3f9c20b64_ip_address_search_trgm_indexes"),
    ]
    for migration in steps:
        await conn.run_sync(_run, migration.upgrade)
    try:
        yield
    finally:
        for migration in reversed(steps):
            await conn.run_sync(_run, migration.downgrade)


def _nodes(plan: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield plan
    for child in plan.get("Plans", []):
        yield from _nodes(child)


async def test_the_search_queries_are_served_by_trigram_indexes(
    search_indexes: None, client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _superadmin(db_session)

    # The statements the endpoint really sends, so a column added to the search
    # without an index fails here.
    sent: list[tuple[str, Any]] = []

    def _capture(_c: Any, _cur: Any, statement: str, parameters: Any, *_: Any) -> None:
        if "FROM ip_address" in statement and "ILIKE" in statement:
            sent.append((statement, parameters))

    connection = await db_session.connection()
    sa.event.listen(connection.sync_connection, "before_cursor_execute", _capture)
    try:
        r = await client.get(
            "/api/v1/ipam/addresses/search", headers=headers, params={"q": "printer-7"}
        )
    finally:
        sa.event.remove(connection.sync_connection, "before_cursor_execute", _capture)
    assert r.status_code == 200, r.text
    assert len(sent) == 2, "expected the count query and the page query"
    # An install has too few IP spaces for autovacuum to analyze that table, and
    # joined into the search it made PostgreSQL read every address after all.
    assert not any("ip_space" in statement for statement, _ in sent)

    # The tables are empty, so rule out every other way to read ip_address: a
    # sequential or full index scan left in the plan means no index can serve
    # the search. No nested loop, or the subnet join could drive the access.
    connection = await db_session.connection()
    for setting in ("enable_seqscan", "enable_indexscan", "enable_nestloop"):
        await connection.exec_driver_sql(f"SET LOCAL {setting} = off")
    # On an empty table the planner can also serve the MAC arm by reading the
    # whole partial b-tree of MACs, which on real data reads every row that has
    # one. Take it away for this transaction (rolled back below).
    await connection.exec_driver_sql("DROP INDEX ix_ip_address_mac_address")
    for statement, parameters in sent:
        result = await connection.exec_driver_sql(f"EXPLAIN (FORMAT JSON) {statement}", parameters)
        nodes = list(_nodes(result.scalar_one()[0]["Plan"]))
        scans = [n["Node Type"] for n in nodes if n.get("Relation Name") == "ip_address"]
        used = {n["Index Name"] for n in nodes if "Index Name" in n}
        assert scans == ["Bitmap Heap Scan"], (scans, statement)
        assert set(NEW_INDEXES) <= used, used
    await db_session.rollback()


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/ipam/addresses/search",
        "/api/v1/ipam/addresses/search/ids",
        "/api/v1/ipam/subnets/{subnet}/addresses",
    ],
)
async def test_a_search_is_planned_for_its_own_term(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    """PostgreSQL's one-plan-for-every-term choice reads the trigram indexes even
    when the term matches everything, so the search must not allow it."""
    headers = await _superadmin(db_session)
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:8]}")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.0.0.0/24", name="n")
    db_session.add(subnet)
    await db_session.flush()

    r = await client.get(path.format(subnet=subnet.id), headers=headers, params={"q": "host"})
    assert r.status_code == 200, r.text
    # The client shares db_session, whose transaction is still the request's.
    mode = await db_session.scalar(sa.text("SHOW plan_cache_mode"))
    assert mode == "force_custom_plan"


async def _index_states(conn: AsyncConnection) -> dict[str, tuple[bool, str]]:
    rows = await conn.execute(
        sa.text(
            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) "
            "FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE c.relname = ANY(:names)"
        ),
        {"names": list(NEW_INDEXES)},
    )
    return {name: (valid, definition) for name, valid, definition in rows}


async def test_migration_downgrades_and_replaces_an_invalid_leftover(
    search_indexes: None, conn: AsyncConnection
) -> None:
    migration = _migration("a7d3f9c20b64_ip_address_search_trgm_indexes")
    built = await _index_states(conn)
    assert sorted(built) == sorted(NEW_INDEXES)
    await conn.run_sync(_run, migration.downgrade)
    assert await _index_states(conn) == {}

    # What an interrupted CONCURRENTLY build leaves: an INVALID index under the
    # name. This one is over another column, so keeping it would show below.
    name = NEW_INDEXES[0]
    await conn.execute(sa.text(f"CREATE INDEX {name} ON ip_address (address)"))
    await conn.execute(
        sa.text("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass(:name)"),
        {"name": name},
    )

    await conn.run_sync(_run, migration.upgrade)
    await conn.run_sync(_run, migration.upgrade)  # a retried upgrade

    assert await _index_states(conn) == built
