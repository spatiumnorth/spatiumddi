"""The reset between tests leaves what TRUNCATE ... RESTART IDENTITY CASCADE left."""

import asyncio

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.base import Base
from app.models.ipam import IPBlock, IPSpace, Subnet
from tests import _db_reset
from tests.conftest import _test_engine, _TestSessionLocal


async def _fill(db: AsyncSession, n: int = 1) -> None:
    space = IPSpace(name="reset", description="x")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.99.0.0/16", name="b")
    db.add(block)
    await db.flush()
    db.add_all(
        Subnet(space_id=space.id, block_id=block.id, network=f"10.99.{i}.0/24", name=f"s{i}")
        for i in range(n)
    )
    await db.commit()


async def _rows() -> dict[str, int]:
    async with _TestSessionLocal() as db:
        found = {
            t.name: (await db.execute(select(func.count()).select_from(t))).scalar_one()
            for t in Base.metadata.sorted_tables
        }
    return {name: n for name, n in found.items() if n}


@pytest.mark.parametrize("max_bytes", [_db_reset._MAX_BYTES, 0], ids=["delete", "truncate"])
async def test_every_table_is_empty(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, max_bytes: int
) -> None:
    monkeypatch.setattr(_db_reset, "_MAX_BYTES", max_bytes)
    await _fill(db_session)
    assert {"ip_space", "ip_block", "subnet"} <= set(await _rows())
    await _db_reset.empty_database(_test_engine)
    assert await _rows() == {}


async def test_owned_sequences_start_again(db_session: AsyncSession) -> None:
    owned = text("""
        SELECT s.schemaname || '.' || s.sequencename FROM pg_sequences s
         WHERE s.last_value IS NOT NULL AND s.schemaname = 'public'
           AND s.sequencename = 'dns_query_log_entry_id_seq'""")
    await db_session.execute(text("SELECT nextval('dns_query_log_entry_id_seq')"))
    await db_session.commit()
    assert (await db_session.execute(owned)).scalars().all()
    await db_session.commit()
    await _db_reset.empty_database(_test_engine)
    value = await db_session.execute(text("SELECT nextval('dns_query_log_entry_id_seq')"))
    assert value.scalar_one() == 1


async def test_it_waits_for_a_transaction_still_open(db_session: AsyncSession) -> None:
    """A write a test left running must not land after the reset."""
    async with _TestSessionLocal() as late:
        late.add(IPSpace(name="late", description="x"))
        await late.flush()
        reset = asyncio.create_task(_db_reset.empty_database(_test_engine))
        await asyncio.sleep(0.3)
        assert not reset.done()
        await late.commit()
        await asyncio.wait_for(reset, 30)
    assert await _rows() == {}


async def test_foreign_keys_are_checked_again_afterwards(db_session: AsyncSession) -> None:
    await _db_reset.empty_database(_test_engine)
    async with _test_engine.connect() as conn:
        role = await conn.execute(text("SHOW session_replication_role"))
        assert role.scalar_one() == "origin"


async def _counted() -> set[str]:
    async with _TestSessionLocal() as db:
        found = await db.execute(text("""SELECT relname FROM pg_class
                     WHERE relnamespace = 'public'::regnamespace
                       AND relkind = 'r' AND reltuples >= 0"""))
        return set(found.scalars())


@pytest.mark.parametrize("filled", [True, False])
async def test_the_planner_forgets_an_analyzed_table(
    db_session: AsyncSession, filled: bool
) -> None:
    """A plan must not depend on what an earlier test left in the statistics."""
    if filled:
        await _fill(db_session)
    await db_session.execute(text("ANALYZE subnet"))
    await db_session.commit()
    assert "subnet" in await _counted()
    await _db_reset.empty_database(_test_engine)
    assert await _counted() == set()


async def test_autovacuum_leaves_the_tables_alone(db_session: AsyncSession) -> None:
    left = await db_session.execute(text("""SELECT relname FROM pg_class
                 WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
                   AND NOT coalesce(reloptions, '{}') @> '{autovacuum_enabled=false}'"""))
    assert left.scalars().all() == []


async def test_the_emptied_tables_hold_no_page(db_session: AsyncSession) -> None:
    """Between deleted rows a later row can land in an earlier page, and the
    tests that read without an ORDER BY then see it first."""
    await _fill(db_session)
    await _db_reset.empty_database(_test_engine)
    left = await db_session.execute(text("""SELECT relname FROM pg_class
                 WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
                   AND relname <> 'alembic_version' AND pg_relation_size(oid) > 0"""))
    assert left.scalars().all() == []
    assert await _counted() == set()
