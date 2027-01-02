"""The DNS memory estimate counts block list entries only after a change (#7245).

``dns_memory_pressure`` asks every minute, and the deduplicated count over two
large feeds took over a second each time. The count is kept until an entry or
an exception changes; the database says so (triggers), so a write by any
process, through any statement, moves it. Which lists are enabled and assigned
is read live.
"""

from __future__ import annotations

import importlib.util
import pathlib
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from sqlalchemy import delete, event, insert, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import (
    DNSBlockList,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSServer,
    DNSServerGroup,
    dns_blocklist_group_assoc,
)
from app.services.dns.memory_estimate import group_memory_estimate
from tests.conftest import _test_engine, _TestSessionLocal

READS = ("FROM dns_blocklist_entry", "FROM dns_blocklist_exception")


@contextmanager
def _entry_reads() -> Iterator[list[str]]:
    """Every statement run that reads an entry or an exception."""
    seen: list[str] = []

    def _record(_c: Any, _cur: Any, statement: str, *_a: Any) -> None:
        if any(r in statement for r in READS):
            seen.append(statement)

    event.listen(_test_engine.sync_engine, "before_cursor_execute", _record)
    try:
        yield seen
    finally:
        event.remove(_test_engine.sync_engine, "before_cursor_execute", _record)


async def _setup(db: AsyncSession) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """One group, two committed lists of 3 and 2 entries, a feed exception."""
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    db.add(DNSServer(group_id=group.id, name="ns0", driver="bind9", host="192.0.2.1", port=53))
    ids = []
    for domains in (["a.example.net", "b.example.net", "c.example.net"], ["d.test", "e.test"]):
        bl = DNSBlockList(name=f"bl-{uuid.uuid4().hex[:8]}")
        db.add(bl)
        await db.flush()
        ids.append(bl.id)
        db.add_all(DNSBlockListEntry(list_id=bl.id, domain=d) for d in domains)
        await db.execute(
            insert(dns_blocklist_group_assoc).values(blocklist_id=bl.id, group_id=group.id)
        )
    db.add(DNSBlockListException(list_id=ids[0], domain="ok.example.org", source="feed"))
    await db.commit()
    return group.id, ids[0], ids[1]


async def _entries(group_id: uuid.UUID) -> int:
    """What a fresh session (as the alert task's) estimates."""
    async with _TestSessionLocal() as db:
        est = await group_memory_estimate(db, group_id)
        assert est is not None
        await db.commit()
        return sum(r.entries for r in est.rpz)


@pytest.mark.asyncio
async def test_a_minute_with_no_change_reads_no_entry(db_session: AsyncSession) -> None:
    group_id, _, _ = await _setup(db_session)
    with _entry_reads() as reads:
        first = await _entries(group_id)
    assert first == 5 and reads
    with _entry_reads() as reads:
        assert await _entries(group_id) == first
    assert reads == []


@pytest.mark.asyncio
async def test_every_kind_of_change_moves_the_figure(db_session: AsyncSession) -> None:
    """Each write is committed by another session, the way the other process
    commits it, and the next estimate must show it."""
    group_id, a, b = await _setup(db_session)
    assert await _entries(group_id) == 5
    entry, exc = DNSBlockListEntry, DNSBlockListException
    assoc = dns_blocklist_group_assoc
    steps: list[tuple[Any, int]] = [
        (insert(entry).values(list_id=a, domain="new.example.net"), 6),
        (
            text(
                "INSERT INTO dns_blocklist_entry (id, list_id, domain, entry_type, source, "
                "is_wildcard) VALUES (gen_random_uuid(), :l, 'raw.test', 'block', 'feed', false)"
            ).bindparams(l=b),
            7,
        ),
        (delete(entry).where(entry.domain == "raw.test"), 6),
        # Now one name in both lists: counted once.
        (update(entry).where(entry.domain == "e.test").values(domain="a.example.net"), 5),
        (insert(exc).values(list_id=a, domain="allow.example.org"), 6),
        (update(exc).where(exc.domain == "allow.example.org").values(domain="b.example.net"), 5),
        (insert(exc).values(list_id=a, domain="more.example.org"), 6),
        (delete(exc).where(exc.domain == "more.example.org"), 5),
        (update(DNSBlockList).where(DNSBlockList.id == b).values(enabled=False), 4),
        (update(DNSBlockList).where(DNSBlockList.id == b).values(enabled=True), 5),
        (delete(assoc).where(assoc.c.blocklist_id == b), 4),
        (insert(assoc).values(blocklist_id=b, group_id=group_id), 5),
        # The cascade of deleting a list.
        (delete(DNSBlockList).where(DNSBlockList.id == b), 4),
        (text("TRUNCATE dns_blocklist_exception"), 4),
        (text("TRUNCATE dns_blocklist_entry"), 0),
    ]
    for stmt, expected in steps:
        async with _TestSessionLocal() as other:
            await other.execute(stmt)
            await other.commit()
        assert await _entries(group_id) == expected, str(stmt)


@pytest.mark.asyncio
async def test_an_uncommitted_write_is_counted_and_not_kept(db_session: AsyncSession) -> None:
    group_id, a, _ = await _setup(db_session)
    assert await _entries(group_id) == 5
    for n, name in enumerate(("one.test", "two.test"), start=6):
        db_session.add(DNSBlockListEntry(list_id=a, domain=name))
        est = await group_memory_estimate(db_session, group_id)
        assert est is not None and est.rpz[0].entries == n
    await db_session.rollback()
    assert await _entries(group_id) == 5


@pytest.mark.asyncio
async def test_concurrent_writers_do_not_wait_for_each_other(db_session: AsyncSession) -> None:
    """A feed refresh holds its transaction for minutes; another list's edit
    must not queue behind it."""
    group_id, a, b = await _setup(db_session)
    await _entries(group_id)
    async with _TestSessionLocal() as slow, _TestSessionLocal() as quick:
        await slow.execute(insert(DNSBlockListEntry).values(list_id=a, domain="slow.test"))
        await quick.execute(text("SET LOCAL lock_timeout = '2s'"))
        await quick.execute(insert(DNSBlockListEntry).values(list_id=b, domain="quick.test"))
        await quick.commit()
        assert await _entries(group_id) == 6
        await slow.commit()
    assert await _entries(group_id) == 7


@pytest.mark.asyncio
async def test_a_restores_empty_search_path_does_not_break_a_write(
    db_session: AsyncSession,
) -> None:
    """``pg_restore``'s script sets ``search_path`` to '' before its COPYs."""
    _, a, _ = await _setup(db_session)
    await db_session.execute(text("SELECT set_config('search_path', '', true)"))
    await db_session.execute(
        text(
            "INSERT INTO public.dns_blocklist_entry (id, list_id, domain, entry_type, source, "
            "is_wildcard) VALUES (gen_random_uuid(), :l, 'r.test', 'block', 'feed', false)"
        ),
        {"l": a},
    )
    await db_session.commit()


def test_the_migration_installs_the_function_the_models_declare() -> None:
    from app.models.dns import BLOCKLIST_REVISION_FUNCTION

    path = next(
        (pathlib.Path(__file__).resolve().parents[1] / "alembic" / "versions").glob(
            "b7e4a1c95f20_*.py"
        )
    )
    spec = importlib.util.spec_from_file_location("b7e4a1c95f20", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.FUNCTION == BLOCKLIST_REVISION_FUNCTION
