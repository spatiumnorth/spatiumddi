"""#6208: a delete of many addresses sends its deletes in batches. One flush is
one command to PostgreSQL, ``command_timeout`` bounds the command as a whole,
and past it nothing was deleted. #6277: the columns those deletes are looked up
by are indexed."""

from __future__ import annotations

import importlib.util
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.ipam import router
from app.models.audit import AuditLog
from app.models.base import Base
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress
from app.services.dns import record_ops
from tests.conftest import _test_engine
from tests.test_ipam_bulk_delete_set_based_6259 import _addresses, _call, _seed

_BATCH, _N = 3, 8


def test_every_key_into_an_address_or_a_record_is_indexed() -> None:
    """PostgreSQL looks each of these up for every row deleted; without an
    index that reads the whole table."""
    bare: list[str] = []
    for table in Base.metadata.tables.values():
        leading = {next(iter(i.columns)).name for i in table.indexes if len(i.columns)}
        leading |= {
            next(iter(c.columns)).name
            for c in table.constraints
            if type(c).__name__ in ("UniqueConstraint", "PrimaryKeyConstraint") and len(c.columns)
        }
        leading |= {c.name for c in table.columns if c.index or c.unique}
        for fk in table.foreign_keys:
            if fk.target_fullname.split(".")[0] in ("ip_address", "dns_record"):
                if fk.parent.name not in leading:
                    bare.append(f"{table.name}.{fk.parent.name}")
    assert bare == []


def test_the_migration_builds_the_indexes_the_models_declare() -> None:
    path = Path(__file__).parents[1] / "alembic" / "versions"
    spec = importlib.util.spec_from_file_location(
        "m6277", path / "a7c3e9f1b624_index_fks_of_address_and_record_delete.py"
    )
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    for name, table, column in migration.INDEXES:
        declared = {i.name: i for i in Base.metadata.tables[table].indexes}
        assert [c.name for c in declared[name].columns] == [column]
        where = declared[name].dialect_options["postgresql"]["where"]
        assert str(where) == f"{column} IS NOT NULL"


async def _setup(client: AsyncClient, db: AsyncSession) -> tuple[dict[str, str], str, list[str]]:
    """``_N`` addresses with a host record and an alias each."""
    h, subnet, _zone = await _seed(client, db)
    ids = await _addresses(client, db, h, subnet, 10, _N)
    for n, address_id in enumerate(ids):
        await _call(client, h, f"/ipam/addresses/{address_id}/aliases", {"name": f"www{n}"})
    return h, subnet, ids


async def _rows_per_delete(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    h: dict[str, str],
    path: str,
    body: Any,
) -> list[tuple[str, int]]:
    """``(table, rows)`` for every DELETE command of one request."""
    for module in (router, record_ops):
        monkeypatch.setattr(module, "DELETE_BATCH", _BATCH, raising=False)
    seen: list[tuple[str, int]] = []

    def _note(
        _conn: Any,
        cursor: Any,
        statement: str,
        parameters: Any,
        _context: Any,
        executemany: bool,
    ) -> None:
        words = statement.split()
        if words[:2] == ["DELETE", "FROM"]:
            seen.append((words[2], len(parameters) if executemany else cursor.rowcount))
            # A row to a statement keeps the zone locked for longer (#6208).
            if executemany and words[2] in ("dns_record", "ip_address"):
                seen.append((f"row by row: {words[2]}", 0))

    event.listen(_test_engine.sync_engine, "after_cursor_execute", _note)
    try:
        await _call(client, h, path, body)
    finally:
        event.remove(_test_engine.sync_engine, "after_cursor_execute", _note)
    return seen


def _totals(seen: list[tuple[str, int]]) -> Counter[str]:
    totals: Counter[str] = Counter()
    for table, rows in seen:
        totals[table] += rows
    return totals


async def _count(db: AsyncSession, model: Any, *where: Any) -> int:
    stmt = select(func.count()).select_from(model).where(*where)
    return await db.scalar(stmt.execution_options(include_deleted=True)) or 0


def _of(ids: list[str]) -> Any:
    """The records of these addresses (the subnet's gateway has one too)."""
    return DNSRecord.ip_address_id.in_([uuid.UUID(i) for i in ids])


async def _gone_and_audited(db: AsyncSession, ids: list[str]) -> None:
    db.expire_all()
    uids = [uuid.UUID(i) for i in ids]
    assert await _count(db, IPAddress, IPAddress.id.in_(uids)) == 0
    audited = await db.execute(
        select(AuditLog.resource_id).where(
            AuditLog.action == "delete", AuditLog.resource_type == "ip_address"
        )
    )
    assert sorted(audited.scalars()) == sorted(ids)


@pytest.mark.asyncio
async def test_bulk_delete_takes_no_more_rows_in_one_command(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, subnet, ids = await _setup(client, db_session)
    # A reservation on each, and the host record of each in the Trash, so
    # every kind of row the delete takes is there.
    group = DHCPServerGroup(name="g6208")
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=uuid.UUID(subnet), name="s", is_active=True)
    db_session.add(scope)
    await db_session.commit()
    for n in range(_N):
        await _call(
            client,
            h,
            f"/dhcp/scopes/{scope.id}/statics",
            {
                "ip_address": f"10.62.1.{10 + n}",
                "mac_address": f"aa:bb:cc:62:08:{n:02x}",
                "hostname": f"h{10 + n}",
            },
        )
    host = (DNSRecord.auto_generated.is_(True), DNSRecord.ip_alias.is_(False))
    await db_session.execute(
        update(DNSRecord)
        .where(*host)
        .values(deleted_at=func.now(), deletion_batch_id=uuid.uuid4())
        .execution_options(include_deleted=True)
    )
    await db_session.commit()
    trashed = await _count(db_session, DNSRecord, DNSRecord.deleted_at.is_not(None))
    records = await _count(db_session, DNSRecord, _of(ids))
    assert trashed >= _N and records >= 2 * _N
    assert await _count(db_session, DHCPStaticAssignment) == _N

    seen = await _rows_per_delete(
        client,
        monkeypatch,
        h,
        "/ipam/addresses/bulk-delete",
        {"ip_ids": ids, "permanent": True},
    )

    assert max(rows for _table, rows in seen) <= _BATCH, seen
    assert not [table for table, _rows in seen if table.startswith("row by row")]
    assert _totals(seen) == {
        "dns_record": records,
        "ip_address": _N,
        "dhcp_static_assignment": _N,
    }
    await _gone_and_audited(db_session, ids)
    assert await _count(db_session, DHCPStaticAssignment) == 0


@pytest.mark.asyncio
async def test_orphan_purge_takes_no_more_rows_in_one_command(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, subnet, ids = await _setup(client, db_session)
    await _call(client, h, "/ipam/addresses/bulk-delete", {"ip_ids": ids})
    withdrawn = await _count(db_session, DNSRecord, DNSRecord.ip_alias.is_(True))
    assert withdrawn == _N

    seen = await _rows_per_delete(
        client, monkeypatch, h, f"/ipam/subnets/{subnet}/orphans/purge", {"ip_ids": ids}
    )

    assert max(rows for _table, rows in seen) <= _BATCH, seen
    assert not [table for table, _rows in seen if table.startswith("row by row")]
    assert _totals(seen) == {"dns_record": withdrawn, "ip_address": _N}
    await _gone_and_audited(db_session, ids)


@pytest.mark.asyncio
async def test_a_batch_that_fails_leaves_every_row(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The batches are one transaction."""
    h, _subnet, ids = await _setup(client, db_session)
    records = await _count(db_session, DNSRecord, _of(ids))
    for module in (router, record_ops):
        monkeypatch.setattr(module, "DELETE_BATCH", _BATCH, raising=False)
    batches = 0

    def _fail_second(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        nonlocal batches
        if statement.startswith("DELETE FROM ip_address"):
            batches += 1
            if batches == 2:
                raise RuntimeError("second batch")

    event.listen(_test_engine.sync_engine, "before_cursor_execute", _fail_second)
    try:
        with pytest.raises(RuntimeError, match="second batch"):
            await client.post(
                "/api/v1/ipam/addresses/bulk-delete",
                headers=h,
                json={"ip_ids": ids, "permanent": True},
            )
    finally:
        event.remove(_test_engine.sync_engine, "before_cursor_execute", _fail_second)

    # Nothing of the first batch was committed.
    await db_session.rollback()
    uids = [uuid.UUID(i) for i in ids]
    assert await _count(db_session, IPAddress, IPAddress.id.in_(uids)) == _N
    assert await _count(db_session, DNSRecord, _of(ids)) == records
    assert await _count(db_session, AuditLog, AuditLog.action == "delete") == 0


@pytest.mark.asyncio
async def test_the_zone_of_a_record_deleted_in_a_set_is_marked(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bundle-dirty listener does not see a Core delete (``bundle_dirty``)."""
    h, _subnet, ids = await _setup(client, db_session)
    zones = set(
        (await db_session.execute(select(DNSRecord.zone_id).where(_of(ids)))).scalars().all()
    )
    marked: set[uuid.UUID] = set()
    real = router.mark_bundles_dirty

    async def _mark(db: AsyncSession, **kwargs: Any) -> Any:
        marked.update(kwargs.get("zone_ids", ()))
        return await real(db, **kwargs)

    monkeypatch.setattr(router, "mark_bundles_dirty", _mark)
    await _call(client, h, "/ipam/addresses/bulk-delete", {"ip_ids": ids, "permanent": True})
    assert zones and marked >= zones
