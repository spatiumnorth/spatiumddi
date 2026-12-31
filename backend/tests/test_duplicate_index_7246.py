"""Eleven indexes that exactly repeated a unique index are gone (#7246).

Runs the real migrations on scratch databases: the drop, its way back, the
refusal of a duplicate value before and after, a backup taken before the
change, and a guard that fails when the migrated schema gets a new exact copy.
"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import pathlib
import shutil
import uuid
import zipfile
from collections.abc import AsyncIterator
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
import pytest_asyncio

from app.core.schema_check import expected_alembic_head
from app.services.backup import restore
from tests.test_selective_restore_app_role_1693 import _archive, _pg_dump, _restore

_BACKEND = pathlib.Path(__file__).resolve().parents[1]
_URL = os.environ["DATABASE_URL"]
#: The head before the revisions of #7245 / #7246.
_BEFORE = "d2f8b6a4c917"
_DROP = "c3a8f5d1b649"

_path = next((_BACKEND / "alembic" / "versions").glob(f"{_DROP}_*.py"))
_spec = importlib.util.spec_from_file_location(_DROP, _path)
assert _spec is not None and _spec.loader is not None
_migration: ModuleType = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_migration)
DUPLICATES = _migration.DUPLICATES
_DROPPED = {d[0] for d in DUPLICATES}
_TWINS = {d[3] for d in DUPLICATES}

#: Exact copies #7246 did not cover: a unique index beside a unique constraint.
#: Do not add to this list; drop the new index instead.
KNOWN = {
    frozenset({"acme_account_username_key", "ix_acme_account_username"}),
    frozenset({"acme_account_subdomain_key", "ix_acme_account_subdomain"}),
    frozenset({"audit_forward_target_name_key", "ix_audit_forward_target_name"}),
}

_EXACT_COPIES = """
SELECT array_agg(i.relname::text)
  FROM pg_index x
  JOIN pg_class i ON i.oid = x.indexrelid
 WHERE i.relnamespace = 'public'::regnamespace
 GROUP BY x.indrelid, i.relam, x.indkey::text, x.indclass::text, x.indcollation::text,
          x.indoption::text, COALESCE(pg_get_expr(x.indpred, x.indrelid), ''),
          COALESCE(pg_get_expr(x.indexprs, x.indrelid), '')
HAVING count(*) > 1
"""


def _url(dbname: str) -> str:
    return urlunsplit(urlsplit(_URL)._replace(path=f"/{dbname}"))


def _dsn(url: str) -> str:
    return url.replace("+asyncpg", "")


async def _alembic(url: str, *args: str) -> None:
    proc = await asyncio.create_subprocess_exec(
        "alembic",
        *args,
        cwd=_BACKEND,
        env={**os.environ, "DATABASE_URL": url},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await proc.communicate()
    assert proc.returncode == 0, out.decode()[-3000:]


@pytest_asyncio.fixture
async def scratch() -> AsyncIterator[Any]:
    """Make empty databases; drop them afterwards."""
    admin = await asyncpg.connect(_dsn(_url("postgres")))
    made: list[str] = []

    async def make() -> str:
        name = f"ix7246_{uuid.uuid4().hex[:8]}"
        await admin.execute(f'CREATE DATABASE "{name}"')
        made.append(name)
        return _url(name)

    try:
        yield make
    finally:
        for name in made:
            await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        await admin.close()


async def _fetch(url: str, sql: str) -> list[Any]:
    conn = await asyncpg.connect(_dsn(url))
    try:
        return await conn.fetch(sql)
    finally:
        await conn.close()


async def _execute(url: str, sql: str) -> None:
    conn = await asyncpg.connect(_dsn(url))
    try:
        await conn.execute(sql)
    finally:
        await conn.close()


async def _indexes(url: str) -> set[str]:
    """Every valid index of the schema."""
    rows = await _fetch(
        url,
        "SELECT i.relname FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid "
        "WHERE i.relnamespace = 'public'::regnamespace AND x.indisvalid",
    )
    return {r[0] for r in rows}


def _stamped(archive: bytes, head: str) -> bytes:
    """The archive with the schema head its manifest records, as a real backup
    has: without one a full restore runs no migration."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(archive)) as src, zipfile.ZipFile(out, "w") as dst:
        for name in src.namelist():
            data = src.read(name)
            if name == "manifest.json":
                data = json.dumps({**json.loads(data), "schema_version": head}).encode()
            dst.writestr(name, data)
    return out.getvalue()


_SAMPLE = {
    "uuid": None,
    "text": "'x'",
    "character varying": "'x'",
    "integer": "1",
    "bigint": "1",
    "smallint": "1",
    "boolean": "false",
    "jsonb": "'{}'",
    "json": "'{}'",
    "inet": "'192.0.2.1'",
    "macaddr": "'02:00:00:00:00:01'",
    "timestamp with time zone": "now()",
    "bytea": "''",
    "double precision": "1",
    "numeric": "1",
}


async def _refusals(url: str) -> dict[str, str]:
    """For each table, what a second row with the same unique value is told."""
    conn = await asyncpg.connect(_dsn(url))
    out: dict[str, str] = {}
    try:
        for _index, table, columns, twin in DUPLICATES:
            required = await conn.fetch(
                "SELECT column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = $1 AND "
                "((is_nullable = 'NO' AND column_default IS NULL) OR column_name = ANY($2))",
                table,
                list(columns),
            )
            # Fixed values: the message quotes them, and is compared.
            fixed = {c: str(uuid.uuid5(uuid.NAMESPACE_DNS, c)) for c in columns}

            def _value(column: str, kind: str) -> str:
                if kind == "uuid":
                    return f"'{fixed.get(column) or uuid.uuid4()}'"
                return _SAMPLE.get(kind, "'x'")

            tx = conn.transaction()
            await tx.start()
            try:
                # No parent rows needed: only the unique check is under test.
                await conn.execute("SET LOCAL session_replication_role = replica")
                sql = []
                for _ in range(2):
                    names = ", ".join(f'"{r[0]}"' for r in required)
                    values = ", ".join(_value(r[0], r[1]) for r in required)
                    sql.append(f'INSERT INTO "{table}" ({names}) VALUES ({values})')
                await conn.execute(sql[0])
                with pytest.raises(asyncpg.UniqueViolationError) as refused:
                    await conn.execute(sql[1])
                assert refused.value.constraint_name == twin
                out[table] = str(refused.value)
            finally:
                await tx.rollback()
    finally:
        await conn.close()
    return out


async def test_the_migrated_schema_has_no_new_exact_copy_of_an_index(scratch: Any) -> None:
    url = await scratch()
    await _alembic(url, "upgrade", "head")
    copies = {frozenset(r[0]) for r in await _fetch(url, _EXACT_COPIES)}
    assert copies - KNOWN == set(), "an index repeats another one: drop it"


async def test_drop_and_way_back_keep_every_refusal(scratch: Any) -> None:
    url = await scratch()
    await _alembic(url, "upgrade", _BEFORE)
    assert _DROPPED | _TWINS <= await _indexes(url)
    before = await _refusals(url)
    assert len(before) == 11

    await _alembic(url, "upgrade", "head")
    after = await _indexes(url)
    assert not _DROPPED & after
    # The unique ones, the list index, and the DHCP copy whose twin is partial.
    assert _TWINS | {"ix_dns_blocklist_entry_list_id", "ix_dhcp_server_name"} <= after
    assert await _refusals(url) == before

    await _alembic(url, "downgrade", _BEFORE)
    assert _DROPPED | _TWINS <= await _indexes(url)
    await _alembic(url, "upgrade", "head")
    assert not _DROPPED & await _indexes(url)


async def test_an_index_without_its_twin_is_kept(scratch: Any) -> None:
    url = await scratch()
    await _alembic(url, "upgrade", _BEFORE)
    await _execute(url, "ALTER TABLE router DROP CONSTRAINT uq_router_name")
    # An index of that name that is not the same thing is not a twin either.
    await _execute(url, "ALTER TABLE vrf DROP CONSTRAINT uq_vrf_name")
    await _execute(url, "CREATE UNIQUE INDEX uq_vrf_name ON vrf (name) WHERE asn_id IS NULL")
    await _alembic(url, "upgrade", "head")
    assert _DROPPED & await _indexes(url) == {"ix_router_name", "ix_vrf_name"}


async def test_a_blocked_drop_waits_without_queueing_readers(scratch: Any) -> None:
    """A transaction that writes the table (a feed refresh) holds the drop up;
    reads and other writes go on meanwhile, and the upgrade then finishes."""
    url = await scratch()
    await _alembic(url, "upgrade", "b7e4a1c95f20")
    holder = await asyncpg.connect(_dsn(url))
    other = await asyncpg.connect(_dsn(url))
    try:
        tx = holder.transaction()
        await tx.start()
        await holder.execute("LOCK TABLE dns_blocklist_entry IN ROW EXCLUSIVE MODE")
        os.environ["MIGRATION_LOCK_TIMEOUT_SECONDS"] = "2"
        task = asyncio.create_task(_alembic(url, "upgrade", "head"))
        for _ in range(600):
            if await other.fetchval(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND pid <> pg_backend_pid() AND wait_event_type = 'Lock' "
                "AND query LIKE '%DROP INDEX CONCURRENTLY%'"
            ):
                break
            await asyncio.sleep(0.1)
        else:
            raise AssertionError("the drop never waited")
        await other.execute("SET lock_timeout = '1s'")
        await other.execute("SELECT count(*) FROM dns_blocklist_entry")
        await other.execute("DELETE FROM dns_blocklist_entry WHERE false")
        # Long enough for at least one timed-out attempt, so the retry runs.
        await asyncio.sleep(3)
        await tx.rollback()
        await task
    finally:
        os.environ.pop("MIGRATION_LOCK_TIMEOUT_SECONDS", None)
        await holder.close()
        await other.close()
    assert not _DROPPED & await _indexes(url)


@pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)
@pytest.mark.parametrize("sections", [(), ("dns",)])
async def test_a_backup_from_before_the_change_restores(
    scratch: Any, monkeypatch: pytest.MonkeyPatch, sections: tuple[str, ...]
) -> None:
    old = await scratch()
    await _alembic(old, "upgrade", _BEFORE)
    lid = uuid.uuid4()
    await _execute(
        old,
        f"INSERT INTO dns_blocklist (id, name, description, category, source_type, "
        f"feed_format, update_interval_hours, block_mode, enabled, entry_count) VALUES "
        f"('{lid}', 'old', '', 'custom', 'manual', 'hosts', 24, 'nxdomain', true, 1);"
        f"INSERT INTO dns_blocklist_entry (id, list_id, domain, entry_type, source, is_wildcard) "
        f"VALUES (gen_random_uuid(), '{lid}', 'old.test', 'block', 'manual', false)",
    )
    archive = _stamped(_archive(await _pg_dump(old)), _BEFORE)

    # A full restore lands on an upgraded install; so does a selective one.
    live = await scratch()
    await _alembic(live, "upgrade", "head")
    outcome = await _restore(live, archive, monkeypatch, sections)
    assert isinstance(outcome, restore.RestoreOutcome)
    assert outcome.migration is not None
    if sections:
        # A selective restore brings the archive's alembic_version onto the
        # newer schema; the upgrade finds it already there and stamps head, as
        # after any release that adds a table (#1233).
        assert outcome.migration.state == "auto_recovered", outcome.migration
    else:
        assert outcome.migration.state == "upgraded", outcome.migration

    assert [r[0] for r in await _fetch(live, "SELECT domain FROM dns_blocklist_entry")] == [
        "old.test"
    ]
    assert not _DROPPED & await _indexes(live)
    assert _TWINS <= await _indexes(live)
    version = [r[0] for r in await _fetch(live, "SELECT version_num FROM alembic_version")]
    head, _ = expected_alembic_head()
    assert version == [head]
    # The triggers of #7245 are there and record a change.
    revisions = "SELECT revision FROM dns_blocklist_revision"
    was = {r[0] for r in await _fetch(live, revisions)}
    await _execute(live, "DELETE FROM dns_blocklist_entry")
    now = {r[0] for r in await _fetch(live, revisions)}
    assert now - was
