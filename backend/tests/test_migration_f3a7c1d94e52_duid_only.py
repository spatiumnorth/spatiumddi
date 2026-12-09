"""#3900 — migration ``f3a7c1d94e52`` on the data an upgraded install holds.

Reservations have carried a DUID since #368, unvalidated and with no
uniqueness. The revision builds a unique index on ``(scope_id, duid)`` and the
new code compares DUIDs in their canonical form, so the upgrade has to bring
the stored values into that shape first, and has to give the IPAM row the DUID
its linked reservation already carries: the IPAM-to-DHCP sync mirrors the
row's DUID to the reservation, so a row left without one would clear it on its
first edit.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import uuid
from collections.abc import AsyncGenerator, Callable
from types import ModuleType

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

_REVISION = "f3a7c1d94e52"
_FILE = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / f"{_REVISION}_dhcp_static_duid_only.py"
)

SCOPE = uuid.UUID("00000000-0000-0000-0000-0000000000a1")
OTHER_SCOPE = uuid.UUID("00000000-0000-0000-0000-0000000000a2")
CANON = "00:01:00:01:2a:3b:4c:5d:aa:bb:cc:dd:ee:01"


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"migration_{_REVISION}", _FILE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
async def schema() -> AsyncGenerator[tuple[AsyncEngine, str], None]:
    """The two tables as the previous revision leaves them (the columns the
    revision reads or writes)."""
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    name = f"m3900_{uuid.uuid4().hex[:8]}"
    async with engine.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{name}"'))
        await conn.execute(
            text(
                f'CREATE TABLE "{name}".dhcp_static_assignment ('
                "id uuid PRIMARY KEY, scope_id uuid NOT NULL, ip_address inet NOT NULL, "
                "mac_address macaddr NOT NULL, duid varchar(255), ip_address_id uuid, "
                "created_at timestamptz NOT NULL, deleted_at timestamptz)"
            )
        )
        await conn.execute(
            text(
                f'CREATE TABLE "{name}".ip_address ('
                "id uuid PRIMARY KEY, address inet NOT NULL, static_assignment_id varchar(255))"
            )
        )
    try:
        yield engine, name
    finally:
        async with engine.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{name}" CASCADE'))
        await engine.dispose()


async def _apply(engine: AsyncEngine, schema: str, step: Callable[[], None]) -> None:
    async with engine.begin() as conn:
        await conn.execute(text(f'SET LOCAL search_path TO "{schema}"'))

        def _run(sync_conn) -> None:  # type: ignore[no-untyped-def]
            with Operations.context(MigrationContext.configure(sync_conn)):
                step()

        await conn.run_sync(_run)


async def _static(
    engine: AsyncEngine,
    schema: str,
    *,
    duid: str | None,
    scope: uuid.UUID = SCOPE,
    age: int = 0,
    ip_address_id: uuid.UUID | None = None,
    deleted: bool = False,
) -> uuid.UUID:
    sid = uuid.uuid4()
    async with engine.begin() as conn:
        await conn.execute(
            text(
                f'INSERT INTO "{schema}".dhcp_static_assignment '
                "(id, scope_id, ip_address, mac_address, duid, ip_address_id, created_at, "
                "deleted_at) VALUES (:id, :scope, :ip, :mac, :duid, :ipid, "
                "now() - make_interval(mins => :age), "
                "CASE WHEN :deleted THEN now() ELSE NULL END)"
            ),
            {
                "id": sid,
                "scope": scope,
                "ip": f"2001:db8::{age + 1:x}",
                "mac": f"aa:bb:cc:00:00:{age + 1:02x}",
                "duid": duid,
                "ipid": ip_address_id,
                "age": age,
                "deleted": deleted,
            },
        )
    return sid


async def _duids(engine: AsyncEngine, schema: str) -> dict[uuid.UUID, str | None]:
    async with engine.connect() as conn:
        rows = await conn.execute(text(f'SELECT id, duid FROM "{schema}".dhcp_static_assignment'))
        return {r[0]: r[1] for r in rows}


def test_the_revision_follows_the_release_head() -> None:
    m = _migration()
    assert (m.revision, m.down_revision) == (_REVISION, "c3d8a41f7b52")


@pytest.mark.asyncio
async def test_upgrade_canonicalises_stored_duids_and_blanks(schema) -> None:
    engine, name = schema
    upper = await _static(engine, name, duid="00:01:00:01:2A:3B:4C:5D:AA:BB:CC:DD:EE:01", age=1)
    bare = await _static(engine, name, duid="000100012a3b4c5daabbccddee02", age=2)
    dashed = await _static(engine, name, duid=" 00-01-00-01-2a-3b ", age=3)
    blank = await _static(engine, name, duid="  ", age=4)
    junk = await _static(engine, name, duid="not-a-duid", age=5)

    await _apply(engine, name, _migration().upgrade)

    got = await _duids(engine, name)
    assert got[upper] == CANON
    assert got[bare] == "00:01:00:01:2a:3b:4c:5d:aa:bb:cc:dd:ee:02"
    assert got[dashed] == "00:01:00:01:2a:3b"
    assert got[blank] is None
    assert got[junk] == "not-a-duid"  # left for the API to refuse on edit


@pytest.mark.asyncio
async def test_upgrade_keeps_the_oldest_of_a_scopes_duplicate_duids(schema) -> None:
    """Two spellings of one DUID in a scope fold to one canonical value; the
    unique index could not be built over them, so the newer row drops its DUID
    and stays reserved by its MAC."""
    engine, name = schema
    oldest = await _static(engine, name, duid=CANON, age=9)
    newer = await _static(engine, name, duid=CANON.upper().replace(":", ""), age=3)
    other_scope = await _static(engine, name, duid=CANON, scope=OTHER_SCOPE, age=2)
    trashed = await _static(engine, name, duid=CANON, age=1, deleted=True)

    await _apply(engine, name, _migration().upgrade)

    got = await _duids(engine, name)
    assert got[oldest] == CANON
    assert got[newer] is None
    assert got[other_scope] == CANON
    assert got[trashed] == CANON  # outside the partial index


@pytest.mark.asyncio
async def test_upgrade_gives_a_linked_ipam_row_its_reservations_duid(schema) -> None:
    engine, name = schema
    by_fk, by_backlink, v4 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await _static(engine, name, duid=CANON, age=1, ip_address_id=by_fk)
    linked = await _static(engine, name, duid="00:03:00:01:aa:bb:cc:dd:ee:02", age=2)
    async with engine.begin() as conn:
        await conn.execute(
            text(
                f'INSERT INTO "{name}".ip_address (id, address, static_assignment_id) VALUES '
                "(:a, '2001:db8::2', NULL), (:b, '2001:db8::3', :sid), (:c, '10.0.0.5', NULL)"
            ),
            {"a": by_fk, "b": by_backlink, "sid": str(linked), "c": v4},
        )

    await _apply(engine, name, _migration().upgrade)

    async with engine.connect() as conn:
        rows = dict((await conn.execute(text(f'SELECT id, duid FROM "{name}".ip_address'))).all())
    assert rows[by_fk] == CANON
    assert rows[by_backlink] == "00:03:00:01:aa:bb:cc:dd:ee:02"
    assert rows[v4] is None


@pytest.mark.asyncio
async def test_upgrade_takes_a_130_octet_duid_and_downgrade_narrows_back(schema) -> None:
    engine, name = schema
    m = _migration()
    await _apply(engine, name, m.upgrade)
    long_duid = ":".join(["00", "02"] + ["ab"] * 128)
    sid = await _static(engine, name, duid=long_duid, age=1)
    assert (await _duids(engine, name))[sid] == long_duid

    await _apply(engine, name, m.downgrade)
    assert (await _duids(engine, name))[sid] is None
