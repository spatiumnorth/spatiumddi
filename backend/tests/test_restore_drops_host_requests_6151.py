"""A restore does not bring a one-time host request back (#6151).

The pre-upgrade snapshot is taken while the upgrade is scheduled, so its
appliance row still asks for it. Putting the snapshot back after a rollback
(#5101) handed that request to the restored release's supervisor, which staged
the upgrade again and armed it for the next boot.

These run the real replay (``pg_dump`` / ``pg_restore`` / ``psql``): the test
database is archived with requests pending and replayed into a scratch one.
"""

from __future__ import annotations

import hashlib
import shutil
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import Appliance
from app.models.system_upgrade import SystemUpgradeRun
from app.services.backup import host_intents, restore
from app.services.backup.migrations import MigrationOutcome
from tests.test_restore_clears_newer_schema import (
    _URL,
    _create_db,
    _drop_db,
    _dsn,
    _pg_dump,
    _url_for,
)

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)

_TEST_DB = _URL.rsplit("/", 1)[1]
_IMAGE = "https://cp/api/v1/appliance/upgrade-images/x/raw.xz?t=y#a=0123456789ab"
_MODEL_COLUMNS = set(Appliance.__table__.columns.keys())
_HAS_TRIAL = "trial_approval" in _MODEL_COLUMNS


async def _seed_pending_requests(db: AsyncSession) -> None:
    """An appliance with every kind of one-time request pending, plus the
    standing configuration a restore must keep, and two upgrade runs."""
    der = uuid.uuid4().bytes
    # #6071's column, seeded where the model has it.
    newer = {"trial_approval": {"version": "1.1.1", "boot_id": None}} if _HAS_TRIAL else {}
    db.add(
        Appliance(
            **newer,
            hostname="node1",
            public_key_der=der,
            public_key_fingerprint=hashlib.sha256(der).hexdigest(),
            state="approved",
            installed_appliance_version="1.1.0",
            assigned_roles=["dns-bind9"],
            desired_cluster_role="member",
            desired_appliance_version="1.1.1",
            desired_slot_image_url=_IMAGE,
            desired_slot_image_sha256="a" * 64,
            desired_slot_image_tls_insecure=True,
            desired_next_boot_slot="slot_b",
            desired_default_slot="slot_b",
            reboot_requested=True,
            reboot_requested_at=datetime.now(UTC),
            reboot_requested_boot_id="boot-1",
            clear_upgrade_requested=True,
            clear_upgrade_requested_at=datetime.now(UTC),
            desired_restore_snapshot="etcd-snapshot-1",
        )
    )
    for state in ("running", "halted"):
        db.add(SystemUpgradeRun(kind="cluster_rolling", state=state, target_version="1.1.1"))
    await db.commit()


def _assert_answer_names_the_requests(warnings: list[str]) -> None:
    said = "\n".join(warnings)
    for label in (
        "OS upgrade",
        "Boot once",
        "set default slot",
        *(["trial boot approval"] if _HAS_TRIAL else []),
        "reboot",
        "clear failed upgrade",
        "etcd snapshot restore",
    ):
        assert f"{label} on node1" in said
    assert "rolling upgrade to 1.1.1" in said
    assert "Could not drop" not in said


@pytest.fixture
async def scratch() -> AsyncIterator[str]:
    name = await _create_db("SELECT 1")
    try:
        yield name
    finally:
        await _drop_db(name)


async def _restored(dbname: str) -> tuple[dict, dict[str, str]]:
    conn = await asyncpg.connect(_dsn(_url_for(dbname)))
    try:
        row = dict(await conn.fetchrow("SELECT * FROM appliance"))
        runs = {
            r["state"]: r["last_error"] or ""
            for r in await conn.fetch("SELECT state, last_error FROM system_upgrade_run")
        }
        return row, runs
    finally:
        await conn.close()


def _assert_requests_dropped(row: dict, runs: dict[str, str]) -> None:
    pending = {
        column: row[column]
        for column in host_intents.APPLIANCE_REQUEST_COLUMNS
        if row.get(column) not in (None, False)
    }
    assert pending == {}
    # What the node is, and is configured to do, is the archive's. A pending
    # promote is not (#6256).
    assert row["installed_appliance_version"] == "1.1.0"
    assert row["desired_cluster_role"] is None
    assert "dns-bind9" in row["assigned_roles"]
    # A running rolling upgrade is not resumed; a halted one waits for the operator.
    assert set(runs) == {"aborted", "halted"}
    assert "database restore" in runs["aborted"]


@pytest.mark.asyncio
async def test_the_put_back_does_not_bring_the_scheduled_upgrade_back(
    db_session: AsyncSession, scratch: str, tmp_path: Path, monkeypatch
) -> None:
    """Through the real ``apply_backup_restore``, as the put-back calls it."""
    await _seed_pending_requests(db_session)
    dump = tmp_path / "pre-upgrade.dump"
    await _pg_dump(_TEST_DB, dump, "custom")

    manifest = {"format_version": next(iter(restore.SUPPORTED_FORMAT_VERSIONS))}
    monkeypatch.setattr(
        restore,
        "extract_archive_members",
        lambda _b: (manifest, dump.read_bytes(), "custom", b"enc"),
    )
    monkeypatch.setattr(restore, "decrypt_secrets", lambda *_a, **_k: {})
    monkeypatch.setattr(restore, "schema_direction_error", lambda _v: None)

    async def _no_safety_dump(_db):
        return None

    async def _never_migrates(**_k) -> MigrationOutcome:
        raise AssertionError("a put-back does not migrate")

    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _no_safety_dump)
    monkeypatch.setattr(restore, "maybe_upgrade_after_restore", _never_migrates)

    async def _put_back():
        return await restore.apply_backup_restore(
            db_session,
            db_url=_url_for(scratch),
            archive_bytes=b"zip",
            passphrase="hunter2hunter2",
            confirmation_phrase=restore.CONFIRM_PHRASE,
            put_back=True,
        )

    await _put_back()
    _assert_requests_dropped(*await _restored(scratch))

    # The answer says what was left out, and on which node.
    outcome = await _put_back()
    _assert_answer_names_the_requests(outcome.warnings)


@pytest.mark.asyncio
async def test_a_plain_archive_drops_them_too(
    db_session: AsyncSession, scratch: str, tmp_path: Path
) -> None:
    await _seed_pending_requests(db_session)
    dump = tmp_path / "old.sql"
    await _pg_dump(_TEST_DB, dump, "plain")

    _assert_answer_names_the_requests(await restore._run_psql(dump, _url_for(scratch)))

    _assert_requests_dropped(*await _restored(scratch))


@pytest.mark.asyncio
async def test_an_archive_without_the_newer_columns_still_restores(
    scratch: str, tmp_path: Path
) -> None:
    """A put-back leaves the schema as old as the archive, so the columns are
    read from the database rather than assumed."""
    source = await _create_db(
        "CREATE TABLE appliance (hostname text, desired_appliance_version text, "
        "reboot_requested boolean NOT NULL DEFAULT false);"
        "INSERT INTO appliance VALUES ('node1', '1.1.1', true);"
    )
    dump = tmp_path / "older.dump"
    try:
        await _pg_dump(source, dump, "custom")
    finally:
        await _drop_db(source)

    said = await restore._run_pg_restore(dump, _url_for(scratch))

    assert [w for w in said if "OS upgrade on node1; reboot on node1" in w]
    assert [w for w in said if "check the next boot slot before you reboot" in w]
    conn = await asyncpg.connect(_dsn(_url_for(scratch)))
    try:
        row = dict(await conn.fetchrow("SELECT * FROM appliance"))
    finally:
        await conn.close()
    assert row == {
        "hostname": "node1",
        "desired_appliance_version": None,
        "reboot_requested": False,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(("tables", "left"), [(["other"], "1.1.1"), (["other", "appliance"], None)])
async def test_a_selective_restore_only_touches_the_tables_it_reloads(
    tmp_path: Path, tables: list[str], left: str | None
) -> None:
    schema = (
        "CREATE TABLE other (id integer PRIMARY KEY);"
        "CREATE TABLE appliance (id integer PRIMARY KEY, desired_appliance_version text);"
        "INSERT INTO appliance VALUES (1, '1.1.1');"
    )
    source = await _create_db(schema)
    dest = await _create_db(schema)
    dump = tmp_path / "selective.dump"
    try:
        await _pg_dump(source, dump, "custom")
        await restore._run_selective_restore(dump, _url_for(dest), tables)
        conn = await asyncpg.connect(_dsn(_url_for(dest)))
        try:
            assert await conn.fetchval("SELECT desired_appliance_version FROM appliance") == left
        finally:
            await conn.close()
    finally:
        await _drop_db(source)
        await _drop_db(dest)


@pytest.mark.asyncio
async def test_nothing_pending_adds_no_warning(
    db_session: AsyncSession, scratch: str, tmp_path: Path
) -> None:
    """An appliance restore with nothing pending has nothing to say: a warning
    keeps the restore dialog open and reads as an action to take."""
    der = uuid.uuid4().bytes
    db_session.add(
        Appliance(
            hostname="node1",
            public_key_der=der,
            public_key_fingerprint=hashlib.sha256(der).hexdigest(),
            state="approved",
        )
    )
    db_session.add(SystemUpgradeRun(kind="cluster_rolling", state="succeeded", target_version="1"))
    await db_session.commit()
    dump = tmp_path / "quiet.dump"
    await _pg_dump(_TEST_DB, dump, "custom")

    assert await restore._run_pg_restore(dump, _url_for(scratch)) == []


@pytest.mark.asyncio
async def test_a_cleanup_that_fails_keeps_the_restore_and_says_so(
    scratch: str, tmp_path: Path
) -> None:
    """The requests are an add-on to the restore: a schema the cleanup cannot
    write (here a column with no default to go back to, and a run table without
    the columns it sets) must not lose the restore, or be silent."""
    source = await _create_db(
        "CREATE TABLE appliance (hostname text, reboot_requested boolean NOT NULL);"
        "INSERT INTO appliance VALUES ('node1', true);"
        "CREATE TABLE system_upgrade_run (state text, target_version text);"
        "INSERT INTO system_upgrade_run VALUES ('running', '1.1.1');"
    )
    dump = tmp_path / "odd.dump"
    try:
        await _pg_dump(source, dump, "custom")
    finally:
        await _drop_db(source)

    said = await restore._run_pg_restore(dump, _url_for(scratch))

    assert len(said) == 1
    assert said[0].startswith("Could not drop the requests")
    conn = await asyncpg.connect(_dsn(_url_for(scratch)))
    try:
        assert await conn.fetchval("SELECT hostname FROM appliance") == "node1"
        assert await conn.fetchval("SELECT state FROM system_upgrade_run") == "running"
    finally:
        await conn.close()


def test_every_listed_column_is_on_the_model() -> None:
    """The replay skips a column the database does not have, so a misspelt or
    renamed one would be skipped without a word. ``trial_approval`` is #6071's,
    listed ahead of the model so that either merge order drops it."""
    assert set(host_intents.APPLIANCE_REQUEST_COLUMNS) - _MODEL_COLUMNS <= {"trial_approval"}
    assert set(host_intents._REQUEST_LABELS) <= set(host_intents.APPLIANCE_REQUEST_COLUMNS)


def test_the_armed_slot_is_only_named_for_an_upgrade() -> None:
    marker = host_intents._MARKER
    upgrade = host_intents.restore_warnings(f"NOTICE:  {marker}-dropped: OS upgrade on node1\n")
    reboot = host_intents.restore_warnings(f"NOTICE:  {marker}-dropped: reboot on node1\n")
    assert len(upgrade) == len(reboot) == 1
    assert "next boot slot" in upgrade[0]
    assert "next boot slot" not in reboot[0]
