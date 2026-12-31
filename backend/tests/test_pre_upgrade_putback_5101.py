"""Putting the pre-upgrade snapshot back after an acknowledged rollback (#5101, step 2)."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import uuid
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.db import AsyncSessionLocal
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.appliance import slot as slot_service
from app.services.appliance.slot import SlotStatus
from app.services.backup import pre_upgrade, pre_upgrade_putback, restore
from app.services.backup.archive import _pg_env_from_url
from app.services.backup.crypto import encrypt_secrets
from app.services.upgrades import schema_rollback as sr

# The step-up in front of these routes is covered by test_backup_confirmation.py.
pytestmark = pytest.mark.usefixtures("backup_confirmed")

URL = "/api/v1/backup/pre-upgrade-snapshot/put-back"
NAME = "pre-upgrade-aaa111-20261130T100000Z.zip"
FROM, TO = "aaa111", "bbb222"
CREATED = "2026-11-30T10:00:00+00:00"

_needs_pg_tools = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)


def _write_snapshot(d: Path, name: str = NAME, *, dump: bool = True, info: dict | None = None):
    d.mkdir(parents=True, exist_ok=True)
    manifest = {
        "format": "spatiumddi-backup",
        "pre_upgrade": (
            info
            if info is not None
            else {
                "from_head": FROM,
                "to_head": TO,
                "from_version": "1.0.1",
                "to_version": "1.0.2",
                "created_at": CREATED,
            }
        ),
    }
    with zipfile.ZipFile(d / name, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        if dump:
            zf.writestr("database.dump", b"x")


def _slots(booted: str | None, *, appliance: bool = True) -> SlotStatus:
    return SlotStatus(
        appliance_mode=appliance,
        current_slot="slot_a",
        durable_default="slot_a",
        is_trial_boot=False,
        upgrade_state="ready",
        upgrade_state_at=None,
        log_tail="",
        slot_a_version=booted,
        slot_b_version="1.0.2",
    )


@pytest.fixture
def rolled_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The state an acknowledged rollback leaves: snapshot on disk, database at
    its ``to_head``, 1.0.1 (built with its ``from_head``) booted, 1.0.2 serving."""
    d = tmp_path / "backups" / "pre-upgrade"
    _write_snapshot(d)
    monkeypatch.setattr(pre_upgrade, "SNAPSHOT_DIR", d)
    monkeypatch.setattr(settings, "version", "1.0.2")
    monkeypatch.setattr(slot_service, "get_slot_status", lambda: _slots("1.0.1"))
    monkeypatch.setattr(sr, "_bundled_heads", lambda: {"1.0.1": FROM, "1.0.2": TO})

    async def revision(_db: Any) -> str:
        return TO

    monkeypatch.setattr(sr, "_database_revision", revision)
    return d


async def _admin(db: AsyncSession, *, superadmin: bool = True) -> dict[str, str]:
    u = User(
        username=f"pb{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="pb",
        hashed_password=hash_password("x" * 12),
        is_superadmin=superadmin,
    )
    db.add(u)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


def _body(**over: Any) -> dict[str, Any]:
    return {"confirm_filename": NAME, "acknowledge_changes_lost": True, **over}


# ── the preconditions, each a 409 with a code ────────────────────────


async def test_superadmin_only(client: AsyncClient, db_session: AsyncSession, rolled_back):
    resp = await client.post(URL, headers=await _admin(db_session, superadmin=False), json=_body())
    assert resp.status_code == 403, resp.text


async def test_typed_confirmation_is_required(
    client: AsyncClient, db_session: AsyncSession, rolled_back
):
    h = await _admin(db_session)
    assert (await client.post(URL, headers=h, json={})).status_code == 422
    r = await client.post(URL, headers=h, json=_body(acknowledge_changes_lost=False))
    assert r.status_code == 422, r.text
    r = await client.post(URL, headers=h, json={"confirm_filename": NAME})
    assert r.status_code == 422, r.text
    r = await client.post(URL, headers=h, json=_body(confirm_filename="pre-upgrade-other.zip"))
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == "confirmation_mismatch"


async def _refused(client: AsyncClient, db: AsyncSession, code: str) -> dict[str, Any]:
    r = await client.post(URL, headers=await _admin(db), json=_body())
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == code, r.text
    return r.json()["detail"]


async def test_refused_without_a_snapshot(client, db_session, rolled_back):
    (rolled_back / NAME).unlink()
    await _refused(client, db_session, "no_pre_upgrade_snapshot")


async def test_refused_for_an_incomplete_snapshot(client, db_session, rolled_back):
    (rolled_back / NAME).unlink()
    _write_snapshot(rolled_back, dump=False)
    await _refused(client, db_session, "pre_upgrade_snapshot_incomplete")


async def test_refused_when_the_database_is_not_at_the_snapshot_head(
    client, db_session, rolled_back, monkeypatch
):
    async def revision(_db: Any) -> str:
        return "ccc333"

    monkeypatch.setattr(sr, "_database_revision", revision)
    d = await _refused(client, db_session, "database_not_at_snapshot_head")
    assert d["database_revision"] == "ccc333"


async def test_refused_when_the_booted_release_is_unknown(
    client, db_session, rolled_back, monkeypatch
):
    monkeypatch.setattr(slot_service, "get_slot_status", lambda: _slots(None))
    await _refused(client, db_session, "booted_release_unknown")
    monkeypatch.setattr(slot_service, "get_slot_status", lambda: _slots("1.0.1", appliance=False))
    await _refused(client, db_session, "booted_release_unknown")
    # a booted release whose head nothing records cannot be told
    monkeypatch.setattr(slot_service, "get_slot_status", lambda: _slots("0.0.0-nightly-1+abc"))
    await _refused(client, db_session, "booted_release_unknown")


async def test_refused_on_a_normal_install(client, db_session, rolled_back, monkeypatch):
    # the host booted the release that is serving: never rolled back
    monkeypatch.setattr(slot_service, "get_slot_status", lambda: _slots("1.0.2"))
    await _refused(client, db_session, "not_rolled_back")


async def test_refused_when_the_booted_release_is_not_the_snapshots(
    client, db_session, rolled_back, monkeypatch
):
    monkeypatch.setattr(sr, "_bundled_heads", lambda: {"1.0.1": "zzz999", "1.0.2": TO})
    d = await _refused(client, db_session, "booted_release_mismatch")
    assert d["booted_head"] == "zzz999" and d["snapshot_from_head"] == FROM


async def test_booted_head_falls_back_to_the_release_recorded_row(
    client, db_session, rolled_back, monkeypatch
):
    """A release cut after this build's bundle (1.0.1 was absent from it) is
    known by the row it recorded itself; with neither, the put-back refuses."""
    from app.models.release_schema import ReleaseSchemaHead

    monkeypatch.setattr(sr, "_bundled_heads", lambda: {"1.0.2": TO})
    await _refused(client, db_session, "booted_release_unknown")

    db_session.add(ReleaseSchemaHead(version="1.0.1", alembic_head=FROM))
    await db_session.commit()

    async def fake_apply(db: Any, **kw: Any) -> restore.RestoreOutcome:
        return restore.RestoreOutcome(
            manifest={}, pre_restore_path="/x", secrets_payload_keys=[], duration_ms=1
        )

    monkeypatch.setattr(pre_upgrade_putback, "apply_backup_restore", fake_apply)
    r = await client.post(URL, headers=await _admin(db_session), json=_body())
    assert r.status_code == 200, r.text


async def test_refused_during_an_upgrade(client, db_session, rolled_back, monkeypatch):
    from fastapi import HTTPException

    async def busy(*_a: Any, **_k: Any) -> None:
        raise HTTPException(409, "an upgrade is in flight")

    import app.services.upgrades.safety as safety

    monkeypatch.setattr(safety, "assert_no_upgrade_in_flight", busy)
    r = await client.post(URL, headers=await _admin(db_session), json=_body())
    assert r.status_code == 409


# ── the put-back itself ──────────────────────────────────────────────


async def test_put_back_runs_the_restore_without_migrate_or_rewrap(
    client, db_session, rolled_back, monkeypatch
):
    seen: dict[str, Any] = {}

    async def fake_apply(db: Any, **kw: Any) -> restore.RestoreOutcome:
        seen.update(kw)
        return restore.RestoreOutcome(
            manifest={}, pre_restore_path="/x", secrets_payload_keys=[], duration_ms=7
        )

    monkeypatch.setattr(pre_upgrade_putback, "apply_backup_restore", fake_apply)
    r = await client.post(URL, headers=await _admin(db_session), json=_body())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["snapshot"] == NAME and body["snapshot_created_at"] == CREATED
    assert (body["from_head"], body["to_head"]) == (FROM, TO)
    assert seen["put_back"] is True
    assert seen["passphrase"] == pre_upgrade.PASSPHRASE
    assert seen["archive_bytes"] == (rolled_back / NAME).read_bytes()
    # the audit row is written after the replay, into the live database
    async with AsyncSessionLocal() as s:
        row = (
            await s.execute(select(AuditLog).where(AuditLog.action == "pre_upgrade_put_back"))
        ).scalar_one()
        assert row.resource_display == NAME and row.new_value["to_head"] == TO


async def test_put_back_failure_is_a_409(client, db_session, rolled_back, monkeypatch):
    async def boom(db: Any, **kw: Any) -> Any:
        raise restore.BackupRestoreError("another restore is already in progress")

    monkeypatch.setattr(pre_upgrade_putback, "apply_backup_restore", boom)
    r = await client.post(URL, headers=await _admin(db_session), json=_body())
    assert r.status_code == 409 and r.json()["detail"]["code"] == "put_back_failed"


def _url_for(dbname: str) -> str:
    return urlunsplit(urlsplit(os.environ["DATABASE_URL"])._replace(path=f"/{dbname}"))


def _dsn(url: str) -> str:
    return url.replace("+asyncpg", "")


async def _create_db(sql: str) -> str:
    name = f"spatiumddi_test_pb5101_{uuid.uuid4().hex[:10]}"
    admin = await asyncpg.connect(_dsn(_url_for("postgres")))
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
    finally:
        await admin.close()
    conn = await asyncpg.connect(_dsn(_url_for(name)))
    try:
        await conn.execute(sql)
    finally:
        await conn.close()
    return name


async def _drop_db(name: str) -> None:
    admin = await asyncpg.connect(_dsn(_url_for("postgres")))
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        await admin.close()


async def _fetch(url: str, sql: str, *args: Any) -> list[Any]:
    conn = await asyncpg.connect(_dsn(url))
    try:
        return list(await conn.fetch(sql, *args))
    finally:
        await conn.close()


_OLD = """
CREATE TABLE alembic_version (version_num varchar(32) PRIMARY KEY);
INSERT INTO alembic_version VALUES ('aaa111');
CREATE TABLE widget (id integer PRIMARY KEY, name text NOT NULL);
INSERT INTO widget VALUES (1, 'before-the-upgrade');
"""
_NEW = """
CREATE TABLE alembic_version (version_num varchar(32) PRIMARY KEY);
INSERT INTO alembic_version VALUES ('bbb222');
CREATE TABLE widget (id integer PRIMARY KEY, name text NOT NULL, colour text);
INSERT INTO widget VALUES (1, 'after-the-upgrade', 'red');
CREATE TABLE added_by_the_upgrade (id integer PRIMARY KEY);
"""


@_needs_pg_tools
async def test_real_put_back_replays_in_one_transaction_under_the_lock(
    monkeypatch, tmp_path: Path
) -> None:
    """A real replay into a scratch database at the newer schema: it ends at the
    snapshot's head, nothing migrates or rewraps afterwards, and the restore lock
    is still held when the first step after the commit runs."""
    source = await _create_db(_OLD)
    dest = await _create_db(_NEW)
    dest_url = _url_for(dest)
    seen: dict[str, Any] = {}
    try:
        dump = tmp_path / "database.dump"
        pg_env, _ = _pg_env_from_url(_url_for(source))
        proc = await asyncio.create_subprocess_exec(
            "pg_dump",
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            f"--file={dump}",
            env={**os.environ, **pg_env},
            stderr=asyncio.subprocess.PIPE,
        )
        _, err = await proc.communicate()
        assert proc.returncode == 0, err.decode()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", json.dumps({"format_version": 2, "dump_format": "custom"}))
            zf.write(dump, arcname="database.dump")
            zf.writestr("secrets.enc", encrypt_secrets({}, passphrase=pre_upgrade.PASSPHRASE))

        async def holders() -> int:
            rows = await _fetch(
                dest_url,
                # This database's only: pg_locks lists the whole server's, and
                # another worker may be running a restore in its own database.
                "SELECT 1 FROM pg_locks WHERE locktype='advisory' AND granted "
                "AND ((classid::bigint << 32) | objid::bigint) = $1 "
                "AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
                restore._RESTORE_LOCK_KEY,
            )
            return len(rows)

        real_end = restore._end_restored_sessions

        async def end_sessions(url: str) -> int:
            # The first step after the replay's commit.
            seen["head_after_commit"] = (
                await _fetch(dest_url, "SELECT version_num FROM alembic_version")
            )[0][0]
            seen["lock_held"] = await holders()
            return await real_end(url)

        async def no_migrate(**_k: Any) -> Any:
            raise AssertionError("a migrate-up ran after the put-back")

        async def no_rewrap(**_k: Any) -> Any:
            raise AssertionError("the key rewrap ran after the put-back")

        async def safety_dump(db: Any) -> None:
            return None

        monkeypatch.setattr(restore, "_end_restored_sessions", end_sessions)
        monkeypatch.setattr(restore, "maybe_upgrade_after_restore", no_migrate)
        monkeypatch.setattr(restore, "rewrap_secrets", no_rewrap)
        monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", safety_dump)

        async with AsyncSessionLocal() as db:
            await restore.apply_backup_restore(
                db,
                archive_bytes=buf.getvalue(),
                passphrase=pre_upgrade.PASSPHRASE,
                confirmation_phrase=restore.CONFIRM_PHRASE,
                db_url=dest_url,
                put_back=True,
            )

        assert seen == {"head_after_commit": "aaa111", "lock_held": 1}
        assert [
            r[0] for r in await _fetch(dest_url, "SELECT version_num FROM alembic_version")
        ] == ["aaa111"]
        assert [r["name"] for r in await _fetch(dest_url, "SELECT name FROM widget")] == [
            "before-the-upgrade"
        ]
        # the newer schema's table is gone: the older release's schema is whole
        added = await _fetch(dest_url, "SELECT to_regclass('added_by_the_upgrade') AS t")
        assert added[0]["t"] is None
        assert await holders() == 0
    finally:
        await _drop_db(source)
        await _drop_db(dest)


# ── the rollback's 409 names the snapshot ────────────────────────────


def _incompatible() -> sr.SchemaRollbackCheck:
    return sr.SchemaRollbackCheck(
        verdict="incompatible",
        target_version="1.0.1",
        target_head=FROM,
        head_source="bundled",
        database_revision=TO,
        message="m",
    )


def test_rollback_409_names_the_matching_snapshot(rolled_back):
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        sr.enforce(_incompatible(), acknowledged=False)
    detail = exc.value.detail
    assert detail["code"] == sr.REFUSAL_CODE and detail["target_head"] == FROM
    assert detail["pre_upgrade_snapshot"] == {
        "filename": NAME,
        "created_at": CREATED,
        "from_head": FROM,
        "to_head": TO,
    }


def test_rollback_409_has_no_field_without_a_match(rolled_back):
    from fastapi import HTTPException

    other = _incompatible()
    other = sr.SchemaRollbackCheck(**{**other.to_dict(), "target_head": "zzz"})
    with pytest.raises(HTTPException) as exc:
        sr.enforce(other, acknowledged=False)
    assert "pre_upgrade_snapshot" not in exc.value.detail
    assert exc.value.detail["code"] == sr.REFUSAL_CODE


def test_rollback_409_hint_names_putback_not_a_restore_5357(rolled_back):
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        sr.enforce(_incompatible(), acknowledged=False)
    hint = exc.value.detail["hint"]
    assert "pre-upgrade-snapshot/put-back" in hint and NAME in hint and CREATED in hint
    assert "refused" in hint

    other = sr.SchemaRollbackCheck(**{**_incompatible().to_dict(), "target_head": "zzz"})
    with pytest.raises(HTTPException) as exc:
        sr.enforce(other, acknowledged=False)
    assert "newer release again" in exc.value.detail["hint"]

    from app.core.schema_check import UNKNOWN_REVISION_HINT

    assert "put-back" in UNKNOWN_REVISION_HINT
    assert "restore a copy" not in UNKNOWN_REVISION_HINT


def test_rollback_409_hint_without_created_at_has_no_none_5357(rolled_back, monkeypatch):
    from fastapi import HTTPException

    monkeypatch.setattr(
        sr,
        "matching_pre_upgrade_snapshot",
        lambda _c: {"filename": NAME, "created_at": None, "from_head": FROM, "to_head": TO},
    )
    with pytest.raises(HTTPException) as exc:
        sr.enforce(_incompatible(), acknowledged=False)
    assert "None" not in exc.value.detail["hint"]
