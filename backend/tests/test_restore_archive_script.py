"""What an archive's SQL can and cannot do to the restore around it, and the
audit row a restore that does not complete leaves behind."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import signal
import uuid
import zipfile
from typing import Any

import asyncpg
import pytest
from sqlalchemy import select

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.backup import restore
from app.services.backup.crypto import encrypt_secrets
from app.services.backup.psql_script import _without_own_frame

pytestmark = pytest.mark.skipif(not shutil.which("psql"), reason="needs psql")

_PASSPHRASE = "correct horse battery"


def _url() -> str:
    return str(settings.database_url)


def _dsn() -> str:
    return _url().replace("+asyncpg", "")


async def _sql(statement: str) -> list[Any]:
    # A connection per statement: a replay ends every other one on the database.
    conn = await asyncpg.connect(_dsn())
    try:
        return await conn.fetch(statement)
    finally:
        await conn.close()


@pytest.fixture
async def marker(db_session):
    """A schema of its own for the replay to write in."""
    schema = f"spatium_script_{uuid.uuid4().hex[:8]}"
    await _sql(f"CREATE SCHEMA {schema}")
    await _sql(f"CREATE TABLE {schema}.t (v text)")

    async def rows() -> list[str]:
        return [r["v"] for r in await _sql(f"SELECT v FROM {schema}.t ORDER BY v")]

    try:
        yield schema, rows
    finally:
        await _sql(f"DROP SCHEMA {schema} CASCADE")


async def _replay(sql: str, prelude: str = "", postlude: str = "") -> str:
    async def script():
        yield sql.encode()

    return await restore._replay_clean(script(), _url(), prelude=prelude, postlude=postlude)


@pytest.mark.parametrize("statement", ["COMMIT", "END", "ROLLBACK", "ABORT", "commit and chain"])
async def test_a_script_that_ends_the_transaction_is_said_to(marker, statement: str) -> None:
    schema, rows = marker
    sql = f"INSERT INTO {schema}.t VALUES ('a');\n{statement};\nSELECT no_such_column;\n"
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(sql)
    assert "ended the restore's transaction" in str(exc.value)
    assert "nothing was applied" not in str(exc.value)
    assert exc.value.audit_reason == restore._ENDED_TRANSACTION_REASON


async def test_a_commit_sent_with_the_next_statement_is_still_seen(marker) -> None:
    schema, rows = marker
    sql = f"INSERT INTO {schema}.t VALUES ('a')\\; COMMIT\\; SELECT 1/0;\n"
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(sql)
    assert await rows() == ["a"]
    assert "ended the restore's transaction" in str(exc.value)


async def test_a_completed_restore_warns_about_it(marker) -> None:
    schema, _ = marker
    report = await _replay(f"COMMIT;\nINSERT INTO {schema}.t VALUES ('a');\n")
    assert any(
        "ended the restore's transaction" in w
        for w in restore.host_intents.restore_warnings(report)
    )


async def test_an_ordinary_script_is_not_warned_about(marker) -> None:
    schema, rows = marker
    report = await _replay(
        f"INSERT INTO {schema}.t VALUES ('COMMIT');\nSELECT v AS \"ROLLBACK\" FROM {schema}.t;\n"
    )
    assert await rows() == ["COMMIT"]
    assert restore.host_intents.restore_warnings(report) == []


@pytest.mark.parametrize("opening", ["/*", "SELECT '", 'SELECT "', "SELECT $x$", "SELECT ("])
async def test_an_unfinished_script_commits_nothing(marker, opening: str) -> None:
    """Left open, it would swallow the checks that follow the script."""
    schema, rows = marker
    with pytest.raises(restore.BackupRestoreError):
        await _replay(
            f"INSERT INTO {schema}.t VALUES ('a');\n{opening}\n",
            postlude=f"INSERT INTO {schema}.t VALUES ('checked');\n",
        )
    assert await rows() == []


async def test_the_closing_checks_do_not_run_under_the_scripts_settings(marker) -> None:
    schema, rows = marker
    report = await _replay(
        f"SET client_min_messages = error;\nSET search_path = {schema};\n",
        postlude=(
            f"INSERT INTO {schema}.t VALUES (current_setting('search_path'));\n"
            "DO $$ BEGIN RAISE WARNING 'checks-ran'; END $$;\n"
        ),
    )
    assert await rows() == ["pg_catalog, public"]
    assert "checks-ran" in report


@pytest.mark.parametrize(
    "command", ["\\q", "\\! true", "\\unrestrict guess", "\\connect postgres", "SELECT 1 \\gexec"]
)
async def test_client_commands_are_named_as_such(marker, command: str) -> None:
    with pytest.raises(restore.BackupRestoreError) as exc:
        await restore._run_psql(f"{command}\n".encode(), _url())
    assert str(exc.value) == (
        "The archive holds commands a SpatiumDDI backup never has, and it was not restored"
    )


# ── The audit row ────────────────────────────────────────────────────────


def _archive(dump: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "manifest.json",
            json.dumps({"format_version": 1, "dump_format": "plain", "hostname": "h"}),
        )
        z.writestr("database.sql", dump)
        z.writestr("secrets.enc", encrypt_secrets({}, passphrase=_PASSPHRASE))
    return buf.getvalue()


async def _superadmin(db_session) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"restorer-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="Restorer",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _rows(db_session) -> list[Any]:
    res = await db_session.execute(
        select(AuditLog).where(AuditLog.action == "backup_restore_failed")
    )
    return list(res.scalars())


async def test_a_refused_upload_leaves_an_audit_row(client, db_session, stepup_budget) -> None:
    user, headers = await _superadmin(db_session)
    body = _archive(b"SELECT 1;\n")
    user_id = user.id  # the endpoint rolls the shared test session back
    resp = await client.post(
        "/api/v1/backup/restore",
        headers=headers,
        files={"archive": ("spatiumddi-backup-kept.zip", body, "application/zip")},
        data={
            "passphrase": "not the passphrase",
            "confirmation_phrase": "RESTORE-FROM-BACKUP",
            "stepup_password": "password123",
        },
    )
    assert resp.status_code == 400, resp.text
    (row,) = await _rows(db_session)
    assert row.user_id == user_id
    assert row.result == "failure"
    assert row.new_value == {
        "source": "upload",
        "filename": "spatiumddi-backup-kept.zip",
        "size_bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    assert "passphrase" in row.error_detail


async def test_a_failed_destination_restore_leaves_one_without_archive_text(
    client, db_session, monkeypatch, tmp_path, stepup_budget
) -> None:
    from app.models.backup import BackupTarget

    _, headers = await _superadmin(db_session)
    (tmp_path / "spatiumddi-backup-kept.zip").write_bytes(b"not read: the restore is stubbed")
    target = BackupTarget(
        name="disk",
        kind="local_volume",
        config={"path": str(tmp_path)},
        passphrase_encrypted=b"",
    )
    db_session.add(target)
    await db_session.commit()
    target_id = target.id

    async def _fails(*args: Any, **kwargs: Any) -> Any:
        raise restore.BackupRestoreError(
            "replay failed: ERROR: a row holding s3cret-value",
            audit_reason="the dump did not replay (psql exit 3)",
        )

    monkeypatch.setattr("app.services.backup.apply_backup_restore", _fails)
    resp = await client.post(
        f"/api/v1/backup/targets/{target_id}/archives/restore",
        headers=headers,
        json={
            "filename": "spatiumddi-backup-kept.zip",
            "passphrase": _PASSPHRASE,
            "confirmation_phrase": "RESTORE-FROM-BACKUP",
            "stepup_password": "password123",
        },
    )
    assert resp.status_code == 400, resp.text
    (row,) = await _rows(db_session)
    assert (row.resource_id, row.resource_display) == (str(target_id), "disk")
    assert row.new_value["source"] == "destination"
    assert row.error_detail == "the dump did not replay (psql exit 3)"
    assert "s3cret" not in json.dumps([row.new_value, row.error_detail])


def test_windows_line_endings_do_not_stall_the_restriction() -> None:
    def too_slow(*_: object) -> None:
        raise TimeoutError("reading the dump's opening lines did not finish")

    dump = b"--\r\n" * 5000 + b"SELECT 1;\r\n"
    before = signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(5)
    try:
        parts = _without_own_frame(dump)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)
    assert b"".join(parts) == dump


def test_a_frame_after_windows_comment_lines_is_still_left_out() -> None:
    opening = b"--\r\n-- PostgreSQL database dump\r\n--\r\n\r\n"
    dump = opening + b"\\restrict abc123\r\nSELECT 1;\r\n\\unrestrict abc123\r\n"
    assert b"".join(_without_own_frame(dump)) == opening + b"SELECT 1;\r\n"
