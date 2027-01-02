"""What a restore that fails leaves behind: where its safety dump is (#7476),
no session still running on the server (#7475), and an answer about the end of
its transaction that the database agrees with."""

# The fixtures are imported from the neighbouring test modules.
# ruff: noqa: F811

from __future__ import annotations

import asyncio
import contextlib
import shutil
import uuid
from typing import Any

import asyncpg
import pytest
from sqlalchemy import select

from app.models.audit import AuditLog
from app.services.backup import restore, restore_audit
from tests.test_restore_archive_script import _replay, _sql, _url, marker  # noqa: F401
from tests.test_selective_restore_app_role_1693 import (  # noqa: F401
    _dsn,
    _restore,
    _sequences_behind_their_rows,
    appliance_db,
)

pytestmark = pytest.mark.skipif(not shutil.which("psql"), reason="needs psql")

_DUMP = "/var/lib/spatiumddi/backups/pre-restore-20270101-000000-abc123.zip"
_SLEEP = "SELECT pg_sleep(60);\n"


async def _sleeping() -> int:
    rows = await _sql(
        "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() "
        "AND state = 'active' AND query LIKE 'SELECT pg_sleep(60)%'"
    )
    return rows[0]["n"]


async def _until_asleep() -> None:
    async with asyncio.timeout(20):
        while True:
            # A replay begins by ending every other session of the database,
            # which can be the one that asks here.
            with contextlib.suppress(
                asyncpg.PostgresConnectionError,
                asyncpg.AdminShutdownError,
                asyncpg.InterfaceError,
                OSError,
            ):
                if await _sleeping():
                    return
            await asyncio.sleep(0.1)


async def test_a_replay_stopped_by_its_time_limit_ends_its_session(
    marker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(restore, "_PG_RESTORE_TIMEOUT_SECONDS", 3)
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(_SLEEP)
    assert "time" in str(exc.value) and "not known" in str(exc.value)
    assert await _sleeping() == 0


async def test_a_replay_whose_psql_is_killed_ends_its_session(
    marker, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[asyncio.subprocess.Process] = []
    real_exec = asyncio.create_subprocess_exec

    async def _recording(program: str, *args: Any, **kwargs: Any) -> Any:
        proc = await real_exec(program, *args, **kwargs)
        if "--file=-" in args:
            started.append(proc)
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _recording)
    replay = asyncio.ensure_future(_replay(_SLEEP))
    await _until_asleep()
    started[0].kill()
    with pytest.raises(restore.BackupRestoreError) as exc:
        async with asyncio.timeout(40):
            await replay
    assert "not known" in str(exc.value)
    assert await _sleeping() == 0


async def test_a_committed_transaction_is_never_called_nothing_applied(
    marker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even where the output shows no sign of the commit."""
    schema, rows = marker
    monkeypatch.setattr(restore, "_is_transaction_end", lambda _line: False)
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(f"INSERT INTO {schema}.t VALUES ('a');\nCOMMIT;\nSELECT 1/0;\n")
    assert await rows() == ["a"]
    assert "nothing was applied" not in str(exc.value)
    assert "was committed" in str(exc.value)
    assert "committed" in exc.value.audit_reason


async def test_an_end_that_cannot_be_asked_is_not_known(
    marker, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _refused(_url: str) -> asyncpg.Connection:
        raise OSError("connection refused")

    monkeypatch.setattr(restore, "_connect", _refused, raising=False)
    monkeypatch.setattr(restore, "_END_CHECK_SECONDS", 0, raising=False)
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay("SELECT 1/0;\n")
    assert "nothing was applied" not in str(exc.value)
    assert "not known" in str(exc.value)


async def test_a_plain_failure_still_says_nothing_was_applied(marker) -> None:
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay("SELECT 1/0;\n")
    assert str(exc.value).endswith("nothing was applied")


async def test_the_end_markers_are_not_in_psqls_input(
    marker, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = bytearray()
    real_exec = asyncio.create_subprocess_exec

    async def _recording(program: str, *args: Any, **kwargs: Any) -> Any:
        proc = await real_exec(program, *args, **kwargs)
        if "--file=-" in args:
            write = proc.stdin.write

            def _write(data: bytes) -> None:
                sent.extend(data)
                write(data)

            proc.stdin.write = _write
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _recording)
    await _replay("SELECT 1;\n")
    assert b"COMMIT;" in sent
    assert b"spatium-replay-complete" not in sent
    assert b"spatium-replay-before-commit" not in sent


async def test_a_failed_selective_restore_leaves_no_sequence_behind_its_rows(
    appliance_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``setval`` outlives the rollback; ``audit`` is not among the sections."""
    url, archive, _archived = appliance_db
    conn = await asyncpg.connect(_dsn(url))
    try:
        # As the migration makes it; ``create_all`` does not.
        await conn.execute("ALTER SEQUENCE audit_log_seq_seq OWNED BY audit_log.seq")
        for n in range(3):
            await conn.execute(
                "INSERT INTO audit_log (id, user_display_name, auth_source, action, "
                "resource_type, resource_id, resource_display, result, row_hash) "
                "VALUES ($1, 'admin', 'local', 'create', 'subnet', $2, 'x', 'success', 'h')",
                uuid.uuid4(),
                str(n),
            )
    finally:
        await conn.close()
    postlude = restore._selective_postlude
    monkeypatch.setattr(
        restore,
        "_selective_postlude",
        lambda tables: "SELECT pg_catalog.setval('public.audit_log_seq_seq', 1, false);\n"
        "SELECT 1/0;\n" + postlude(tables),
    )
    with pytest.raises(restore.BackupRestoreError, match="division by zero"):
        await _restore(url, archive, monkeypatch)
    conn = await asyncpg.connect(_dsn(url))
    try:
        assert await _sequences_behind_their_rows(conn) == []
    finally:
        await conn.close()


async def _failed_restore_error(
    monkeypatch: pytest.MonkeyPatch, dump: str | None, error: restore.BackupRestoreError
) -> restore.BackupRestoreError:
    async def _dump(_db: object) -> str | None:
        return dump

    async def _fails(*_args: Any) -> list[str]:
        raise error

    async def _no_snapshot(_url: str) -> None:
        return None

    class _Session:
        async def close(self) -> None:
            return None

    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _dump)
    monkeypatch.setattr(restore, "_run_psql", _fails)
    monkeypatch.setattr(restore.appliance_identity, "snapshot", _no_snapshot)
    monkeypatch.setattr(
        restore,
        "extract_archive_members",
        lambda _bytes: ({"format_version": 1}, b"", "plain", b""),
    )
    monkeypatch.setattr(restore, "decrypt_secrets", lambda *_a, **_k: {})
    monkeypatch.setattr(restore, "schema_direction_error", lambda _head: None)
    with pytest.raises(restore.BackupRestoreError) as exc:
        await restore._apply_backup_restore_inner(
            _Session(),
            archive_bytes=b"x",
            passphrase="passphrase-123",
            confirmation_phrase=restore.CONFIRM_PHRASE,
            db_url=_url(),
        )
    return exc.value


@pytest.mark.parametrize("dump", [_DUMP, None], ids=["written", "not-written"])
async def test_the_answer_and_the_audit_row_name_the_safety_dump(
    db_session, monkeypatch: pytest.MonkeyPatch, dump: str | None
) -> None:
    error = await _failed_restore_error(
        monkeypatch, dump, restore._ended_transaction_error("ERROR:  division by zero")
    )
    message = str(error)
    if dump:
        assert dump in message
        assert message.endswith("docs/features/SYSTEM_ADMIN.md")
    else:
        assert "No pre-restore safety dump could be written" in message
    await restore_audit.record_failed_restore(
        error,
        user_id=None,  # type: ignore[arg-type]
        username="restorer",
        auth_source="local",
        resource_type="platform",
        resource_id="backup",
        resource_display="uploaded archive",
        source="upload",
        filename="a.zip",
        archive_bytes=b"x",
    )
    (row,) = (
        await db_session.execute(select(AuditLog).where(AuditLog.action == "backup_restore_failed"))
    ).scalars()
    assert row.new_value.get("pre_restore_safety_path") == dump
    assert _DUMP not in row.error_detail


async def test_an_answer_that_applied_nothing_names_no_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = await _failed_restore_error(
        monkeypatch, _DUMP, restore.BackupRestoreError("nothing was applied")
    )
    assert str(error) == "nothing was applied"


async def test_a_row_that_cannot_be_written_is_tried_again(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = restore_audit.AsyncSessionLocal
    attempts: list[int] = []

    def _busy_once() -> Any:
        attempts.append(1)
        if len(attempts) == 1:
            raise TimeoutError
        return real()

    monkeypatch.setattr(restore_audit, "AsyncSessionLocal", _busy_once)
    monkeypatch.setattr(restore_audit, "_RETRY_DELAYS_SECONDS", (0,), raising=False)
    await restore_audit.record_failed_restore(
        restore.BackupRestoreError("stopped"),
        user_id=None,  # type: ignore[arg-type]
        username="restorer",
        auth_source="local",
        resource_type="platform",
        resource_id="backup",
        resource_display="uploaded archive",
        source="upload",
        filename="a.zip",
        archive_bytes=b"x",
    )
    await asyncio.gather(*getattr(restore_audit, "_retries", ()))
    rows = (
        await db_session.execute(select(AuditLog).where(AuditLog.action == "backup_restore_failed"))
    ).scalars()
    assert len(list(rows)) == 1
