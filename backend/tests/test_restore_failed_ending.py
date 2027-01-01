"""What a restore that fails leaves behind: an answer about the end of
its transaction that the database agrees with."""

# The fixtures are imported from the neighbouring test modules.
# ruff: noqa: F811

from __future__ import annotations

import asyncio
import shutil
import uuid
from typing import Any

import asyncpg
import pytest

from app.services.backup import restore
from tests.test_restore_archive_script import _replay, marker  # noqa: F401
from tests.test_selective_restore_app_role_1693 import (  # noqa: F401
    _dsn,
    _restore,
    _sequences_behind_their_rows,
    appliance_db,
)

pytestmark = pytest.mark.skipif(not shutil.which("psql"), reason="needs psql")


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
