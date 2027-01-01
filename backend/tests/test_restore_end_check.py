"""When a replay may say "nothing was applied": only if what ``psql`` printed
could be read as a whole and showed no end of the restore's transaction."""

# The fixtures are imported from the neighbouring test modules.
# ruff: noqa: F811

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import pytest

from app.config import settings
from app.services.backup import restore
from tests.test_restore_archive_script import _replay, marker  # noqa: F401
from tests.test_restore_clears_newer_schema import (  # noqa: F401
    _OLD_STATE,
    _state,
    _url_for,
    dbs,
)

pytestmark = pytest.mark.skipif(not shutil.which("psql"), reason="needs psql")

_NO_LINE_END = "COPY (SELECT 1) TO STDOUT (FORMAT binary);\n"
_OVERLONG = "SELECT repeat('x', 200000);\n"
_NOT_TEXT = "SET client_encoding = 'LATIN1';\nSELECT chr(233);\nRESET client_encoding;\n"


def _assert_ended(exc: restore.BackupRestoreError) -> None:
    assert "ended the restore's transaction" in str(exc)
    assert "nothing was applied" not in str(exc)
    assert exc.audit_reason == restore._ENDED_TRANSACTION_REASON


def _assert_unknown(exc: restore.BackupRestoreError) -> None:
    assert "nothing was applied" not in str(exc)
    assert "not known" in str(exc)
    assert "safety dump" in str(exc)
    assert "not known" in exc.audit_reason


@pytest.mark.parametrize(
    "before", [_NO_LINE_END, _OVERLONG, _NOT_TEXT], ids=["no-line-end", "overlong", "not-text"]
)
async def test_output_that_could_hide_the_end_is_not_called_nothing_applied(
    marker, before: str
) -> None:
    schema, rows = marker
    # The failure comes after a statement that committed on its own.
    sql = f"{before}ROLLBACK;\nINSERT INTO {schema}.t VALUES ('a');\nSELECT 1/0;\n"
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(sql)
    assert await rows() == ["a"]
    _assert_ended(exc.value)


@pytest.mark.parametrize("statement", [_OVERLONG, _NOT_TEXT], ids=["overlong", "not-text"])
async def test_an_odd_line_alone_is_the_careful_answer(marker, statement: str) -> None:
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(f"{statement}SELECT 1/0;\n")
    _assert_ended(exc.value)


async def test_a_completed_replay_still_warns(marker) -> None:
    schema, rows = marker
    report = await _replay(
        f"{_NO_LINE_END}ROLLBACK;\nINSERT INTO {schema}.t VALUES ('a');\n{_NO_LINE_END}"
    )
    assert await rows() == ["a"]
    warnings = restore.host_intents.restore_warnings(report)
    assert any("ended the restore's transaction" in w for w in warnings)


@pytest.mark.parametrize(
    "printed",
    [b"abcROLLBACK\n", b"abcCOMMIT\r\n", b"ROLLBACK", b"\xff\n", b"x" * 70000 + b"\n"],
)
async def test_a_tag_is_found_however_its_line_begins(printed: bytes) -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(printed)
    reader.feed_eof()
    out = await restore._watch_replay(reader, b"before-commit", b"finished")
    assert out.ended_transaction


async def test_the_markers_are_found_at_the_end_of_a_line() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"abcbefore-commit\nCOMMIT\nabcfinished\n")
    reader.feed_eof()
    out = await restore._watch_replay(reader, b"before-commit", b"finished")
    assert out.finished and not out.ended_transaction


async def test_a_lost_connection_leaves_the_state_unknown(marker) -> None:
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay("SELECT pg_terminate_backend(pg_backend_pid());\n")
    _assert_unknown(exc.value)


@pytest.mark.parametrize("ends_it", [False, True])
async def test_a_replay_stopped_by_its_time_limit(
    marker, monkeypatch: pytest.MonkeyPatch, ends_it: bool
) -> None:
    monkeypatch.setattr(restore, "_PG_RESTORE_TIMEOUT_SECONDS", 3)
    first = "ROLLBACK;\n" if ends_it else ""

    async def script():
        yield f"{first}SELECT pg_sleep(10);\n".encode()
        await asyncio.sleep(30)  # so that psql is never given end of input

    with pytest.raises(restore.BackupRestoreError) as exc:
        await restore._replay_clean(script(), str(settings.database_url), prelude="", postlude="")
    if ends_it:
        _assert_ended(exc.value)
    else:
        _assert_unknown(exc.value)


@pytest.mark.parametrize("ends_it", [False, True])
async def test_a_producer_that_fails(marker, ends_it: bool) -> None:
    schema, rows = marker
    producer = await asyncio.create_subprocess_exec(
        "sh",
        "-c",
        "sleep 1; exit 1",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    first = f"{_NO_LINE_END}ROLLBACK;\n" if ends_it else ""

    async def script():
        yield f"{first}INSERT INTO {schema}.t VALUES ('a');\n".encode()

    with pytest.raises(restore.BackupRestoreError) as exc:
        await restore._replay_clean(
            script(), str(settings.database_url), producer=producer, prelude=""
        )
    if ends_it:
        assert await rows() == ["a"]
        _assert_ended(exc.value)
    else:
        assert await rows() == []
        assert str(exc.value).endswith("nothing was applied")
        assert exc.value.audit_reason == "pg_restore failed (exit 1)"


@pytest.mark.parametrize("dump_format", ["plain", "custom"])
async def test_a_good_archive_restores_without_that_warning(dbs, dump_format: str) -> None:
    dest, custom, plain = dbs
    if dump_format == "plain":
        warnings = await restore._run_psql(Path(plain), _url_for(dest))
    else:
        warnings = await restore._run_pg_restore(custom, _url_for(dest))
    # This schema is not the product's, so only this warning is of interest.
    assert not any("ended the restore's transaction" in w for w in warnings)
    assert await _state(dest) == _OLD_STATE
