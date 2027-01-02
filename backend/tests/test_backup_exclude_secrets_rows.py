"""The "exclude secrets" step reads the plain dump a row at a time: a row ends
at a newline and nowhere else, a row it cannot read stops the archive, and the
dump is never held whole in memory (#6585)."""

from __future__ import annotations

import io
import threading
import tracemalloc
import uuid
import zipfile
from pathlib import Path

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.services.backup import archive as archive_mod
from app.services.backup.archive import (
    BackupArchiveError,
    _scrub_dump_file,
    _scrub_dump_text,
)
from tests.test_backup_exclude_secrets_scrub import (  # noqa: F401 — fixture
    _HAVE_PG_TOOLS,
    _dsn,
    scratch_db,
)
from tests.test_backup_plain_values import _archive, _restore

# What ``str.splitlines`` also cuts at, and a newline-only reader does not.
_NOT_LINE_ENDS = ["\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
_IDS = [f"U+{ord(c):04X}" for c in _NOT_LINE_ENDS]

_HASH = "$2b$12$madeUpHashNotReal"


def _user_dump(display_name: str, email: str) -> str:
    return (
        'COPY "public"."user" ("id", "display_name", "hashed_password", "email") FROM stdin;\n'
        f"u1\t{display_name}\t{_HASH}\t{email}\n"
        f"u2\tPlain\t{_HASH}\tplain@example.test\n"
        "\\.\n"
    )


@pytest.mark.parametrize("char", _NOT_LINE_ENDS, ids=_IDS)
def test_a_row_holding_the_character_is_still_one_row(char: str, tmp_path: Path) -> None:
    before, after = f"Demo{char}Person", f"demo{char}@example.test"
    dump = _user_dump(before, after)
    wanted = dump.replace(_HASH, r"\N")

    assert _scrub_dump_text(dump) == wanted

    source, target = tmp_path / "in.sql", tmp_path / "out.sql"
    source.write_bytes(dump.encode())
    _scrub_dump_file(source, target)
    assert target.read_bytes() == wanted.encode()


def test_line_endings_outside_the_data_are_left_as_they_were(tmp_path: Path) -> None:
    dump = "COMMENT ON TABLE x IS 'one\r\ntwo\rthree';\n" + _user_dump("a", "b")
    source, target = tmp_path / "in.sql", tmp_path / "out.sql"
    source.write_bytes(dump.encode())

    _scrub_dump_file(source, target)

    assert target.read_bytes() == dump.replace(_HASH, r"\N").encode()


@pytest.mark.parametrize(
    "row",
    ["u1\tname", "u1\tname\tsecretvalue\te\textra"],
    ids=["too-few", "too-many"],
)
@pytest.mark.parametrize("table", ["user", "dns_zone"])
def test_a_row_that_does_not_fit_its_header_stops_the_archive(table: str, row: str) -> None:
    dump = f'COPY "public"."{table}" ("a", "b", "c", "d") FROM stdin;\n{row}\n\\.\n'

    with pytest.raises(BackupArchiveError, match=f'table "{table}"') as caught:
        _scrub_dump_text(dump)

    assert "secretvalue" not in str(caught.value)
    assert "name\t" not in str(caught.value)


def test_data_that_never_ends_stops_the_archive() -> None:
    with pytest.raises(BackupArchiveError, match="no end"):
        _scrub_dump_text('COPY "public"."dns_zone" ("id") FROM stdin;\n1\n')


def test_a_value_that_reads_like_a_header_is_data() -> None:
    """A row of a table with nothing to clean is not taken for the start of
    another table's data."""
    dump = (
        'COPY "public"."dns_zone" ("name", "id") FROM stdin;\n'
        'COPY "public"."user" ("hashed_password") FROM stdin;\t1\n'
        "second\t2\n"
        "\\.\n"
    ) + _user_dump("a", "b")

    assert _scrub_dump_text(dump) == dump.replace(_HASH, r"\N")


def test_a_masked_value_keeps_every_escaped_character() -> None:
    """COPY writes backspace, form feed and vertical tab as escapes too; a value
    that is rewritten must not turn them into a backslash and a letter."""
    value = r"https://u:pw@feeds.example/a\bb\fc\vd\\e"
    dump = f'COPY "public"."dns_blocklist" ("id", "feed_url") FROM stdin;\n1\t{value}\n\\.\n'

    out = _scrub_dump_text(dump).splitlines()[1].split("\t")[1]

    assert out == r"https://u:***@feeds.example/a\bb\fc\vd\\e"


def test_the_memory_it_takes_does_not_grow_with_the_dump(tmp_path: Path) -> None:
    source, target = tmp_path / "in.sql", tmp_path / "out.sql"
    with source.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write('COPY "public"."dns_query_log_entry" ("id", "qname") FROM stdin;\n')
        for i in range(200_000):
            fh.write(f"{i}\t{'x' * 100}\u2192\n")
        fh.write("\\.\n")

    tracemalloc.start()
    try:
        _scrub_dump_file(source, target)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert source.stat().st_size > 20_000_000
    assert target.stat().st_size == source.stat().st_size
    assert peak < 4_000_000


@pytest.mark.skipif(not _HAVE_PG_TOOLS, reason="needs the PostgreSQL client tools")
async def test_an_archive_with_such_values_restores_without_the_hashes(
    db_session: AsyncSession,
    scratch_db: str,  # noqa: F811 — the imported fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    everything = "".join(_NOT_LINE_ENDS) + "\b\t\n \\ \\N \\. end"
    names = [f"Demo{c}Person" for c in _NOT_LINE_ENDS] + [everything, "\\N", ""]
    for i, name in enumerate(names):
        db_session.add(
            User(
                id=uuid.uuid4(),
                username=f"rows-{i}",
                email=f"rows-{i}@example.test",
                display_name=name,
                hashed_password=_HASH,
            )
        )
    await db_session.commit()

    scrubbing_threads: list[threading.Thread] = []
    real = archive_mod._scrub_dump_file  # noqa: SLF001

    def _spy(source: Path, target: Path) -> None:
        scrubbing_threads.append(threading.current_thread())
        real(source, target)

    monkeypatch.setattr(archive_mod, "_scrub_dump_file", _spy)
    data = await _archive(db_session, monkeypatch, masked=True)
    assert scrubbing_threads and threading.main_thread() not in scrubbing_threads
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert _HASH.encode() not in zf.read("database.sql")

    await _restore(data, scratch_db, monkeypatch)

    conn = await asyncpg.connect(_dsn(scratch_db))
    try:
        rows = await conn.fetch(
            'SELECT username, display_name, hashed_password FROM "user" '
            "WHERE username LIKE 'rows-%'"
        )
    finally:
        await conn.close()
    assert {r["username"]: r["display_name"] for r in rows} == {
        f"rows-{i}": name for i, name in enumerate(names)
    }
    assert [r["hashed_password"] for r in rows] == [None] * len(names)
