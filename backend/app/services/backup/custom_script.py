"""A custom-format dump as the script ``psql`` replays, for the full restore
and the restore drill.

``pg_restore --file=-`` writes a dump out as SQL: the tables, their rows, then
the indexes and constraints. A backup leaves out the rows of some tables
(#6582), and a kept table can point into one of them:
``ip_address.last_profile_scan_id`` into ``nmap_scan``. Its foreign key comes
last, is checked against every row, and would end the whole restore.
``pg_dump`` cannot change a value on its way out, so the column is emptied
here, once the rows are in and before the constraints are.

An archive that holds those rows, an older release's or a whole one, has
nothing to empty.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from pathlib import Path

from app.services.backup.archive import BackupArchiveError, _pg_subprocess_env
from app.services.backup.sections import pointers_into_left_out

_CHUNK_BYTES = 64 * 1024

# Data-driven, so it needs no word from the archive about what it leaves out.
# An older archive's schema may not have the column or the table yet.
_EMPTY_POINTERS_SQL = """\
DO $pointers$
DECLARE
    p record;
BEGIN
    FOR p IN
        SELECT v.* FROM (VALUES {pointers}) AS v(tbl, col, gone, key)
        WHERE EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute a
            WHERE a.attrelid = pg_catalog.to_regclass(format('public.%I', v.tbl))
              AND a.attname = v.col AND NOT a.attisdropped
        ) AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute a
            WHERE a.attrelid = pg_catalog.to_regclass(format('public.%I', v.gone))
              AND a.attname = v.key AND NOT a.attisdropped
        )
    LOOP
        EXECUTE format(
            'UPDATE public.%I AS t SET %I = NULL WHERE t.%I IS NOT NULL '
            'AND NOT EXISTS (SELECT 1 FROM public.%I AS g WHERE g.%I = t.%I)',
            p.tbl, p.col, p.col, p.gone, p.key, p.col
        );
    END LOOP;
END
$pointers$;
"""


def empty_pointers_sql() -> str:
    """Empties every column that points at a row the archive left out. Run
    where the rows are in and the foreign keys are not."""
    pointers = pointers_into_left_out()
    if not pointers:
        return ""
    # Names from the models, never from an archive.
    values = ", ".join("(" + ", ".join(f"'{name}'" for name in p) + ")" for p in pointers)
    return _EMPTY_POINTERS_SQL.format(pointers=values)


async def _stop(proc: asyncio.subprocess.Process) -> None:
    """Kill ``proc`` if it is running, and reap it.

    Its stdout is drained first: ``Process.wait()`` returns only once every
    pipe has closed, and a killed producer's stdout still holds output
    nobody will read, so without the drain the wait never returns.
    """
    if proc.returncode is None:
        proc.kill()
    if proc.stdout is not None:
        await proc.stdout.read()
    await proc.wait()


async def custom_script(dump_path: Path) -> AsyncGenerator[bytes, None]:
    """``dump_path`` as SQL, in chunks, with :func:`empty_pointers_sql` between
    the rows and the constraints.

    Raises :class:`BackupArchiveError` when ``pg_restore`` fails, before
    anything after its part is handed on: a caller that commits only at the end
    of the script never commits half a dump. Close it (``aclose``) when it is
    not read to the end, which stops a ``pg_restore`` nobody reads any more.
    """
    for sections, then in (
        (("pre-data", "data"), empty_pointers_sql()),
        (("post-data",), ""),
    ):
        proc = await asyncio.create_subprocess_exec(
            "pg_restore",
            # Role and grant clauses are stripped, as they are by ``pg_dump``.
            "--no-owner",
            "--no-acl",
            *(f"--section={s}" for s in sections),
            "--file=-",
            str(dump_path),
            # Script mode never connects, so it gets no connection credentials.
            env=_pg_subprocess_env({}),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = proc.stdout, proc.stderr
        assert stdout is not None and stderr is not None
        errors = asyncio.ensure_future(stderr.read())
        try:
            while chunk := await stdout.read(_CHUNK_BYTES):
                yield chunk
            await proc.wait()
            if proc.returncode != 0:
                said = (await errors).decode(errors="replace")[:1500]
                raise BackupArchiveError(f"pg_restore failed (exit {proc.returncode}): {said}")
        finally:
            await _stop(proc)
            errors.cancel()
        if then:
            yield b"\n" + then.encode("utf-8")
