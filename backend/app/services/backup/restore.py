"""Apply a backup archive to the running install (issue #117 Phase
1a).

Two shapes:

* **Full restore** (no ``sections``) — hard overwrite. Clear the schema,
  then replay the archive's script (``pg_restore``'s output for a
  custom-format archive, the dump itself for a Phase 1 plain one) through
  ``psql``, both in one transaction. Clearing first is what makes an
  archive older than this install restorable at all: ``pg_restore
  --clean`` dropped only what the archive contained, so the tables later
  migrations added survived and broke the replay (#1363).
* **Selective restore** (``sections`` given) — TRUNCATE CASCADE + a
  data-only reload, over the **FK-cascade closure** of the selected
  sections' tables, both in one transaction (#1693). The closure matters
  because CASCADE empties every table holding a foreign key into a
  truncated one; restoring only the selection deleted the difference
  (#781). The closure's foreign keys are set aside for the load and put
  back, checked, before it commits, so it needs no superuser.

Safety rails:

* The operator must type the confirmation phrase
  ``RESTORE-FROM-BACKUP`` server-side; restore endpoints reject
  anything else.
* A pre-restore safety dump is written to
  ``/var/lib/spatiumddi/backups/pre-restore-{ts}.zip`` before any
  destructive change touches the DB. If the apply fails for any
  reason, the pre-restore dump is the operator's recovery path.
* Manifest version checks: the destination refuses archives whose
  ``format_version`` is newer than the running build (operators
  who downgraded need to upgrade first).
* The schema-direction check runs BEFORE anything destructive, so an
  archive this build cannot migrate forward is refused with the
  database still intact. ``allow_newer_schema`` overrides it for the
  A/B-rollback case.
* The data replay itself is atomic — clearing (or, for a selective
  restore, emptying) and replay run in one transaction of one ``psql``
  script, and a ``pg_restore`` that fails part way never lets psql reach the
  ``COMMIT``. The archive's own SQL could end that transaction; that is
  detected and said, not prevented, and "nothing was applied" is said only
  when ``psql``'s output could be read as a whole and the database says the
  transaction was not committed. What is *not* atomic is
  the restore as a whole: the post-replay secret rewrap walks 65
  columns/fields committing one at a time, so it can leave a half-migrated
  credential store. That is reported rather than hidden — see
  ``RewrapOutcome``'s ``aborted`` flag.
"""

from __future__ import annotations

import asyncio
import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncpg
import structlog

from app.core.restore_gate import RESTORE_LOCK_HOLDERS_SQL, RESTORE_LOCK_KEY
from app.services import forward_status
from app.services.backup import (
    access_restrictions,
    appliance_identity,
    cluster_nodes,
    dns_servers,
    host_intents,
    ownership,
)
from app.services.backup.archive import (
    BackupArchiveError,
    _pg_env_from_url,
    _pg_subprocess_env,
    build_backup_archive,
    extract_archive_members,
    open_dump_member,
)
from app.services.backup.crypto import BackupCryptoError, decrypt_secrets
from app.services.backup.legacy_columns import (
    disabled_since,
    disabled_warning,
    drop_readded_unmapped_columns,
    fold_dropped_plaintext_columns,
    selective_readd_sql,
)
from app.services.backup.migrations import (
    MigrationOutcome,
    maybe_upgrade_after_restore,
    schema_direction_error,
)
from app.services.backup.psql_script import restricted_script
from app.services.backup.rewrap import (
    ENCRYPTED_COLUMNS,
    JSONB_ENCRYPTED_FIELDS,
    RewrapOutcome,
    rewrap_secrets,
)
from app.services.backup.targets.base import PRE_RESTORE_KEEP_LAST_N, PRE_RESTORE_PREFIX
from app.services.domain_refresh import forget_unanswered_dnssec

logger = structlog.get_logger(__name__)

CONFIRM_PHRASE = "RESTORE-FROM-BACKUP"
# Phase 1 archives are version 1 (plain SQL); Phase 2+ are
# version 2 (custom-format dump). Both are accepted at restore;
# the dispatcher below routes to psql or pg_restore based on the
# manifest's ``dump_format`` field.
SUPPORTED_FORMAT_VERSIONS = {1, 2, 3}


def format_version_refusal(fmt_version: object) -> str | None:
    """Why the restore refuses this ``format_version``, or None. Shared with
    the manifest preview (#2949) so the console and the restore agree."""
    if fmt_version in SUPPORTED_FORMAT_VERSIONS:
        return None
    return (
        f"unsupported backup format_version: {fmt_version!r} "
        f"(this build expects one of {sorted(SUPPORTED_FORMAT_VERSIONS)}). "
        f"Upgrade SpatiumDDI before restoring this archive."
    )


PRE_RESTORE_DIR = Path("/var/lib/spatiumddi/backups")

# A replay can run a while on a hefty install; same envelope as pg_dump so
# the matched-pair runs are bounded together. Since #1363 a full restore runs
# pg_restore feeding psql, and the whole replay shares this one deadline.
_PG_RESTORE_TIMEOUT_SECONDS = 30 * 60


class BackupRestoreError(Exception):
    """Restore-time failures distinct from
    ``BackupArchiveError`` (zip-shape problem) and
    ``BackupCryptoError`` (passphrase wrong)."""

    def __init__(
        self,
        message: str,
        *,
        audit_reason: str | None = None,
        points_at_safety_dump: bool = False,
    ) -> None:
        super().__init__(message)
        #: Set where the message quotes replay output, which the audit row
        #: must not repeat (:mod:`.restore_audit`).
        self.audit_reason = audit_reason
        #: Set where the message tells the person to use the pre-restore
        #: safety dump; ``str()`` then ends with where that file is (#7476).
        self.points_at_safety_dump = points_at_safety_dump
        self.pre_restore_path: str | None = None
        self._replayed = False

    def note_safety_dump(self, path: str | None) -> None:
        """Say which safety dump the restore that raised this had written."""
        self.pre_restore_path = path
        self._replayed = True

    def __str__(self) -> str:
        message = super().__str__()
        if not (self.points_at_safety_dump and self._replayed):
            return message
        dump = (
            f"The pre-restore safety dump of this restore is {self.pre_restore_path}"
            if self.pre_restore_path
            else "No pre-restore safety dump could be written for this restore"
        )
        return f'{message}. {dump}; see "Pre-restore safety dump" in {_SAFETY_DUMP_DOC}'


_SAFETY_DUMP_DOC = "docs/features/SYSTEM_ADMIN.md"


@dataclass
class RestoreOutcome:
    manifest: dict[str, Any]
    pre_restore_path: str | None
    secrets_payload_keys: list[str]
    duration_ms: int
    selective: bool = False
    restored_sections: list[str] | None = None
    restored_tables: list[str] | None = None
    # Tables restored because ``TRUNCATE … CASCADE`` would have emptied
    # them, not because the operator selected their section. Empty on a
    # full restore. Surfaced so the operator can see that a selective
    # restore necessarily reached past the sections they ticked (#781).
    cascade_widened_tables: list[str] = field(default_factory=list)
    migration: MigrationOutcome | None = None
    rewrap: RewrapOutcome | None = None
    # Operator-actionable post-restore advisories that don't block
    # the restore. Currently used to flag PowerDNS DNSSEC zones —
    # signing keys live in the agent's LMDB volume (not in this
    # archive), so a restored DNSSEC-enabled zone re-signs on the
    # destination agent and produces *new* DS records the operator
    # must re-publish to the parent registrar.
    warnings: list[str] = field(default_factory=list)
    # Backup targets whose ``in_progress`` claim came back inside the
    # archive and was settled (#2097). Empty when none.
    reconciled_backup_targets: list[dict[str, Any]] = field(default_factory=list)
    # Sessions the restore ended (sessions): the archive's copy of the table
    # replaces the live one, every row in it is set to revoked, and this counts
    # the ones that were live (not revoked, not expired) at that moment.
    # ``None`` when the restore did not reach the table, ``-1`` when ending
    # them failed (a warning says so).
    sessions_ended: int | None = None
    # Appliance rows of this install kept across the restore (#4677).
    adopted_appliances: list[dict[str, Any]] = field(default_factory=list)
    # Rows that lost their control-plane role because this cluster has no node
    # of their name (#6269).
    set_aside_appliances: list[dict[str, str]] = field(default_factory=list)


async def _terminate_other_db_connections(pg_env: dict[str, str]) -> None:
    """Kick every other connection to the target database so psql's
    DROP / TRUNCATE statements don't deadlock against the worker /
    beat / agents. Postgres won't let us terminate our own session,
    which is fine — psql itself opens a brand-new connection on the
    next call.

    It spares one other: the connection holding the restore lock
    (#1648). Ending it would release the lock in the middle of the
    replay and let a second restore in (#1571). It holds no table, so
    it is in nobody's way.

    Failures here are logged but non-fatal; if the pool drops are
    enough on their own (no other connections present) the replay
    proceeds normally.
    """
    full_env = _pg_subprocess_env(pg_env)  # allowlisted env, not the full api env (#1572)
    sql = (
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
        f"AND pid NOT IN ({_RESTORE_LOCK_HOLDERS_SQL});"
    )
    proc = await asyncio.create_subprocess_exec(
        "psql",
        "--set=ON_ERROR_STOP=0",
        f"--command={sql}",
        env=full_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        logger.warning("backup_restore_terminate_timeout")
        return
    if proc.returncode != 0:
        logger.warning(
            "backup_restore_terminate_nonzero",
            stderr=stderr.decode(errors="replace")[:300],
            stdout=stdout.decode(errors="replace")[:300],
        )


# #1363 — a full restore must land on a schema holding exactly what the
# archive carries. ``pg_restore --clean`` drops only the objects the ARCHIVE
# contains, so every table a later migration added survived the replay with
# its constraints. An archive older than ``dns_agent_bundle`` (every
# 2026.09.04-1 archive) then failed outright: ``--clean`` could not drop
# ``dns_server_pkey`` while ``dns_agent_bundle_server_id_fkey`` depended on
# it, and the single transaction rolled back to a 400. A newer table with no
# such key survived instead, and stopped the post-restore ``alembic upgrade``
# on "already exists" — the drift branch #1233 had to tighten, entered by a
# path that has nothing to do with a stale ``alembic_version``.
#
# So this runs first, in the SAME transaction as the replay: a failed replay
# rolls the clearing back with it and the database is untouched. It drops
# every table, view, sequence, standalone type and routine in ``public``
# except an extension's members — ``CREATE EXTENSION IF NOT EXISTS`` in the
# dump is then a no-op, and no extension needs re-creating (pg_trgm, #879, is
# optional and may not be creatable by this role). Backups dump the whole
# database with no exclusions, so nothing dropped here is lost: the archive
# recreates everything that should exist. Names are captured as text up
# front, because a CASCADE drop removes later rows' objects and a regclass of
# a dropped oid renders as a bare number.
#
# Before that block, ``_LOCK_PUBLIC_TABLES_SQL`` takes every table at once. The
# drops lock as they go, and every lock is held to the end of the transaction,
# while the appliance keeps working: the api, worker and agents reconnect the
# moment ``_terminate_other_db_connections`` has run. A session that read a
# table the drops had not reached yet and then waited for one they had already
# dropped closed a cycle when the drops reached the table it held, and
# PostgreSQL aborted the replay: "deadlock detected" at the clearing block's
# last line, a 400, nothing restored. So the lock block first ends the sessions
# of this role that came back and hold one of the tables, then takes every
# table in one ``LOCK TABLE``, inside a subtransaction: if a session that
# slipped in between still closes a cycle and PostgreSQL picks this side, only
# the attempt is rolled back, and it is tried again. Waits on anything else
# (autovacuum, which the deadlock check cancels after ``deadlock_timeout``; a
# long reader of another role) are waited out, as the drops always did.
_LOCK_PUBLIC_TABLES_SQL = """\
DO $lock$
DECLARE
    tables text;
    attempts integer := 0;
BEGIN
    -- Tables only: a LOCK on a view also locks whatever the view reads, wherever
    -- it lives, and a sequence cannot be LOCKed. The product has no views, and
    -- its sequences are only used through their tables' INSERTs.
    SELECT string_agg(format('%I.%I', n.nspname, c.relname), ', ' ORDER BY c.relname)
    INTO tables
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p')
      AND NOT EXISTS (
          SELECT 1 FROM pg_depend d
          WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
      );
    IF tables IS NULL THEN
        RETURN;
    END IF;
    LOOP
        -- Only this role's sessions: ending another role's (a superuser's) is
        -- refused with an ERROR, which would end the restore instead.
        PERFORM pg_terminate_backend(h.pid, 1000)
        FROM (
            SELECT DISTINCT l.pid
            FROM pg_locks l
            JOIN pg_class c ON c.oid = l.relation
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_stat_activity a ON a.pid = l.pid
            WHERE l.granted
              AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
              AND n.nspname = 'public'
              AND l.pid <> pg_backend_pid()
              AND a.usename = current_user
        ) h;
        BEGIN
            EXECUTE 'LOCK TABLE ' || tables || ' IN ACCESS EXCLUSIVE MODE';
            RETURN;
        EXCEPTION WHEN deadlock_detected THEN
            -- The attempt's locks went with its subtransaction.
            attempts := attempts + 1;
            IF attempts >= 10 THEN
                RAISE;
            END IF;
        END;
    END LOOP;
END
$lock$;
"""

_DROP_PUBLIC_SCHEMA_SQL = """\
DO $clear$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT format('%I.%I', n.nspname, c.relname) AS obj,
               CASE c.relkind
                   WHEN 'v' THEN 'VIEW'
                   WHEN 'm' THEN 'MATERIALIZED VIEW'
                   WHEN 'f' THEN 'FOREIGN TABLE'
                   WHEN 'S' THEN 'SEQUENCE'
                   ELSE 'TABLE'
               END AS kind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p', 'f', 'm', 'v', 'S')
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
          )
        -- Tables first; whatever they take with them is skipped by IF EXISTS.
        ORDER BY CASE c.relkind WHEN 'r' THEN 0 WHEN 'p' THEN 0 ELSE 1 END, c.relname
    LOOP
        EXECUTE format('DROP %s IF EXISTS %s CASCADE', r.kind, r.obj);
    END LOOP;

    FOR r IN
        SELECT format('%I.%I', n.nspname, t.typname) AS obj
        FROM pg_type t
        JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public'
          -- Not 'm': a multirange is internal to its range, which drops it.
          -- Dropping one directly is an ERROR, not a no-op, in any order.
          AND (
              t.typtype IN ('e', 'd', 'r')
              OR (t.typtype = 'c' AND EXISTS (
                  SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid AND c.relkind = 'c'
              ))
          )
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e'
          )
    LOOP
        EXECUTE format('DROP TYPE IF EXISTS %s CASCADE', r.obj);
    END LOOP;

    FOR r IN
        SELECT format('%I.%I(%s)', n.nspname, p.proname,
                      pg_get_function_identity_arguments(p.oid)) AS obj
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'
          )
    LOOP
        EXECUTE format('DROP ROUTINE IF EXISTS %s CASCADE', r.obj);
    END LOOP;
END
$clear$;
"""

_CLEAR_PUBLIC_SCHEMA_SQL = (
    # One NOTICE per cascaded constraint would otherwise bury the error, if any.
    "SET client_min_messages = warning;\n"
    + _LOCK_PUBLIC_TABLES_SQL
    # #6256 — read the live cluster membership while it is still there.
    + host_intents.CAPTURE_LIVE_MEMBERSHIP
    # #7319 — and what the DNS servers serve.
    + dns_servers.capture()
    + _DROP_PUBLIC_SCHEMA_SQL
)

_REPLAY_CHUNK_BYTES = 64 * 1024


def _error_excerpt(stderr: str, limit: int = 1500) -> str:
    """psql's stderr from its first ``ERROR`` line, which is the reason;
    anything before it is notices and warnings."""
    idx = stderr.find("ERROR:")
    if idx != -1:
        stderr = stderr[stderr.rfind("\n", 0, idx) + 1 :]
    return stderr[:limit]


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


# The command tags of the statements that end a transaction, as ``psql`` prints
# them. A dump from ``pg_dump`` / ``pg_restore`` has none of these statements.
_TRANSACTION_END_TAGS = frozenset(
    {b"COMMIT", b"ROLLBACK", b"PREPARE TRANSACTION", b"COMMIT PREPARED", b"ROLLBACK PREPARED"}
)


@dataclass
class _ReplayOutput:
    """What ``psql``'s stdout said about a replay."""

    #: The last line of our own script arrived: ``psql`` read and ran all of it.
    finished: bool = False
    #: A statement in the ARCHIVE'S part of the script ended the transaction.
    ended_transaction: bool = False
    #: The replay's transaction and server session, as printed ahead of the
    #: archive's first statement.
    xact_id: str | None = None
    backend_pid: int | None = None


# A replay of our own archives prints command tags and a few one-value results,
# all of them short lines of text.
_MAX_OUTPUT_LINE_BYTES = 64 * 1024


def _is_text(line: bytes) -> bool:
    if b"\0" in line:
        return False
    try:
        line.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _is_transaction_end(line: bytes) -> bool:
    """Whether ``line`` ends in the tag of a statement that ends a transaction.

    Output with no line end of its own (a binary ``COPY``) puts bytes in front
    of the tag that follows it. A space before the word is a table cell's
    padding, which ``psql`` never puts before a tag.
    """
    return any(
        line == tag or (line.endswith(tag) and not line.endswith(b" " + tag))
        for tag in _TRANSACTION_END_TAGS
    )


# ``psql`` exits with these when it ran to a stop by itself: 0 at the end of its
# input, 3 on a failed statement of the script. Killed, or with its connection
# lost (2), what it printed may lack the tags of statements that did run.
_PSQL_OWN_EXITS = frozenset({0, 3})


async def _watch_replay(
    stream: asyncio.StreamReader,
    before_commit: bytes,
    finished: bytes,
    *,
    note: bytes | None = None,
    out: _ReplayOutput | None = None,
) -> _ReplayOutput:
    """Drain ``psql``'s stdout to EOF and report on it.

    Line by line, keeping only the unfinished last line between reads, so a
    script that prints a lot costs no memory. ``before_commit`` is echoed just
    ahead of our own ``COMMIT``; a tag that ends a transaction before it can
    only come from the archive. Both markers are random per replay, and are
    looked for at the end of a line, since output before them may not have
    ended its own. A line that is too long or is not text could hide a tag, so
    it counts as the transaction having ended.

    The first line holding ``note`` is the prelude's: it names the replay's
    transaction and server session. It is taken into ``out`` as soon as it
    arrives, so that a caller can read it when ``psql`` has to be stopped.
    """
    out = out if out is not None else _ReplayOutput()
    noted = re.compile(re.escape(note) + rb" (\d+) (\d+)$") if note else None
    ours = False

    def read_line(line: bytes) -> None:
        nonlocal ours
        line = line.rstrip(b"\r")
        if len(line) > _MAX_OUTPUT_LINE_BYTES or not _is_text(line):
            out.ended_transaction = True
        if noted is not None and out.xact_id is None and (found := noted.search(line)):
            out.xact_id = found[1].decode("ascii")
            out.backend_pid = int(found[2])
        elif line.endswith(before_commit):
            ours = True
        elif line.endswith(finished):
            out.finished = True
        elif not ours and _is_transaction_end(line):
            out.ended_transaction = True

    tail = b""
    while chunk := await stream.read(_REPLAY_CHUNK_BYTES):
        *lines, tail = (tail + chunk).split(b"\n")
        for line in lines:
            read_line(line)
        if len(tail) > _MAX_OUTPUT_LINE_BYTES:
            # Do not hoard it; its end is all a marker or a tag needs.
            out.ended_transaction = True
            tail = tail[-4096:]
    if tail:
        read_line(tail)
    return out


# ``psql`` in restricted mode (:mod:`.psql_script`) on a backslash command.
_CLIENT_COMMAND_RE = re.compile(
    r"^psql:<stdin>:\d+: error: (backslash commands are restricted|\\unrestrict:)", re.MULTILINE
)

_CLIENT_COMMANDS_REASON = "the archive holds commands a SpatiumDDI backup never has"
_ENDED_TRANSACTION_REASON = "the archive's script ended the restore's transaction itself"
_STATE_UNKNOWN = (
    "whether anything was applied is not known. Check the data against the "
    "pre-restore safety dump, or restore that dump"
)
# Not a command ``psql`` has: it stops there, with an error, by itself.
_STOP_LINE = b"\n\\spatium_stop\n"


_COMMITTED = (
    "the restore's transaction was committed, so the archive has been applied, wholly "
    "or in part. Check the data against the pre-restore safety dump, or restore that dump"
)
# A replay keeps a lock for every table, index and constraint until its end, and
# PostgreSQL has room for a fixed number of them (#7648). Looked for by the name
# of the setting: the message itself comes in the server's language.
_LOCK_TABLE_SETTING = "max_locks_per_transaction"
_LOCK_TABLE_REASON = "PostgreSQL has no room for all the locks a restore takes"
# How long the end of a replay is asked for before it counts as not known.
_END_CHECK_SECONDS = 15


def _ended_transaction_error(stderr: str) -> BackupRestoreError:
    return BackupRestoreError(
        f"the restore failed and {_ENDED_TRANSACTION_REASON}, so part of the archive "
        "may have been applied. Restore the pre-restore safety dump, and do not use "
        f"this archive again ({_error_excerpt(stderr)})",
        audit_reason=_ENDED_TRANSACTION_REASON,
        points_at_safety_dump=True,
    )


async def _connect(db_url: str) -> asyncpg.Connection:
    return await asyncpg.connect(
        dsn=db_url.replace("postgresql+asyncpg://", "postgresql://", 1),
        timeout=5,
        command_timeout=5,
    )


async def _end_replay_session(db_url: str, out: _ReplayOutput) -> None:
    """End the server session of a replay whose ``psql`` did not stop by itself.

    PostgreSQL goes on with the running statement of a client that is gone, and
    the replay holds every table until it ends: nobody reads or writes, the row
    about the failed restore included (#7475). Best effort; where it cannot be
    done, the end of the transaction is reported as not known.
    """
    if out.backend_pid is None:
        return
    try:
        conn = await _connect(db_url)
        try:
            await conn.execute(
                "SELECT pg_catalog.pg_terminate_backend(pid) "
                "FROM pg_catalog.pg_stat_activity WHERE pid = $1 "
                "AND datname = current_database() AND usename = current_user",
                out.backend_pid,
            )
        finally:
            conn.terminate()
    except Exception as exc:  # noqa: BLE001 — must not replace the error being reported
        logger.warning("backup_restore_replay_session_not_ended", error=str(exc))
        return
    out.backend_pid = None


async def _transaction_status(db_url: str, out: _ReplayOutput) -> str | None:
    """``committed`` or ``aborted``, as the database says of the replay's
    transaction; None when it cannot be asked or has not ended in time.

    Asked on a new connection, once ``psql`` is gone: what ``psql`` printed can
    be cut short, and the server takes a moment to notice that it left.
    """
    if out.xact_id is None:
        return None
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _END_CHECK_SECONDS
    while True:
        try:
            conn = await _connect(db_url)
            try:
                status = await conn.fetchval(
                    "SELECT pg_catalog.pg_xact_status($1::text::xid8)", out.xact_id
                )
            finally:
                conn.terminate()
        except Exception as exc:  # noqa: BLE001 — then the state is not known
            logger.warning("backup_restore_transaction_status_unavailable", error=str(exc))
            status = None
        if status in ("committed", "aborted"):
            return str(status)
        if loop.time() >= deadline:
            return None
        await asyncio.sleep(0.25)


async def _replay_failure(
    db_url: str,
    out: _ReplayOutput,
    returncode: int | None,
    *,
    stderr_text: str,
    detail: str,
    reason: str,
    nothing_applied: BackupRestoreError | None = None,
) -> BackupRestoreError:
    """What a replay that did not complete says about what it left behind.

    The one place that decides it. ``nothing_applied`` is returned only when
    ``psql`` stopped by itself, so that all it printed arrived, showed no end of
    the transaction, and the database agrees that it was not committed.
    """
    if returncode not in _PSQL_OWN_EXITS:
        await _end_replay_session(db_url, out)
    if out.ended_transaction:
        return _ended_transaction_error(stderr_text)
    status = await _transaction_status(db_url, out)
    if status == "committed":
        return BackupRestoreError(
            f"{detail}; {_COMMITTED}",
            audit_reason=f"{reason}; the restore's transaction was committed",
            points_at_safety_dump=True,
        )
    # No note means the prelude's first statement never ran, so nothing did.
    if (
        nothing_applied is not None
        and returncode in _PSQL_OWN_EXITS
        and (out.xact_id is None or status == "aborted")
    ):
        return nothing_applied
    return BackupRestoreError(
        f"{detail}; {_STATE_UNKNOWN}",
        audit_reason=f"{reason}; {_STATE_UNKNOWN}",
        points_at_safety_dump=True,
    )


# Runs between the archive's script and the restore's closing checks, so the
# checks see their own session settings and not what the script left behind: a
# raised ``client_min_messages`` would hide their warnings, and a ``search_path``
# or a role of the script's choosing would change what their names mean.
_RESET_SESSION_SQL = (
    "RESET SESSION AUTHORIZATION;\n"
    "RESET ROLE;\n"
    "RESET ALL;\n"
    "SET client_min_messages = warning;\n"
    "SET search_path = pg_catalog, public;\n"
)


async def _replay_clean(
    source, db_url: str, *, producer=None, prelude: str | None = None, postlude: str = ""
) -> str:
    r"""Clear the schema and replay a SQL script, in ONE transaction (#1363).

    ``source`` yields the script's bytes: a plain dump read from disk, or
    ``pg_restore``'s script output for a custom-format archive (``producer``
    is that process, so its failure can be told apart). Everything reaches
    ``psql`` through stdin as one script, which opens the transaction
    (``BEGIN``), runs ``prelude``, the source and ``postlude``, and commits.
    The ``COMMIT`` is written into the script rather than left to
    ``psql --single-transaction``, which commits at end of input: a source that
    ends inside a comment or a string would swallow the postlude and still be
    committed. It is written only once ``producer`` has exited 0. The prelude is
    :data:`_CLEAR_PUBLIC_SCHEMA_SQL` for a full restore (read when called, not
    bound at import); a selective restore passes its own, which empties only
    the tables it reloads (#1693), and a ``postlude`` that runs after the
    script, in the same transaction.

    The script is streamed, not staged: an install's dump can be larger than
    the api pod's scratch space. A producer that dies half way through must
    never let psql reach our ``COMMIT``: psql is then given a line it refuses
    instead, and its exit drops the connection mid transaction, which rolls
    everything back, the clearing included.

    Returns psql's stderr, where the postlude reports what it did.

    Success is psql ACKNOWLEDGING the end of the script, not just exiting 0:
    a per-run token is ``\echo``-ed after the ``COMMIT`` (from a file psql is
    told to include, so the token is not in its input), and only its
    appearance on stdout proves psql read everything. Handing every byte to
    the pipe proves nothing, since psql can leave early with exit 0 (a
    ``\q``) while a small script still fits in the pipe.

    The source is the archive's SQL and runs with this role's rights, so it
    can also end the transaction itself. Nothing on the server forbids that;
    it is seen in the command tags psql prints (hence no ``--quiet``), and the
    error then says that part of the script may be applied. "Nothing was
    applied" is said only when no such sign was printed, ``psql`` stopped by
    itself, so that all it printed arrived, and the database says the
    transaction was not committed (:func:`_replay_failure`); otherwise the
    error says what is known, or that the state is not known.
    """
    if prelude is None:
        prelude = _CLEAR_PUBLIC_SCHEMA_SQL
    pg_env, _dbname = _pg_env_from_url(db_url)
    await _terminate_other_db_connections(pg_env)
    psql = await asyncio.create_subprocess_exec(
        "psql",
        "--no-psqlrc",
        "--set=ON_ERROR_STOP=1",
        "--file=-",
        env=_pg_subprocess_env(pg_env),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdin, stdout, stderr = psql.stdin, psql.stdout, psql.stderr
    assert stdin is not None and stdout is not None and stderr is not None
    nonce = secrets.token_hex(16)
    token = f"spatium-replay-complete-{nonce}".encode("ascii")
    before_commit = f"spatium-replay-before-commit-{nonce}".encode("ascii")
    note = f"spatium-replay-xact-{secrets.token_hex(16)}"
    note_statement = (
        f"SELECT '{note} ' || pg_catalog.pg_current_xact_id()::pg_catalog.text"
        " || ' ' || pg_catalog.pg_backend_pid()::pg_catalog.text;\n"
    )
    # The two end markers are echoed from files of their own, which psql is
    # told to include, so that the markers are never among the lines of its
    # input.
    markers = tempfile.TemporaryDirectory(prefix="spatium-replay-")
    includes: list[bytes] = []
    for number, marker in enumerate((before_commit, token)):
        path = Path(markers.name) / f"{number}.sql"
        path.write_bytes(b"\\echo " + marker + b"\n")
        includes.append(f"\\i '{path}'\n".encode())
    output = _ReplayOutput()
    watched = asyncio.ensure_future(
        _watch_replay(stdout, before_commit, token, note=note.encode("ascii"), out=output)
    )
    psql_stderr = asyncio.ensure_future(stderr.read())
    producer_stderr = (
        asyncio.ensure_future(producer.stderr.read())
        if producer is not None and producer.stderr is not None
        else None
    )

    async def kill_all() -> None:
        # psql's stdout already has its reader (the acknowledgement task), so
        # it is drained through that rather than by ``_stop``: two readers
        # on one stream is an error.
        killed = psql.returncode is None
        if killed:
            psql.kill()
        # Waits for the reader to hit EOF without re-raising anything it
        # failed with: cleanup must not replace the error being reported.
        await asyncio.wait({watched})
        await psql.wait()
        if killed:
            await _end_replay_session(db_url, output)
        if producer is not None:
            await _stop(producer)

    def psql_gone() -> bool:
        return psql.returncode is not None or stdin.is_closing()

    async def copy() -> bool:
        """Stream the script into psql; False when psql stopped reading.

        Our ending is left out when ``producer`` failed.

        Checked per chunk rather than left to the write: once psql exits,
        asyncio's pipe transport DISCARDS further writes and ``drain()`` does
        not raise, so a loop waiting for an exception would pump the rest of
        the dump into nothing before reporting the error.
        """
        try:
            stdin.write(b"BEGIN;\n" + note_statement.encode("ascii") + prelude.encode("utf-8"))
            await stdin.drain()
            async for chunk in source:
                if psql_gone():
                    return False
                stdin.write(chunk)
                await stdin.drain()
            if producer is not None:
                # psql runs what it reads as it reads it, so our COMMIT goes to
                # it only once the script is known to be whole.
                await producer.wait()
                if producer.returncode != 0:
                    return True
            # On its own line: the script need not end with a newline.
            stdin.write(
                b"\n"
                + (_RESET_SESSION_SQL + postlude).encode("utf-8")
                + includes[0]
                + b"COMMIT;\n"
                + includes[1]
            )
            await stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            return False
        return not psql_gone()

    delivered = False
    try:
        # One deadline for the whole replay, not one per step.
        async with asyncio.timeout(_PG_RESTORE_TIMEOUT_SECONDS):
            delivered = await copy()
            if not delivered:
                # psql stopped reading, which only an error does. Stop the
                # producer now: left running it blocks on a full pipe nobody
                # drains. psql's own error is the one to report.
                if producer is not None:
                    await _stop(producer)
            elif producer is not None:
                if producer.returncode != 0:
                    # Our COMMIT is never written. psql is stopped by a line
                    # it refuses rather than killed, so that everything it
                    # printed arrives and can be read.
                    err = (
                        (await producer_stderr).decode(errors="replace")[:1500]
                        if producer_stderr is not None
                        else ""
                    )
                    stdin.write(_STOP_LINE)
                    stdin.close()
                    await psql.wait()
                    await watched
                    failed = f"pg_restore failed (exit {producer.returncode})"
                    raise await _replay_failure(
                        db_url,
                        output,
                        psql.returncode,
                        stderr_text=(await psql_stderr).decode(errors="replace"),
                        detail=f"{failed}: {err}",
                        reason=failed,
                        nothing_applied=BackupRestoreError(
                            f"{failed}: {err}; nothing was applied", audit_reason=failed
                        ),
                    )
            if delivered:
                # End of input: psql COMMITs, or rolls back on an error in the
                # final statements.
                stdin.close()
            await psql.wait()
            await watched
    except TimeoutError as exc:
        await kill_all()
        # psql was killed, so a sign of an ended transaction counts but its
        # absence proves nothing.
        limit = "the replay exceeded its time limit"
        raise await _replay_failure(
            db_url,
            output,
            psql.returncode,
            stderr_text=limit,
            detail=f"restore replay exceeded {_PG_RESTORE_TIMEOUT_SECONDS}s timeout",
            reason=limit,
        ) from exc
    except BaseException:
        await kill_all()
        raise
    finally:
        markers.cleanup()
    if psql.returncode != 0 or not output.finished:
        stderr_text = (await psql_stderr).decode(errors="replace")
        if psql.returncode == 0:
            # psql left before the end of the script yet reported success (a
            # ``\q`` in it, say): it never reached our COMMIT.
            detail = (
                "replay stopped before the end of the archive (psql exited 0 without "
                "reading all of it)"
            )
            reason = "the replay stopped before the end of the archive"
            clean = BackupRestoreError(
                f"{detail}; nothing was applied, so there is no partial restore",
                audit_reason=reason,
            )
        else:
            detail = f"replay failed (psql exit {psql.returncode}): {_error_excerpt(stderr_text)}"
            reason = f"the dump did not replay (psql exit {psql.returncode})"
            if _LOCK_TABLE_SETTING in stderr_text:
                reason = f"{_LOCK_TABLE_REASON} ({_LOCK_TABLE_SETTING})"
                detail = (
                    f"{_LOCK_TABLE_REASON}. Set {_LOCK_TABLE_SETTING} to 256 or more on the "
                    f"database server, restart PostgreSQL, and restore this archive again. {detail}"
                )
            clean = BackupRestoreError(f"{detail}; nothing was applied", audit_reason=reason)
            if _CLIENT_COMMAND_RE.search(stderr_text):
                clean = BackupRestoreError(
                    f"{_CLIENT_COMMANDS_REASON[0].upper()}{_CLIENT_COMMANDS_REASON[1:]}, "
                    "and it was not restored",
                    audit_reason=_CLIENT_COMMANDS_REASON,
                )
        raise await _replay_failure(
            db_url,
            output,
            psql.returncode,
            stderr_text=stderr_text,
            detail=detail,
            reason=reason,
            nothing_applied=clean,
        )
    report = (await psql_stderr).decode(errors="replace")
    if output.ended_transaction:
        logger.error("backup_restore_script_ended_transaction")
        report += f"\n{host_intents.ENDED_TRANSACTION_MARKER}\n"
    return report


def _settle(tables: list[str] | None = None) -> str:
    """What every replay ends with: the restored rows that describe hosts and DNS
    servers, brought in line with the ones there are (#6151, #6256, #7319)."""
    return host_intents.replay_postlude(tables) + dns_servers.replay_postlude(tables)


def _replay_warnings(report: str) -> list[str]:
    return host_intents.restore_warnings(report) + dns_servers.restore_warnings(report)


async def _run_psql(script: bytes | Path, db_url: str) -> list[str]:
    """Replay a plain-format (Phase 1) dump over a cleared schema (#1363).

    The dump goes to ``psql`` in restricted mode (:mod:`.psql_script`). A
    custom-format archive needs no such frame: ``pg_restore`` writes it.

    Returns the warnings about what was not restored (#6151).
    """
    dump = script if isinstance(script, bytes) else await asyncio.to_thread(script.read_bytes)

    async def framed():
        for chunk in restricted_script(dump):
            yield chunk

    report = await _replay_clean(framed(), db_url, postlude=_settle())
    return _replay_warnings(report)


async def _run_pg_restore(dump_path: Path, db_url: str) -> list[str]:
    """Replay a ``--format=custom`` archive (Phase 2+) over a cleared schema.

    ``pg_restore`` turns the archive into its SQL script (``--file=-``), and
    :func:`_replay_clean` applies it after clearing the schema, in one
    transaction (#1363). ``--clean`` is gone: everything it would drop is
    already gone, and it never dropped what mattered — the tables the archive
    does not contain. ``--no-owner`` + ``--no-acl`` strip role/grant clauses
    (matched to pg_dump's flags). The same transaction ends by dropping the
    archive's one-time host requests and keeping the live install's cluster
    membership (:mod:`.host_intents`, #6151, #6256).
    """
    producer = await asyncio.create_subprocess_exec(
        "pg_restore",
        "--no-owner",
        "--no-acl",
        "--file=-",
        str(dump_path),
        # Script mode never connects, so it gets no connection credentials.
        env=_pg_subprocess_env({}),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout = producer.stdout
    assert stdout is not None

    async def script():
        while chunk := await stdout.read(_REPLAY_CHUNK_BYTES):
            yield chunk

    try:
        report = await _replay_clean(script(), db_url, producer=producer, postlude=_settle())
    finally:
        # _replay_clean reaps the producer on every path it owns; this covers
        # a failure before it gets that far (terminating connections, starting
        # psql), which would otherwise leave pg_restore blocked on a full pipe.
        await _stop(producer)
    return _replay_warnings(report)


# #1693 — the foreign keys of the tables a selective restore reloads are set
# aside for the load and put back before it commits, all in its one
# transaction. ``pg_restore --data-only`` loads tables in the archive's order,
# not in foreign-key order, and no order could do: ``ip_address`` and
# ``dns_record`` (with ``nmap_scan``), and ``asn`` and ``provider``, reference
# each other. ``--disable-triggers`` got past that by turning the foreign keys'
# triggers off, which PostgreSQL allows only a superuser, and the appliance
# connects as the app role, which owns the tables but is not one. Dropping a
# foreign key and adding it back needs only ownership, and adding it back
# checks every row it covers, which the disabled triggers never did: rows
# pointing at something that no longer exists end the restore with the
# constraint named, and the transaction rolls back.
#
# The definitions are read with an empty search_path, so they name every
# table with its schema: ``pg_restore``'s script empties the search_path
# before the put-back runs. The temporary table goes with the transaction.
_SET_ASIDE_FOREIGN_KEYS_SQL = """\
SELECT pg_catalog.set_config('search_path', '', false);
CREATE TEMPORARY TABLE spatium_restore_fkey ON COMMIT DROP AS
SELECT format('%I.%I', n.nspname, c.relname) AS tbl,
       k.conname,
       pg_catalog.pg_get_constraintdef(k.oid) AS def
FROM pg_catalog.pg_constraint k
JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE k.contype = 'f'
  -- A partition's copy of its parent's key goes with the parent's, and
  -- dropping one directly is an ERROR. The product has no partitions.
  AND k.conparentid = 0
  AND n.nspname = 'public'
  AND c.relname = ANY ({tables});
DO $setaside$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT tbl, conname FROM pg_temp.spatium_restore_fkey ORDER BY tbl, conname LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', r.tbl, r.conname);
    END LOOP;
END
$setaside$;
"""

# ``tables`` is the closure ``sections.cascade_closure`` computes from the
# models' foreign keys, and the TRUNCATE's CASCADE follows the DATABASE's. A
# foreign key a migration created and no model declares would let the CASCADE
# empty a table this restore does not reload, and that table's rows would be
# gone with nothing reporting it: the #781 loss, back through a gap nothing
# checks. So before anything is emptied, the closure is worked out again from
# the catalog, and a table it reaches outside ``tables`` refuses the restore,
# naming the table, with nothing changed.
_REFUSE_A_WIDER_CASCADE_SQL = """\
DO $closure$
DECLARE
    beyond text;
BEGIN
    WITH RECURSIVE reached(oid) AS (
        SELECT c.oid
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = ANY ({tables})
        UNION
        SELECT k.conrelid
        FROM pg_catalog.pg_constraint k
        JOIN reached r ON r.oid = k.confrelid
        WHERE k.contype = 'f' AND k.conparentid = 0
    )
    SELECT string_agg(format('%I.%I', n.nspname, c.relname), ', '
                      ORDER BY n.nspname, c.relname)
    INTO beyond
    FROM reached r
    JOIN pg_catalog.pg_class c ON c.oid = r.oid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT (n.nspname = 'public' AND c.relname = ANY ({tables}));
    IF beyond IS NOT NULL THEN
        RAISE EXCEPTION 'selective restore: TRUNCATE ... CASCADE would also empty %, '
            'which this restore does not reload (a foreign key the models do not '
            'declare); nothing was changed', beyond;
    END IF;
END
$closure$;
"""

_PUT_BACK_FOREIGN_KEYS_SQL = """\
DO $putback$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT tbl, conname, def FROM pg_temp.spatium_restore_fkey ORDER BY tbl, conname LOOP
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s', r.tbl, r.conname, r.def);
    END LOOP;
END
$putback$;
"""

# ``TRUNCATE … RESTART IDENTITY`` sends every sequence the emptied tables own
# back to its start, and ``pg_restore --data-only --table`` reloads their rows
# but never their sequences. Left there, each sequence hands out values its
# restored rows already hold: ``audit_log.seq`` has a unique index, so every
# audited write after a restore of ``audit`` (a login is one) failed with a
# duplicate key and answered 409, and a restore of ``dns`` did the same to the
# DHCP log ingest. So after the load, still in its one transaction, each
# sequence a reloaded table owns (a serial's or an identity's) is set to the
# largest value its column now holds, unless that is below where the sequence
# already stands (``setval`` would refuse one under the sequence's minimum).
# An empty table keeps the fresh start.
_PUT_SEQUENCES_PAST_THEIR_ROWS_SQL = """\
DO $sequences$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT format('%I.%I', sn.nspname, s.relname) AS seq,
               format('%I.%I', n.nspname, c.relname) AS tbl,
               a.attname AS col
        FROM pg_catalog.pg_depend d
        JOIN pg_catalog.pg_class s ON s.oid = d.objid AND s.relkind = 'S'
        JOIN pg_catalog.pg_namespace sn ON sn.oid = s.relnamespace
        JOIN pg_catalog.pg_class c ON c.oid = d.refobjid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = d.refobjsubid
        WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
          AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
          AND d.deptype IN ('a', 'i')
          AND n.nspname = 'public'
          AND c.relname = ANY ({tables})
        ORDER BY 1
    LOOP
        EXECUTE format(
            'SELECT pg_catalog.setval(%L, m) FROM (SELECT max(%I) AS m FROM %s) AS t '
            'WHERE m >= (SELECT last_value FROM %s)',
            r.seq, r.col, r.tbl, r.seq
        );
    END LOOP;
END
$sequences$;
"""


def _sql_text_array(values: list[str]) -> str:
    """``ARRAY['a', 'b']::text[]`` with each value quoted as a literal."""
    return "ARRAY[" + ", ".join("'" + v.replace("'", "''") + "'" for v in values) + "]::text[]"


def _selective_prelude(tables: list[str]) -> str:
    """What a selective replay runs before the archive's rows, in the same
    transaction: take the locks the way the full restore's clearing does,
    then ``TRUNCATE … RESTART IDENTITY CASCADE`` the tables it reloads.

    CASCADE is intentional: when an operator restores "DNS only" onto an
    install where IPAM rows reference DNS rows, the cascading DELETE wipes
    those references too, and ``tables`` is already the FK-cascade closure
    that gets them back (#781).

    The locks come first for the reason they do in a full restore (#1648):
    the api, worker and agents reconnect the moment
    :func:`_terminate_other_db_connections` has run, and the emptying now
    holds its locks until the load commits, so a session that read one of
    these tables and then waited on another would otherwise close a cycle
    with it and end the restore in "deadlock detected". Setting the foreign
    keys aside also locks the tables they point into, which the lock block
    has already taken.

    Before the TRUNCATE, a CASCADE that would reach past ``tables`` is
    refused (:data:`_REFUSE_A_WIDER_CASCADE_SQL`). Last, the foreign keys of
    ``tables`` are set aside (:data:`_SET_ASIDE_FOREIGN_KEYS_SQL`) after the
    TRUNCATE, whose CASCADE follows them.
    """
    quoted = ", ".join(f'"public"."{t}"' for t in tables)
    array = _sql_text_array(tables)
    return (
        # One NOTICE per cascaded table would otherwise bury the error, if any.
        "SET client_min_messages = warning;\n"
        + _LOCK_PUBLIC_TABLES_SQL
        + _REFUSE_A_WIDER_CASCADE_SQL.format(tables=array)
        # #6256 — as in a full restore, read before the rows go.
        + (host_intents.CAPTURE_LIVE_MEMBERSHIP if "appliance" in tables else "")
        + dns_servers.capture(tables)
        + f"TRUNCATE TABLE {quoted} RESTART IDENTITY CASCADE;\n"
        + _SET_ASIDE_FOREIGN_KEYS_SQL.format(tables=array)
        # An archive taken before a contract migration still names the
        # columns it dropped; put them back so its COPY loads. The restore
        # folds and drops them again after the migration step.
        + selective_readd_sql(tables)
    )


def _selective_postlude(tables: list[str]) -> str:
    """What a selective replay runs after the archive's rows, before its one
    transaction commits: put the foreign keys back, which checks every row
    loaded (:data:`_PUT_BACK_FOREIGN_KEYS_SQL`), then set each sequence the
    reloaded tables own past their rows
    (:data:`_PUT_SEQUENCES_PAST_THEIR_ROWS_SQL`)."""
    return _PUT_BACK_FOREIGN_KEYS_SQL + _PUT_SEQUENCES_PAST_THEIR_ROWS_SQL.format(
        tables=_sql_text_array(tables)
    )


async def _put_all_sequences_past_their_rows(db_url: str) -> None:
    """After a selective replay that failed: set every sequence a table owns
    past its rows, in a transaction of its own (#7476).

    ``setval`` is not undone by a rollback, and the tables a selective restore
    leaves alone keep their sequences, so one the replay set back would go on
    handing out values their rows already hold.
    """
    conn = await _connect(db_url)
    try:
        await conn.execute(
            _PUT_SEQUENCES_PAST_THEIR_ROWS_SQL.format(
                tables="ARRAY(SELECT t.tablename FROM pg_catalog.pg_tables t "
                "WHERE t.schemaname = 'public')"
            ),
            timeout=60,
        )
    finally:
        conn.terminate()


async def _run_selective_restore(dump_path: Path, db_url: str, tables: list[str]) -> list[str]:
    """Empty ``tables`` and reload their rows from a custom-format archive,
    in ONE transaction (#1693).

    ``tables`` is the selected sections' FK-cascade closure. ``pg_restore
    --data-only --table=…`` turns their rows into a script (``--file=-``,
    which never connects), and :func:`_replay_clean` runs it through one
    ``psql`` transaction after :func:`_selective_prelude` has
    emptied them and set their foreign keys aside, then puts the foreign
    keys back, which checks every row loaded, and sets the sequences the
    TRUNCATE restarted past the rows it reloaded (:func:`_selective_postlude`).

    Nothing here needs a superuser. ``--disable-triggers`` did: it emits
    ``ALTER TABLE … DISABLE TRIGGER ALL``, which PostgreSQL refuses to the
    app role an appliance connects as on any table with a foreign key, so
    every selective restore on an appliance failed (#1693).

    The emptying used to be a psql transaction of its own, which committed
    before the load started, so a load that failed for any reason left every
    table in the closure empty: ``alembic_version`` among them, which leaves
    the api not ready, so the operator could not reach the restore page to
    undo it. Now a failed load rolls the emptying back with it, and the
    database is as it was.

    ``pg_restore --table`` is repeatable; each table is passed on its own.
    """
    if not tables:
        raise BackupRestoreError("selective restore: no tables to load")
    cmd = [
        "pg_restore",
        "--data-only",
        "--no-owner",
        "--no-acl",
        "--file=-",
    ]
    for table in tables:
        cmd.extend(["--table", table])
    cmd.append(str(dump_path))
    producer = await asyncio.create_subprocess_exec(
        *cmd,
        # Script mode never connects, so it gets no connection credentials.
        env=_pg_subprocess_env({}),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout = producer.stdout
    assert stdout is not None

    async def script():
        while chunk := await stdout.read(_REPLAY_CHUNK_BYTES):
            yield chunk

    try:
        report = await _replay_clean(
            script(),
            db_url,
            producer=producer,
            prelude=_selective_prelude(tables),
            postlude=_selective_postlude(tables) + _settle(tables),
        )
    except BaseException as failure:
        try:
            await _put_all_sequences_past_their_rows(db_url)
        except Exception as exc:  # noqa: BLE001 — must not replace the replay's error
            logger.error("backup_restore_sequences_not_checked", error=str(exc))
            if isinstance(failure, BackupRestoreError):
                failure.args = (
                    f"{failure.args[0]}. The database's counters could not be checked "
                    "afterwards",
                )
        raise
    finally:
        # As in _run_pg_restore: reap the producer on a failure before the
        # replay owned it.
        await _stop(producer)
    return _replay_warnings(report)


async def _write_pre_restore_safety_dump(db) -> str | None:
    """Take a passphrase-less local archive of the *current* state
    before clobbering anything. The passphrase is the literal
    string ``pre-restore-safety`` — operators who need to read this
    archive use that constant. The intent is "let the operator roll
    back via a SQL replay if Phase 1a's hard-overwrite was a
    mistake," not "long-term forensic vault."

    Because that passphrase is public, filesystem permissions are the
    only protection for the SECRET_KEY inside: the directory is 0700
    (tightened if it already existed looser) and the file is created
    0600 up front, never written world-readable and chmod'd after.
    """
    try:
        PRE_RESTORE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    except (PermissionError, OSError) as exc:
        logger.warning(
            "pre_restore_safety_dir_unavailable",
            path=str(PRE_RESTORE_DIR),
            error=str(exc),
        )
        return None
    try:
        os.chmod(PRE_RESTORE_DIR, 0o700)
    except OSError as exc:
        # A directory this process doesn't own (a root-owned volume shared
        # through fsGroup) can't be tightened. That must not cost the
        # operator the rollback copy: the file below is still created 0600.
        logger.warning(
            "pre_restore_safety_dir_chmod_failed",
            path=str(PRE_RESTORE_DIR),
            error=str(exc),
        )
    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    # Random suffix + O_EXCL (#1571): the name had one-second
    # resolution and was written with an overwriting write, so two
    # restores in the same second overwrote the FIRST rollback copy
    # with the second — destroying exactly the copy the first
    # restore might need. O_EXCL makes a residual collision fail
    # this dump (soft-fail path below) instead of overwriting.
    name = f"pre-restore-{timestamp}-{secrets.token_hex(3)}.zip"
    # #6578 — tagged, so that pruning (here and by a destination's retention)
    # only ever touches this install's own dumps.
    tag = await ownership.safety_dump_tag(db)
    out_path = PRE_RESTORE_DIR / (ownership.with_tag(name, tag) if tag else name)
    try:
        archive_bytes, _filename = await build_backup_archive(
            db,
            passphrase="pre-restore-safety",
            passphrase_hint="auto pre-restore safety dump (issue #117 Phase 1a)",
        )
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(archive_bytes)
    except (BackupArchiveError, OSError) as exc:
        logger.warning(
            "pre_restore_safety_dump_failed",
            path=str(out_path),
            error=str(exc),
        )
        return None
    _prune_pre_restore_safety_dumps(keep=out_path)
    return str(out_path)


def _prune_pre_restore_safety_dumps(*, keep: Path) -> None:
    """Keep the newest ``PRE_RESTORE_KEEP_LAST_N`` safety dumps in
    ``PRE_RESTORE_DIR`` and delete the rest. This is the install's own local
    directory, so dumps with no owner tag (an older release wrote them) count
    with its own; one carrying another install's tag, on a shared volume, is
    left alone (#6578).

    Each dump holds the SECRET_KEY under a passphrase anyone can read in
    this file, so old copies are not harmless clutter. A target's
    retention already prunes them when a local-volume target points at
    this directory; without one they used to accumulate. Runs only after
    a new dump is written, never removes ``keep`` (the dump just taken),
    and only touches regular files named like a safety dump. A failure to
    delete is logged and does not fail the restore.
    """
    mine = ownership.tag_of(keep.name)
    try:
        dumps = [
            p
            for p in PRE_RESTORE_DIR.iterdir()
            if p.name.startswith(PRE_RESTORE_PREFIX)
            and p.name.endswith(".zip")
            and ownership.tag_of(p.name) in (mine, None)
            and not p.is_symlink()
            and p.is_file()
        ]
        dumps.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    except OSError as exc:
        logger.warning("pre_restore_safety_prune_failed", path=str(PRE_RESTORE_DIR), error=str(exc))
        return
    # The dump just written counts first whatever its mtime says, so a
    # clock step cannot make the prune delete it.
    ordered = [keep] + [p for p in dumps if p != keep]
    for dump in ordered[max(PRE_RESTORE_KEEP_LAST_N, 1) :]:
        try:
            dump.unlink()
            logger.info("pre_restore_safety_dump_pruned", path=str(dump))
        except OSError as exc:
            logger.warning("pre_restore_safety_prune_failed", path=str(dump), error=str(exc))


async def _collect_post_restore_warnings(db_url: str) -> list[str]:
    """Surface operator-actionable advisories after a restore.

    Currently flags PowerDNS DNSSEC zones (issue #127 Phase 4d):
    DNSSEC signing keys live in the agent's LMDB volume (NOT in
    this archive), so the destination agent will regenerate keys
    and produce *new* DS records on its first sync. The operator
    must re-publish those DS records to the parent registrar or
    DNSSEC validation will fail externally. The warning includes
    the count + a sample of zone names so the operator knows how
    much registrar work is queued up.
    """
    pg_env, _dbname = _pg_env_from_url(db_url)
    full_env = _pg_subprocess_env(pg_env)  # allowlisted env, not the full api env (#1572)
    sql = (
        "SELECT z.name FROM dns_zone z "
        "JOIN dns_server_group g ON g.id = z.group_id "
        "JOIN dns_server s ON s.group_id = g.id "
        "WHERE z.dnssec_enabled = TRUE "
        "AND z.deleted_at IS NULL "
        "AND s.driver = 'powerdns' "
        "GROUP BY z.name ORDER BY z.name LIMIT 11;"
    )
    proc = await asyncio.create_subprocess_exec(
        "psql",
        "--no-align",
        "--tuples-only",
        "--set=ON_ERROR_STOP=0",
        f"--command={sql}",
        env=full_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return []
    if proc.returncode != 0:
        return []
    zones = [line.strip() for line in stdout.decode(errors="replace").splitlines() if line.strip()]
    if not zones:
        return []
    sample = ", ".join(zones[:10])
    suffix = f" (and {len(zones) - 10} more)" if len(zones) > 10 else ""
    return [
        (
            f"PowerDNS DNSSEC: {len(zones)} signed zone(s) restored — "
            f"{sample}{suffix}. Signing keys live in the agent's LMDB "
            f"volume (not in this archive), so the destination agent "
            f"will regenerate keys on first sync and produce NEW DS "
            f"records. Re-publish those DS records to each zone's "
            f"parent registrar or external DNSSEC validation will fail."
        )
    ]


#: Session-level Postgres advisory lock serialising restores (#1571). The key
#: lives in ``app.core.restore_gate``, which the chart's ``wait-for-migrate``
#: init container also reads (#4678).
_RESTORE_LOCK_KEY = RESTORE_LOCK_KEY

#: The backend holding the restore lock, if any: the running restore's own
#: lock connection, which ``_terminate_other_db_connections`` must not end
#: (#1648). ``pg_locks`` shows a bigint key as its high half in ``classid``
#: and its low half in ``objid``, with ``objsubid`` 1. ``pid IS NOT NULL``
#: keeps a prepared transaction's lock from turning ``NOT IN`` into NULL.
_RESTORE_LOCK_HOLDERS_SQL = RESTORE_LOCK_HOLDERS_SQL


_LIVE_SESSIONS_SQL = "SELECT count(*) FROM user_session WHERE NOT revoked AND expires_at > now()"


async def _end_restored_sessions(db_url: str) -> int:
    """Revoke every ``user_session`` row the replay brought back.

    The archive's copy of the table replaces the live one, so a session that
    was revoked after the archive was taken comes back live, and so does every
    session that was live when the archive was made. A restore ends every
    session, as its notice says. Access tokens are accepted only while the
    row their ``jti`` names is live, and a refresh cookie only while the row
    its hash names is live and not rotated, so revoking the rows covers both;
    nothing else caches either decision (the idle timeout cache holds a
    setting, not a session). Rotation markers are cleared too, so no row can
    stand for a successor inside the rotation grace window.

    Every row is revoked and cleared, but the number returned counts only the
    sessions that were live at that moment: not already revoked and not past
    ``expires_at``. The archive's table also holds rows nobody could use. Runs
    on its own connection, like the
    other post-replay steps, because the app's pool was disposed. It runs
    immediately after the replay, so an older archive's table may lack the
    rotation columns; those rows are revoked without them.
    """
    from sqlalchemy import text  # noqa: PLC0415
    from sqlalchemy.exc import ProgrammingError  # noqa: PLC0415
    from sqlalchemy.ext.asyncio import create_async_engine  # noqa: PLC0415
    from sqlalchemy.pool import NullPool  # noqa: PLC0415

    from app.db import task_connect_args  # noqa: PLC0415

    engine = create_async_engine(db_url, poolclass=NullPool, connect_args=task_connect_args())
    try:
        try:
            async with engine.begin() as conn:
                live = await conn.scalar(text(_LIVE_SESSIONS_SQL))
                await conn.execute(
                    text(
                        "UPDATE user_session SET revoked = true, "
                        "rotated_at = NULL, rotated_to_id = NULL"
                    )
                )
                return int(live or 0)
        except ProgrammingError:
            # An archive older than the rotation columns, before the migration
            # has added them: there are no markers to clear, only rows to end.
            async with engine.begin() as conn:
                live = await conn.scalar(text(_LIVE_SESSIONS_SQL))
                await conn.execute(text("UPDATE user_session SET revoked = true"))
                return int(live or 0)
    finally:
        await engine.dispose()


async def _close_restored_key_overlaps(db_url: str) -> None:
    """Delete every ``agent_psk_overlap`` row after a replay (#4738).

    An open overlap makes a previous agent pre-shared key acceptable. The
    archive's rows may be from an overlap that was ended since, and a restore
    must not bring an old key back; an operator who still needs one opens it
    again. An archive older than the table leaves nothing to delete.
    """
    from sqlalchemy import text  # noqa: PLC0415
    from sqlalchemy.exc import ProgrammingError  # noqa: PLC0415
    from sqlalchemy.ext.asyncio import create_async_engine  # noqa: PLC0415
    from sqlalchemy.pool import NullPool  # noqa: PLC0415

    from app.db import task_connect_args  # noqa: PLC0415

    engine = create_async_engine(db_url, poolclass=NullPool, connect_args=task_connect_args())
    try:
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM agent_psk_overlap"))
    except ProgrammingError:
        pass  # no such table
    finally:
        await engine.dispose()


async def restore_lock_held(db) -> bool:
    """True while a restore holds the install-wide restore lock (#2097).

    A read of ``pg_locks``, not a ``pg_try_advisory_lock``: taking the lock,
    even for an instant, would refuse a restore that started in that instant
    as "already in progress". Nothing here blocks or changes state.

    The lock is held from before the replay until after the restore has
    settled the run claims its archive carried, so a caller that sees it
    free has either run before the replay or after the settle — never in the
    window between the replay's commit and the settle, where a restored
    claim reads as two hours old with nothing behind it.
    """
    from sqlalchemy import text  # noqa: PLC0415

    return bool(await db.scalar(text(f"SELECT EXISTS ({_RESTORE_LOCK_HOLDERS_SQL})")))


async def apply_backup_restore(db, *, db_url: str, **kwargs: Any) -> RestoreOutcome:
    """Restore under the install-wide advisory lock (#1571).

    ``pg_try_advisory_lock`` is non-blocking on purpose: a second
    restore is refused immediately with an operator-readable error
    rather than queued behind a replay that disposes the connection
    pool mid-flight.

    The lock is session-level, so it belongs to the connection that
    took it. That is a connection of its own, opened here and held for
    the whole restore (#1648). It used to be ``db``'s, but a session
    hands its connection back to the pool at every commit, and the rest
    of the restore ran on whatever connection it checked out next. With
    others idle in the pool that was a different one, where the unlock
    found nothing to release: the lock stayed behind on an idle pooled
    connection and refused every later restore as "already in
    progress", a second restore whose session checked out the holder got
    in while the first ran, and Phase 4's pool dispose dropped the lock
    before the replay. Nothing in the restore can take this connection
    away: it is not in the pool Phase 4 disposes, and
    ``_terminate_other_db_connections`` spares the lock's holder.
    Ending it releases the lock on every path, a cancelled request
    included, and a process that dies mid-restore releases it with its
    connection — it cannot wedge restores the way a row-based mutex
    could.
    """
    if db is None:  # unit tests drive the phases with stubs
        return await _apply_backup_restore_inner(db, db_url=db_url, **kwargs)
    # asyncpg takes ``postgresql://``, not SQLAlchemy's dialect URL (as the
    # rewrap does); the bounds are the app engine's (``app.db``).
    lock_conn = await asyncpg.connect(
        dsn=db_url.replace("postgresql+asyncpg://", "postgresql://", 1),
        timeout=5,
        command_timeout=30,
        server_settings={"application_name": "spatiumddi-restore-lock"},
    )
    try:
        if not await lock_conn.fetchval("SELECT pg_try_advisory_lock($1)", _RESTORE_LOCK_KEY):
            raise BackupRestoreError(
                "another restore is already in progress on this install — "
                "wait for it to finish before starting a second one"
            )
        try:
            return await _apply_backup_restore_inner(db, db_url=db_url, **kwargs)
        finally:
            try:
                released = await lock_conn.fetchval(
                    "SELECT pg_advisory_unlock($1)", _RESTORE_LOCK_KEY
                )
            except Exception:  # noqa: BLE001 — ending the connection releases it anyway
                logger.warning("backup_restore_advisory_unlock_failed", exc_info=True)
            else:
                if not released:
                    # Only if this connection lost the lock mid-restore, so
                    # the restore it guarded may not have run alone.
                    logger.error("backup_restore_advisory_lock_lost")
    finally:
        # terminate(), not close(): close() awaits the server's goodbye, and
        # a request cancelled again meanwhile (an anyio cancel scope cancels
        # at every await) leaves the socket open, and the lock on it.
        # terminate() drops the socket at once; the server ends the session,
        # and the lock with it if the unlock never ran.
        lock_conn.terminate()


def _schema_override_warning(direction_error: str) -> str:
    """The warning a restore made with ``allow_newer_schema`` leads its
    outcome with: the refusal it overrode, and what the api does on a
    schema newer than this build (#781, #2777)."""
    return (
        "Schema-direction check OVERRIDDEN: " + direction_error + " Restoring "
        "anyway because allow_newer_schema was set. The database's "
        "alembic_version may now be ahead of this build. An api pod that starts "
        "or restarts on it stays unready (/health/ready answers 503), and one "
        "already serving keeps serving only while every table and column this "
        "build uses is still in the database. Upgrade to a build at or past the "
        "archive's head."
    )


async def _apply_backup_restore_inner(
    db,
    *,
    archive_bytes: bytes,
    passphrase: str,
    confirmation_phrase: str,
    db_url: str,
    sections: list[str] | None = None,
    allow_newer_schema: bool = False,
    put_back: bool = False,
    restorer_ip: str | None = None,
) -> RestoreOutcome:
    """Validate, decrypt-check, take a safety dump, then replay the
    archive via psql (Phase 1 plain dumps) or pg_restore (Phase 2+
    custom dumps).

    When ``sections`` is None or empty → **full restore** (hard
    overwrite of every table). When ``sections`` is a non-empty
    list of section keys (from
    :mod:`app.services.backup.sections`) → **selective restore**:
    TRUNCATE CASCADE followed by ``pg_restore --data-only --table=…`` with
    the tables' foreign keys set aside and put back, in one
    transaction (#1693), over the
    **FK-cascade closure** of the selected sections' tables rather than
    the selection alone. ``platform_internal`` is always included
    (alembic_version + oui_vendor pin install state). Selective
    restore requires the archive to be in custom format —
    ``pg_restore --table=`` doesn't work on plain dumps.

    The closure is not an optimisation: ``CASCADE`` empties every table
    holding a foreign key into a truncated one, so restoring only the
    selection *deleted* the difference (#781). Everything CASCADE reaches
    is therefore restored from the same archive, and the tables that were
    pulled in beyond the selection come back on
    :attr:`RestoreOutcome.cascade_widened_tables` plus an operator-facing
    warning — the restore is deliberately wider than what was ticked, so
    it says so rather than doing it quietly.

    ``allow_newer_schema`` overrides the pre-replay refusal to restore an
    archive whose schema head this build does not know. It exists for the
    A/B-rollback case; the override is logged and the outcome leads with a
    warning that the api's schema-head readiness gate may now fail.

    ``put_back`` is the pre-upgrade snapshot's put-back (#5101): the same
    lock, clear and replay in one transaction, but nothing runs after the
    commit that moves the schema or the keys. No migrate-up (the point is
    that the older release finds its own head and nothing moves it again),
    no plaintext-column fold, and no rewrap (the snapshot carries no keys and
    the install's own already open its rows). Only
    :mod:`app.services.backup.pre_upgrade_putback` sets it.

    ``restorer_ip`` is the address of the person restoring. A Web UI or SSH
    source restriction of the archive's that would shut it out is not applied
    (#7376, :mod:`.access_restrictions`).

    The async ``db`` session is used only to pull the alembic head
    for the safety dump and to dispose of the connection pool
    cleanly before the subprocess runs. The actual schema rewrite
    happens out-of-process to avoid the SQLAlchemy connection
    pool fighting with the destructive replay.
    """
    if confirmation_phrase != CONFIRM_PHRASE:
        raise BackupRestoreError(f"confirmation phrase must be exactly '{CONFIRM_PHRASE}'")
    if not passphrase:
        raise BackupRestoreError("passphrase is required")

    started = datetime.now(UTC)
    schema_override_warning: str | None = None

    # Phase 1: parse + validate the archive, fail fast if it's
    # malformed, before taking the destructive safety dump path.
    manifest, db_bytes, dump_format, secrets_enc = extract_archive_members(archive_bytes)
    version_refusal = format_version_refusal(manifest.get("format_version"))
    if version_refusal is not None:
        raise BackupRestoreError(version_refusal)

    # Phase 2: passphrase verify. Decrypt secrets.enc up front so
    # we fail with "wrong passphrase" before deleting anything.
    # The PBKDF2 derivation is ~0.3 s of CPU by design; run it off
    # the event loop so a restore can't stall the api (#1568).
    try:
        secrets_payload = await asyncio.to_thread(
            decrypt_secrets, secrets_enc, passphrase=passphrase
        )
    except BackupCryptoError as exc:
        raise BackupRestoreError(str(exc)) from exc
    # An encrypted archive (#1362): the same passphrase opens the dump. The
    # secrets check above already proved it, so a failure here is a tampered
    # or truncated database member, still before anything is deleted.
    try:
        db_bytes = await asyncio.to_thread(open_dump_member, manifest, db_bytes, passphrase)
    except BackupCryptoError as exc:
        raise BackupRestoreError(str(exc)) from exc

    # Phase 2b: refuse a schema we cannot migrate forward, while the
    # database is still intact. The same test runs post-replay inside
    # ``maybe_upgrade_after_restore``, but by then the data is already
    # overwritten and "refusing" only reports the damage (#781).
    # Prefer the manifest, fall back to secrets.enc — which carries the same
    # head and is already decrypted by Phase 2. Reading only the manifest let
    # an archive with no recorded schema_version slip past the gate entirely,
    # even though the head was recoverable a few lines up.
    direction_error = schema_direction_error(
        manifest.get("schema_version") or secrets_payload.get("schema_version")
    )
    if direction_error and not allow_newer_schema:
        raise BackupRestoreError(direction_error)
    if direction_error and allow_newer_schema:
        # The refusal exists because ``alembic_version`` ending up ahead
        # of the running code keeps this build's api out of service. An
        # api pod that starts on such a database is refused: readiness
        # answers 503 on a newer schema until the process has been Ready
        # at its own head, and wait-for-migrate holds new pods back. A pod
        # already in service keeps serving only while every table and
        # column its image uses is present, and readiness fails once one
        # is missing (#2777). That is a real failure, but making it
        # absolute removed the A/B-rollback path, where an operator who
        # rolled back *because* the new build broke is told to upgrade
        # into the build they just escaped (#781).
        #
        # It also catches more than it means to: ``_is_ancestor``
        # returns False on ANY exception, so a forked, squashed or
        # renamed revision is indistinguishable from a genuinely newer
        # one. This override covers that case too.
        logger.warning(
            "backup_restore_newer_schema_override",
            detail=direction_error,
            manifest_schema_version=manifest.get("schema_version"),
        )
        schema_override_warning = _schema_override_warning(direction_error)

    # Phase 2c (#1575): selective-restore shape checks. Both refusals
    # below are knowable from the parsed archive + the caller's section
    # list alone, so they run HERE — before the Phase 3 safety dump
    # writes a full-size archive to disk and Phase 4 disposes the
    # connection pool. They used to sit in Phase 5, after both, so every
    # invalid selective attempt paid for a safety dump and a pool cycle
    # and got refused anyway.
    selective = bool(sections)
    if selective and dump_format != "custom":
        raise BackupRestoreError(
            "selective restore needs an archive whose database dump is in "
            "pg_dump's custom format (dump_format=custom). This archive is "
            "plain SQL — only full restore is supported."
        )
    if selective:
        from app.services.backup.sections import SECTIONS_BY_KEY  # noqa: PLC0415

        unknown_sections = [k for k in sections or [] if k not in SECTIONS_BY_KEY]
        if unknown_sections:
            raise BackupRestoreError(
                f"unknown section keys: {unknown_sections}. Call GET /backup/sections "
                "for the catalog."
            )

    # Phase 3: pre-restore safety dump. Soft-fails — if the api
    # container can't write to ``/var/lib/spatiumddi/backups`` (no
    # mounted volume in dev compose, e.g.) we proceed with a logged
    # warning. Operators on production deployments should mount the
    # path, which is documented in the deployment guide.
    pre_restore_path = await _write_pre_restore_safety_dump(db)

    # Phase 4: dispose of SQLAlchemy's connection pool. psql opens
    # its own connection, and leaving the async pool busy stalls
    # the replay's DROP / TRUNCATE statements (the schema clearing
    # of a full restore, the TRUNCATE of a selective one) — we'd
    # deadlock against the worker / beat / agents reading at the
    # same time. ``engine.dispose()`` closes every pooled
    # connection cleanly so the pool comes back empty after the
    # restore. ``_terminate_other_db_connections`` (called by each
    # replay helper below) then kicks anything still attached
    # via the worker / beat / agent containers' own engines.
    from app.db import engine as global_engine  # noqa: PLC0415

    await db.close()
    await global_engine.dispose()

    # Phase 5: replay. Three paths:
    #  - selective restore (sections supplied) — TRUNCATE +
    #    ``pg_restore --data-only --table=…``, foreign keys set aside and
    #    put back, in one transaction. Requires custom format; plain
    #    archives can't be selective.
    #  - full restore against custom format → ``pg_restore``.
    #  - full restore against plain format → ``psql``. Phase 1
    #    archives stay restorable through this path forever.
    # ``selective`` and the two selective-shape refusals (plain format,
    # unknown section keys) are decided in Phase 2c, before the safety
    # dump and the pool disposal (#1575).
    restored_sections: list[str] | None = None
    restored_tables: list[str] | None = None
    cascade_widened: list[str] = []
    # The appliance registry is replaced by a full restore, and by a selective
    # one whose TRUNCATE ... CASCADE reaches it. Capture the live rows first
    # so the running supervisor stays known to the restored database (#4677).
    identity_snapshot = None
    identity_snapshot_error: str | None = None
    try:
        identity_snapshot = await appliance_identity.snapshot(db_url)
    except Exception as exc:  # noqa: BLE001 — never block a restore on the capture
        logger.error("backup_restore_identity_snapshot_failed", error=str(exc))
        identity_snapshot_error = str(exc)

    # #7376 — the source restrictions in force now, read before the replay
    # replaces them.
    live_access = None
    access_warnings: list[str] = []
    try:
        live_access = await access_restrictions.read(db_url)
    except Exception as exc:  # noqa: BLE001 — never block a restore on the capture
        logger.error("backup_restore_access_snapshot_failed", error=str(exc))
        access_warnings.append(
            f"The Web UI and SSH source restrictions could not be read before the restore ({exc}), "
            "so the archive's were not checked against your address. Check them now."
        )

    try:
        with tempfile.TemporaryDirectory(prefix="spatium-restore-") as tmpdir:
            if selective:
                # Lazy import — keeps the section catalog out of the
                # restore module's import graph for callers that don't
                # touch selective.
                from app.services.backup.sections import (  # noqa: PLC0415
                    cascade_closure,
                    tables_for_sections,
                )

                requested = list(sections or [])
                # ``platform_internal`` (alembic_version + oui_vendor)
                # always rides along — the schema head pin + the OUI
                # cache are install-state, not user-data, and a
                # selective restore that omits them yields a confusing
                # half-state.
                effective = list(requested)
                if "platform_internal" not in effective:
                    effective.append("platform_internal")
                selected_tables = tables_for_sections(effective)
                restored_sections = effective

                # The TRUNCATE below is CASCADE, so it also empties every
                # table holding a foreign key into a selected one —
                # catalogued or not, chosen or not. Restoring only the
                # selection therefore DELETED the difference: measured on
                # the shipped catalog, "auth" cascades into 130 tables and
                # refilled 11 (#781). Restore the whole closure instead, so
                # everything the operation touches ends consistent with the
                # archive. Deliberately wider than the operator ticked —
                # but the alternative is not "narrower", it is "emptied".
                closure = cascade_closure(selected_tables)
                cascade_widened = sorted(closure - set(selected_tables))
                # Preserve the catalog's ordering for the selection, then
                # append the widened set; pg_restore resolves its own
                # dependency order, so this only affects readability.
                restored_tables = selected_tables + cascade_widened
                if cascade_widened:
                    logger.info(
                        "backup_restore_cascade_widened",
                        selected_sections=effective,
                        selected_table_count=len(selected_tables),
                        widened_table_count=len(cascade_widened),
                        widened_tables=cascade_widened,
                    )

                dump_path = Path(tmpdir) / "database.dump"
                dump_path.write_bytes(db_bytes)
                # Empty the selection + everything CASCADE reaches, and reload
                # that same closure, in one transaction (#1693).
                host_warnings = await _run_selective_restore(dump_path, db_url, restored_tables)
            elif dump_format == "custom":
                dump_path = Path(tmpdir) / "database.dump"
                dump_path.write_bytes(db_bytes)
                host_warnings = await _run_pg_restore(dump_path, db_url)
            else:
                # Streamed from the bytes already in memory: staging them on
                # disk only to read them back cost a full write of the dump.
                host_warnings = await _run_psql(db_bytes, db_url)
    except Exception as exc:
        # The answer and the audit row name this restore's safety dump (#7476).
        if isinstance(exc, BackupRestoreError):
            exc.note_safety_dump(pre_restore_path)
        else:
            exc.pre_restore_path = pre_restore_path  # type: ignore[attr-defined]
        raise

    # A restore ends every session, as its notice says (sessions). Right after
    # the replay commits, before the migration, the fold and the rewrap: a
    # restored row is accepted from that commit until it is revoked, and those
    # steps can take minutes. Only when the replay reached ``user_session``: a
    # selective restore of other sections leaves the live table alone.
    sessions_ended: int | None = None
    sessions_warning: str | None = None
    if restored_tables is None or "user_session" in restored_tables:
        try:
            sessions_ended = await _end_restored_sessions(db_url)
        except Exception as exc:  # noqa: BLE001 — the data is in; say so loudly
            logger.error("backup_restore_end_sessions_failed", error=str(exc))
            sessions_ended = -1
            sessions_warning = (
                "Could not end the sessions restored from the archive "
                f"({exc}). Sign-ins from before the restore may still be accepted; "
                "end them from Administration, Sessions."
            )

    if restored_tables is None or "agent_psk_overlap" in restored_tables:
        try:
            await _close_restored_key_overlaps(db_url)
        except Exception as exc:  # noqa: BLE001 — the data is in; say so in the log
            logger.error("backup_restore_close_key_overlaps_failed", error=str(exc))

    # #7376 — and before the migration too: put back a source restriction
    # whose restored replacement would shut the person restoring out.
    if live_access is not None and (
        restored_tables is None or "platform_settings" in restored_tables
    ):
        try:
            access_warnings = await access_restrictions.keep_restorer_in(
                db_url, live_access, restorer_ip
            )
        except Exception as exc:  # noqa: BLE001 — the data is in; say so loudly
            logger.error("backup_restore_access_check_failed", error=str(exc))
            access_warnings.append(
                "Could not check the restored Web UI and SSH source restrictions against your "
                f"address ({exc}). Check them now, before your session ends."
            )

    # Phase 6: alembic upgrade-on-restore. The destination DB is now
    # at the source's schema head; if local code expects a newer
    # head, run ``alembic upgrade head`` over the just-restored DB
    # so the install boots cleanly without operator intervention.
    # Same-head + truly-newer-source cases are no-ops with diagnostic
    # state. Failures are surfaced, never raised — operator can
    # re-run ``alembic upgrade head`` manually.
    migration_outcome: MigrationOutcome
    if put_back:
        migration_outcome = MigrationOutcome(
            state="up_to_date",
            source_head=manifest.get("schema_version"),
            local_head=manifest.get("schema_version"),
            migrations_applied=[],
        )
    else:
        try:
            migration_outcome = await maybe_upgrade_after_restore(
                manifest_schema_version=manifest.get("schema_version"),
                db_url=db_url,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("backup_restore_migration_failed", error=str(exc))
            migration_outcome = MigrationOutcome(
                state="failed",
                source_head=manifest.get("schema_version"),
                local_head=None,
                migrations_applied=[],
                error=f"migration step aborted: {exc}",
            )

    # Phase 6b: a selective restore of an archive taken before a contract
    # migration re-added the plaintext secret columns that migration dropped
    # (see ``_selective_prelude``). Encrypt whatever they hold into their
    # empty ``*_encrypted`` columns and drop them again, leaving each target
    # written into disabled with an audit row, as the migration does. Before
    # the rewrap: the values are encrypted under this install's key, which
    # the rewrap recognises and leaves alone. Non-fatal, like the steps
    # around it.
    fold_warning: str | None = None
    if not put_back:
        try:
            fold = await fold_dropped_plaintext_columns(db_url)
            disabled_names = [t.display for t in fold.disabled]
            # The upgrade step's migration runs the same fold (a full restore, or
            # a selective one whose archive sits before the drop) and records it
            # only in the audit log; name those targets too.
            try:
                for name in await disabled_since(db_url, started):
                    if name not in disabled_names:
                        disabled_names.append(name)
            except Exception as exc:  # noqa: BLE001 — a report, not the fold
                logger.warning("backup_restore_disabled_targets_scan_failed", error=str(exc))
            if disabled_names:
                fold_warning = disabled_warning(disabled_names)
        except Exception as exc:  # noqa: BLE001
            logger.error("backup_restore_legacy_plaintext_fold_failed", error=str(exc))
            fold_warning = (
                "Plaintext columns from an older archive could not be folded into "
                f"their encrypted columns ({exc}). They are not read by the "
                "application; re-run the restore once the cause is fixed."
            )

    # Phase 6c: the unmapped columns the same prelude re-added (nothing to
    # fold; they only let the archive's COPY load). Non-fatal.
    try:
        await drop_readded_unmapped_columns(db_url)
    except Exception as exc:  # noqa: BLE001
        logger.error("backup_restore_unmapped_columns_drop_failed", error=str(exc))

    # #7319 — what the replay could not settle for the DNS servers in an older schema,
    # and which of them a restore does not reach.
    dns_server_warnings = await dns_servers.after_upgrade(db_url, restored_tables)

    # #6255 — an older archive stores "unsigned" for domains nothing had
    # looked up. Non-fatal; a put-back restores an older schema.
    if not put_back and (restored_tables is None or "domain" in restored_tables):
        try:
            await forget_unanswered_dnssec(db_url)
        except Exception as exc:  # noqa: BLE001
            logger.warning("backup_restore_domain_dnssec_reset_failed", error=str(exc))

    # #6036 — a forwarding target's stored delivery result is the archive's,
    # not this install's. Non-fatal; a put-back restores an older schema.
    if not put_back and (restored_tables is None or "audit_forward_target" in restored_tables):
        try:
            await forward_status.clear_all(db_url)
        except Exception as exc:  # noqa: BLE001
            logger.warning("backup_restore_forward_status_clear_failed", error=str(exc))

    # Phase 7: cross-install secret rewrap. Walks every Fernet-
    # encrypted column + the backup_target.config JSONB blob and
    # re-encrypts with the destination install's key. No-op when
    # source + dest keys match. Failures are counted, not raised —
    # one bad row mustn't kill an otherwise-clean restore.
    # Runs AFTER the alembic upgrade so the schema is at the local
    # code's expected shape (encrypted columns may have moved /
    # been renamed across migrations).
    from app.config import credential_key_writes_deferred  # noqa: PLC0415
    from app.config import settings as _settings  # noqa: PLC0415

    if put_back or "platform_secret_key" not in secrets_payload:
        # A put-back never rewraps: its rows are this install's own. An
        # exclude-secrets archive carries no key, and every value it would
        # have decrypted was scrubbed from the dump: nothing to rewrap.
        rewrap_outcome = RewrapOutcome()
    else:
        try:
            rewrap_outcome = await rewrap_secrets(
                db_url=db_url,
                source_secret_key=secrets_payload.get("platform_secret_key", "") or "",
                source_credential_key=secrets_payload.get("platform_credential_encryption_key", "")
                or "",
                dest_secret_key=_settings.secret_key,
                dest_credential_key=_settings.credential_encryption_key or "",
                # #1358 — honour the same write deferral as app.core.crypto.
                dest_defer_dedicated_writes=credential_key_writes_deferred(
                    _settings.credential_key_since, _settings.version
                ),
            )
        except Exception as exc:  # noqa: BLE001
            # Rewrap failure shouldn't blow away the whole restore —
            # the data is in. Log loudly + surface in the response so
            # the operator knows to apply the recovered SECRET_KEY
            # manually.
            #
            # ``rewrap_secrets`` now absorbs walk failures itself and returns
            # a partial outcome with ``aborted=True``, precisely so the
            # counters survive; this branch is the backstop for something
            # raised before it could (a bad key pair, say). A fresh
            # ``RewrapOutcome()`` is honest HERE — nothing was walked — but it
            # was NOT honest when it also swallowed a mid-walk abort (#781).
            logger.error("backup_restore_rewrap_failed", error=str(exc))
            rewrap_outcome = RewrapOutcome()
            rewrap_outcome.aborted = True
            rewrap_outcome.failures.append({"reason": f"rewrap-aborted: {exc}"})

    # Phase 7b (#4677): put this install's own appliance identity back.
    adoption = appliance_identity.AdoptionOutcome()
    if identity_snapshot_error is not None:
        adoption.warnings.append(
            "This install's appliance identity could not be read before the restore "
            f"({identity_snapshot_error}), so it was not kept. The appliance will be refused "
            "by the control plane until it is paired again."
        )
    if identity_snapshot is not None and (
        restored_tables is None or "appliance" in restored_tables
    ):
        try:
            adoption = await appliance_identity.adopt(db_url, identity_snapshot)
        except Exception as exc:  # noqa: BLE001 — the data is in
            logger.error("backup_restore_identity_adopt_failed", error=str(exc))
            adoption.warnings.append(
                f"This install's appliance identity could not be kept ({exc}). The appliance "
                "will be refused by the control plane until it is paired again."
            )

    # Phase 7c (#6269): a control-plane member this cluster has no node for is
    # not one. After the identity carry, so the running node's row is its own.
    cluster = cluster_nodes.ClusterOutcome()
    if restored_tables is None or "appliance" in restored_tables:
        try:
            cluster = await cluster_nodes.settle(db_url)
        except Exception as exc:  # noqa: BLE001 — the data is in
            logger.error("backup_restore_cluster_nodes_not_settled", error=str(exc))
            cluster.warnings.append(
                f"Could not check the control-plane members against this cluster ({exc}). "
                "Restore the same backup again."
            )
    if cluster.checked:
        host_warnings = [w for w in host_warnings or [] if not host_intents.is_unchecked(w)]

    # Phase 4d (issue #127): scan the restored DB for PowerDNS
    # DNSSEC-enabled zones and surface a registrar-republish
    # advisory. Failure here is non-fatal — the data is in.
    try:
        post_warnings = await _collect_post_restore_warnings(db_url)
    except Exception as exc:  # noqa: BLE001
        logger.warning("backup_restore_warning_scan_failed", error=str(exc))
        post_warnings = []

    # #2097 — the archive holds its own run's ``in_progress`` claim. Settle
    # it now, or the target refuses Run now and sits off its schedule until
    # the 2 h reap marks a run that succeeded as failed. Needs the
    # backup-target table to have been restored.
    reconciled: list[dict[str, Any]] = []
    if restored_tables is None or "backup_target" in restored_tables:
        try:
            from sqlalchemy.ext.asyncio import (  # noqa: PLC0415
                async_sessionmaker,
                create_async_engine,
            )
            from sqlalchemy.pool import NullPool  # noqa: PLC0415

            from app.db import _json_serializer, task_connect_args  # noqa: PLC0415
            from app.services.backup.runner import (  # noqa: PLC0415
                reconcile_restored_run_claims,
            )

            # The database the restore just wrote (``db_url``), as every
            # other phase uses — not the app's pooled engine, which Phase 4
            # disposed and which need not point at the same database.
            reconcile_engine = create_async_engine(
                db_url,
                poolclass=NullPool,
                json_serializer=_json_serializer,
                connect_args=task_connect_args(),
            )
            try:
                async with async_sessionmaker(reconcile_engine, expire_on_commit=False)() as rdb:
                    reconciled = await reconcile_restored_run_claims(rdb, manifest=manifest)
            finally:
                await reconcile_engine.dispose()
        except Exception as exc:  # noqa: BLE001 — the data is in; the 2 h reap still backstops
            logger.warning("backup_restore_reconcile_failed", error=str(exc))
            post_warnings.append(
                "Could not settle backup targets left 'in progress' by the restored "
                f"archive ({exc}); they free themselves after 2 hours."
            )

    if sessions_warning:
        post_warnings.append(sessions_warning)

    # The override is the first thing an operator should read back.
    if schema_override_warning:
        post_warnings.insert(0, schema_override_warning)
    if fold_warning:
        post_warnings.append(fold_warning)
    post_warnings.extend(access_warnings)
    post_warnings.extend(adoption.warnings)
    # #6151 — what the replay found pending in the archive and dropped. The
    # ``or []`` is for tests that stand a replay in with a stub.
    post_warnings.extend(host_warnings or [])
    post_warnings.extend(dns_server_warnings)
    post_warnings.extend(cluster.warnings)

    # Say plainly that the restore reached past the ticked sections.
    # An operator who picked "DNS" and finds their IPAM rows reverted
    # should learn it here, not by noticing later.
    if cascade_widened:
        post_warnings.append(
            f"Selective restore also restored {len(cascade_widened)} table(s) outside "
            "the sections you selected, because a foreign key from them into the "
            "selected data means PostgreSQL's TRUNCATE ... CASCADE would otherwise "
            "have emptied them without repopulating: "
            + ", ".join(cascade_widened[:12])
            + (f", and {len(cascade_widened) - 12} more" if len(cascade_widened) > 12 else "")
            + "."
        )

    # A half-migrated credential store is the one restore outcome an
    # operator must act on immediately, so it rides the same amber
    # warnings channel the DNSSEC-republish advisory uses rather than
    # sitting in a counter nobody reads (#781).
    if rewrap_outcome.aborted:
        total = len(ENCRYPTED_COLUMNS) + len(JSONB_ENCRYPTED_FIELDS)
        post_warnings.append(
            "Secret rewrap stopped part-way through: "
            f"{rewrap_outcome.columns_visited} of {total} encrypted locations "
            f"(columns and JSONB fields) were visited and "
            f"{rewrap_outcome.rewrapped_rows} row(s) were re-encrypted under this "
            "install's key. The rest are still encrypted with the SOURCE install's "
            "key and will fail to decrypt. Recover the source key from the "
            "archive's secrets.enc and re-run the restore, or the affected "
            "credentials must be re-entered by hand."
        )

    duration_ms = int((datetime.now(UTC) - started).total_seconds() * 1000)
    logger.info(
        "backup_restore_applied",
        manifest_app_version=manifest.get("app_version"),
        manifest_schema_version=manifest.get("schema_version"),
        pre_restore_path=pre_restore_path,
        duration_ms=duration_ms,
        selective=selective,
        restored_sections=restored_sections,
        migration_state=migration_outcome.state,
        migrations_applied=len(migration_outcome.migrations_applied),
        rewrap_same_install=rewrap_outcome.same_install,
        rewrap_rows=rewrap_outcome.rewrapped_rows,
        rewrap_jsonb=rewrap_outcome.rewrapped_jsonb_fields,
        rewrap_idempotent=rewrap_outcome.skipped_idempotent_rows,
        rewrap_failed=rewrap_outcome.failed_rows,
        rewrap_aborted=rewrap_outcome.aborted,
        warning_count=len(post_warnings),
    )
    return RestoreOutcome(
        manifest=manifest,
        pre_restore_path=pre_restore_path,
        secrets_payload_keys=sorted(secrets_payload.keys()),
        duration_ms=duration_ms,
        selective=selective,
        restored_sections=restored_sections,
        restored_tables=restored_tables,
        cascade_widened_tables=cascade_widened,
        migration=migration_outcome,
        rewrap=rewrap_outcome,
        warnings=post_warnings,
        reconciled_backup_targets=reconciled,
        sessions_ended=sessions_ended,
        adopted_appliances=adoption.adopted,
        set_aside_appliances=cluster.set_aside,
    )
