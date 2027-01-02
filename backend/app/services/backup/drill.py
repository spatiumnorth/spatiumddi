"""Restore-verification drills (issue #702).

A drill answers the one question the backup subsystem could not:
*is the archive we wrote last night actually restorable?* It
downloads a target's newest archive, replays it into a throwaway
scratch database, runs a fixed assertion set against the result,
and drops the scratch database again.

**The live database is never written to.** The scratch database's
name is generated here from a fixed prefix plus random hex — never from
operator input, and never equal to the live database name
(:func:`_scratch_db_name` asserts both). The name is not what keeps the
promise, though: the dump is SQL from a destination and can say anything.
So everything that touches the scratch database (replay, keeper,
assertions) logs in as a role made for that one drill, which owns the
scratch database and nothing else (:mod:`.drill_account`), and ``psql``
takes the dump in its restricted mode (:mod:`.psql_script`).

Deliberately *not* built on :func:`app.services.backup.restore.apply_backup_restore`:
that function takes a pre-restore safety dump against the live
session and disposes the live engine's connection pool, which is
correct for an operator-initiated restore and actively wrong for an
unattended background drill. The replay helpers here are local for
the same reason — ``restore._run_psql`` terminates every other
connection to its target database, which must never become
something a drill can do.

Verdict vocabulary — ``failed`` and ``error`` are operationally
distinct and worth keeping apart:

* ``failed`` — the drill reached a verdict and the archive did not
  hold up (malformed, wrong passphrase, replay aborted, an
  assertion did not pass). This is a real finding about the backup.
* ``error`` — the drill could not reach a verdict at all
  (destination unreachable, scratch database couldn't be created).
  This says nothing about the archive.
* ``cannot_drill`` — this install cannot drill the destination as it is
  set up (write-only, or no temporary database account can be made).

Only ``failed`` should page someone about their backups.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import secrets as secrets_mod
import tempfile
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import exists, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy.pool import NullPool

from app.config import settings
from app.core.crypto import decrypt_str
from app.models.audit import AuditLog
from app.models.backup import BackupTarget, RestoreDrill
from app.services.backup import drill_account, node_local, ownership
from app.services.backup.archive import (
    MAX_ARCHIVE_BYTES,
    BackupArchiveError,
    _pg_env_from_url,
    _pg_subprocess_env,
    extract_archive_members,
    open_dump_member,
)
from app.services.backup.crypto import BackupCryptoError, decrypt_secrets
from app.services.backup.psql_script import restricted_script
from app.services.backup.restore import SUPPORTED_FORMAT_VERSIONS
from app.services.backup.targets import (
    ArchiveTooLargeError,
    BackupDestinationError,
    SecretFieldError,
    decrypt_config_secrets,
    get_destination,
    is_pre_restore_archive,
)

logger = structlog.get_logger(__name__)

SCRATCH_DB_PREFIX = "spatiumddi_drill_"

# A drill replays a full dump, so it gets the same envelope the
# restore path uses. The maintenance statements (CREATE / DROP
# DATABASE) are fast and get a much tighter bound.
_REPLAY_TIMEOUT_SECONDS = 30 * 60
_REPLAY_CHUNK_BYTES = 64 * 1024
_MAINTENANCE_TIMEOUT_SECONDS = 120
# Fetching the archive off the destination is unbounded by the driver
# (an S3 pull over a slow WAN can run long), so the drill bounds it
# itself. Without this the total runtime has no ceiling and
# STALE_IN_PROGRESS_SECONDS below would be a fiction.
_DOWNLOAD_TIMEOUT_SECONDS = 30 * 60
# The post-replay assertions open a session on the scratch database
# and walk the audit chain. Bounded for the same reason.
_ASSERT_TIMEOUT_SECONDS = 10 * 60

# How long a ``drill_last_status="in_progress"`` mutex is believed
# before the sweep treats it as stranded. A worker killed mid-drill
# never gets to stamp a terminal state, and without this the target
# would silently stop drilling forever.
#
# Derived from EVERY bounded phase, not just the replay: download +
# replay + assertions + slack for the un-timed glue between them. Set
# it below the real worst case and the sweep would start a second
# drill against a target that is still legitimately working, giving
# two concurrent scratch databases and a verdict race.
STALE_IN_PROGRESS_SECONDS = (
    _DOWNLOAD_TIMEOUT_SECONDS + _REPLAY_TIMEOUT_SECONDS + _ASSERT_TIMEOUT_SECONDS + 15 * 60
)

# The audit-chain walk materialises one ORM object per row, and it runs
# while the archive bytes and the dump bytes are both still referenced.
# On a multi-million-row audit log that is an OOM-kill mid-drill — which
# stranding the mutex and leaking the scratch database on the way out.
# Cap the walk: a break in the first 250k rows is plenty to prove the
# chain is damaged, and the nightly audit_chain_verify task does the
# exhaustive pass against the live table.
_CHAIN_VERIFY_MAX_ROWS = 250_000

# A drill puts a full second copy of the database on the SAME Postgres
# instance. On the appliance's default 8Gi CNPG volume a 6 GB install
# would fill the volume and take the production primary down with it —
# an outage caused by a read-only verification job. There is no portable
# way to ask Postgres how much free space its data volume has, so the
# risk is bounded from the other end: refuse to drill when the copy
# would exceed this size unless the operator raises the ceiling
# deliberately (``SPATIUM_DRILL_MAX_DB_BYTES``).
_DEFAULT_MAX_DB_BYTES = 20 * 1024**3

# Assertion verdicts.
PASS = "pass"
FAIL = "fail"
SKIP = "skip"


def _human_bytes(n: int) -> str:
    """Size for an operator-facing message.

    Integer GiB alone renders anything under a gigabyte as "0 GiB",
    which reads as a bug in the message rather than a small database.
    """
    for unit, scale in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if n >= scale:
            return f"{n / scale:.1f} {unit}"
    return f"{n} bytes"


def drill_mutex_is_stale(target: BackupTarget, now: datetime) -> bool:
    """True when an ``in_progress`` drill mutex was stranded rather
    than being genuinely held.

    A worker killed mid-drill — or an api pod restarted under a
    synchronous manual run — never stamps a terminal state, and the
    target would otherwise stop drilling forever and 409 every manual
    retry. ``drill_last_at`` carries the running drill's start time, so
    its age is the mutex's age. A NULL means the row was never stamped
    at all, which is also stale.

    Shared by the beat sweep and the manual run-now endpoint: both need
    the identical rule, and letting them drift would mean the scheduler
    recovers a target the operator still can't touch by hand.
    """
    if target.drill_last_at is None:
        return True
    age = (now - target.drill_last_at).total_seconds()
    if age < STALE_IN_PROGRESS_SECONDS:
        return False
    logger.warning(
        "restore_drill_stale_mutex_cleared",
        target_id=str(target.id),
        age_seconds=int(age),
    )
    return True


def _drill_row_lock_key(drill_id: uuid.UUID) -> int:
    """Advisory-lock key for "the process running this drill is alive"."""
    return _scratch_lock_key(f"restore_drill:{drill_id}")


async def _hold_drill_row_lock(drill_id: uuid.UUID, *, live_db_url: str) -> tuple[Any, Any]:
    """Hold the drill row's session advisory lock for as long as the drill runs.

    A killed process loses the connection, and the lock with it, which is how
    :func:`reap_dead_drill_rows` tells a dead drill from a slow one. Returns
    ``(None, None)`` when the lock cannot be taken: that drill still runs, and
    its age alone then decides.
    """
    engine = conn = None
    try:
        engine, conn = await _connect_maintenance(live_db_url)
        await conn.execute(
            text("SELECT pg_advisory_lock(CAST(:k AS bigint))"),
            {"k": _drill_row_lock_key(drill_id)},
        )
    except Exception as exc:  # noqa: BLE001 — never fail a drill over its marker
        logger.warning("restore_drill_row_lock_failed", drill_id=str(drill_id), error=str(exc))
        await _close_maintenance(engine, conn)
        return None, None
    return engine, conn


async def reap_dead_drill_rows(
    db: AsyncSession,
    *,
    target_id: uuid.UUID | None = None,
    actor_display: str = "system (stale-drill reaper)",
    actor_source: str | None = None,
) -> int:
    """Stamp ``error`` on drill rows whose process died while they were
    ``running`` (#6039), and release a claim such a drill left behind.
    Returns how many rows it closed. Commits.

    A row is dead only when BOTH hold: it is older than the longest a drill is
    believed to run (:data:`STALE_IN_PROGRESS_SECONDS`, measured on the
    database's clock, which also stamped ``started_at``), and nobody holds its
    advisory lock. The lock keeps a slow drill safe however old it is; the age
    keeps safe a drill started by a process that predates the lock.

    Works on the rows, not the target's claim: a later drill of the same
    destination overwrites the claim, and a disabled or unscheduled
    destination is never picked up by the sweep again.
    """
    cutoff = func.now() - timedelta(seconds=STALE_IN_PROGRESS_SECONDS)
    stmt = select(RestoreDrill).where(
        RestoreDrill.state == "running", RestoreDrill.started_at < cutoff
    )
    if target_id is not None:
        stmt = stmt.where(RestoreDrill.target_id == target_id)
    # SKIP LOCKED: the sweep and a Run button may get here together, and each
    # dead row gets one stamp and one audit entry.
    rows = (
        (
            await db.execute(
                stmt.with_for_update(skip_locked=True).execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    reaped: list[RestoreDrill] = []
    if rows:
        engine = conn = None
        try:
            engine, conn = await _connect_maintenance(str(settings.database_url))
            for row in rows:
                got = (
                    await conn.execute(
                        text("SELECT pg_try_advisory_lock(CAST(:k AS bigint))"),
                        {"k": _drill_row_lock_key(row.id)},
                    )
                ).scalar()
                if got:
                    reaped.append(row)
        except Exception as exc:  # noqa: BLE001 — cannot tell, so stamp nothing
            logger.warning("restore_drill_row_reap_failed", error=str(exc))
            reaped = []
        finally:
            await _close_maintenance(engine, conn)

    finished = datetime.now(UTC)
    for row in reaped:
        target = await db.get(BackupTarget, row.target_id)
        error = (
            f"drill started {row.started_at.isoformat()} never finished — the process "
            "running it most likely died (OOM kill, pod restart, node drain). It "
            "reached no verdict about the archive."
        )
        row.state = "error"
        row.error = error
        row.finished_at = finished
        row.duration_ms = None
        db.add(
            AuditLog(
                action="backup_restore_drill",
                resource_type="backup_target",
                resource_id=str(row.target_id),
                resource_display=target.name if target else str(row.target_id),
                user_id=None,
                user_display_name=actor_display,
                auth_source=actor_source or "local",
                result="failure",
                error_detail=error,
                new_value={
                    "drill_id": str(row.id),
                    "state": "error",
                    "triggered_by": "stale_reaper",
                    "failure_category": "run_died",
                },
            )
        )
        logger.warning("restore_drill_row_reaped", drill_id=str(row.id))
    await db.flush()

    # The claim, when no drill row of the destination is running any more. One
    # UPDATE, so a drill claiming at the same moment (row and claim in one
    # commit) cannot be overwritten.
    release = (
        update(BackupTarget)
        .where(
            BackupTarget.drill_last_status == "in_progress",
            BackupTarget.drill_last_at
            < datetime.now(UTC) - timedelta(seconds=STALE_IN_PROGRESS_SECONDS),
            ~exists().where(
                RestoreDrill.target_id == BackupTarget.id, RestoreDrill.state == "running"
            ),
        )
        .values(drill_last_status="error")
        .execution_options(synchronize_session=False)
    )
    if target_id is not None:
        release = release.where(BackupTarget.id == target_id)
    await db.execute(release)
    await db.commit()
    return len(reaped)


def _max_scratch_db_bytes() -> int:
    """Ceiling on the live database size a drill will copy.

    Env-overridable rather than a settings column: it is a safety
    property of the host's disk, not per-target configuration, and an
    operator raising it is making a deliberate statement about their
    volume. ``0`` disables the guard.
    """
    raw = os.environ.get("SPATIUM_DRILL_MAX_DB_BYTES")
    if not raw:
        return _DEFAULT_MAX_DB_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        logger.warning("restore_drill_bad_max_db_bytes", value=raw)
        return _DEFAULT_MAX_DB_BYTES


class DrillError(Exception):
    """Infrastructure failure — the drill could not reach a verdict.

    Distinct from a *failed* drill, which is a real finding about
    the archive. Raising this maps the run to ``state="error"``.
    """


class DrillBlocked(DrillError):
    """This install cannot drill at all until something about it changes
    (``state="cannot_drill"``), so a past pass no longer counts."""


@dataclass
class Assertion:
    name: str
    status: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


#: Terminal drill state for "we could not check this one" (#989 item 1).
#:
#: Distinct from ``error`` (something broke) and from ``failed`` (the
#: archive did not survive a test restore). A write-only destination
#: cannot be listed *by design*, so neither of the other two is honest:
#: ``error`` implies a fault to fix, ``failed`` is a claim about the
#: archive that nothing here has evidence for.
#:
#: The name is short because ``restore_drill.state`` is ``String(20)``;
#: the issue's ``cannot_drill_write_only`` does not fit, and the reason
#: belongs in ``error`` anyway, which is where it goes.
CANNOT_DRILL = "cannot_drill"


@dataclass
class DrillOutcome:
    state: str
    assertions: list[Assertion] = field(default_factory=list)
    filename: str | None = None
    archive_bytes: int | None = None
    manifest: dict[str, Any] | None = None
    scratch_db: str | None = None
    error: str | None = None


# ── scratch database lifecycle ────────────────────────────────────────


def _scratch_db_name(live_dbname: str) -> str:
    """Generate a throwaway database name.

    Fixed prefix + random hex, never operator-derived. The equality
    check against the live name is belt-and-braces — the prefix
    makes a collision essentially impossible — but this is the one
    place where a bug would replay a backup over production, so it
    is asserted explicitly rather than reasoned about.
    """
    # The creation time rides in the name: pg_database has no creation
    # timestamp, and the reaper needs one to leave a just-created database
    # alone until its keeper connection is up (#5583).
    name = f"{SCRATCH_DB_PREFIX}{int(time.time())}_{secrets_mod.token_hex(6)}"
    if name == live_dbname:
        raise DrillError("generated scratch database name collided with the live database")
    return name


async def _query_scalar(sql: str, *, live_db_url: str, timeout: float) -> str:
    """Run a single read-only query against the live database and
    return the first column of the first row as text."""
    pg_env, _dbname = _pg_env_from_url(live_db_url)
    proc = await asyncio.create_subprocess_exec(
        "psql",
        "--no-align",
        "--tuples-only",
        "--set=ON_ERROR_STOP=1",
        f"--command={sql}",
        env=_pg_subprocess_env(pg_env),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise DrillError(f"query exceeded {timeout}s timeout") from exc
    if proc.returncode != 0:
        msg = (stderr.decode(errors="replace") or stdout.decode(errors="replace"))[:800]
        raise DrillError(f"query failed (exit {proc.returncode}): {msg}")
    return stdout.decode(errors="replace").strip()


async def preflight(*, live_db_url: str) -> None:
    """Prove a drill *can* run before it starts creating things.

    Two gates:

    1. **The temporary account.** Each drill runs under a role of its own
       (:mod:`.drill_account`), which takes a superuser, or ``CREATEDB`` +
       ``CREATEROLE`` on PostgreSQL 16 or later. CloudNativePG's
       ``initdb.owner`` is a plain LOGIN role; the chart grants both.
       Without them the drill raises :class:`DrillBlocked` with the remedy.
    2. **Size.** The scratch database is a full second copy on the same
       instance. Postgres exposes no portable free-space query, so the
       exposure is bounded by refusing to copy a database larger than
       the operator has agreed to (:class:`DrillError`).
    """
    superuser, createdb, createrole, version = await _role_rights(live_db_url=live_db_url)
    pg_env, _dbname = _pg_env_from_url(live_db_url)
    reason = drill_account.refusal_reason(
        superuser=superuser,
        createdb=createdb,
        createrole=createrole,
        version=version,
        role=pg_env.get("PGUSER", ""),
    )
    if reason:
        raise DrillBlocked(reason)

    ceiling = _max_scratch_db_bytes()
    if ceiling <= 0:
        return
    raw_size = await _query_scalar(
        "SELECT pg_database_size(current_database())",
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )
    try:
        size = int(raw_size)
    except ValueError:
        # Couldn't measure — don't block the drill on a probe failure,
        # but say so, because the size guard is silently not applying.
        logger.warning("restore_drill_size_probe_unreadable", value=raw_size[:120])
        return
    if size > ceiling:
        raise DrillError(
            f"the live database is {_human_bytes(size)} and a drill copies it "
            f"in full onto the same Postgres instance, which would risk filling "
            f"the volume the production database is running on. The ceiling is "
            f"{_human_bytes(ceiling)}. Raise SPATIUM_DRILL_MAX_DB_BYTES "
            f"(bytes, 0 disables the guard) once you have confirmed the data "
            f"volume has room for a second copy."
        )


async def _run_maintenance_sql(
    sql: str, *, live_db_url: str, timeout: float, database: str = "postgres"
) -> None:
    """Run a single statement, against the ``postgres`` maintenance
    database unless ``database`` says otherwise. CREATE / DROP DATABASE
    cannot run inside a transaction block and cannot run while connected to
    the database being created or dropped, so these are issued against
    ``postgres`` rather than either the live or scratch database.
    """
    pg_env, _dbname = _pg_env_from_url(live_db_url)
    pg_env = {**pg_env, "PGDATABASE": database}
    proc = await asyncio.create_subprocess_exec(
        "psql",
        "--set=ON_ERROR_STOP=1",
        f"--command={sql}",
        env=_pg_subprocess_env(pg_env),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise DrillError(f"maintenance statement exceeded {timeout}s timeout") from exc
    if proc.returncode != 0:
        msg = (stderr.decode(errors="replace") or stdout.decode(errors="replace"))[:800]
        raise DrillError(f"maintenance statement failed (exit {proc.returncode}): {msg}")


async def _role_rights(*, live_db_url: str) -> tuple[bool, bool, bool, int]:
    """``(superuser, createdb, createrole, server_version_num)`` of the role
    the application connects as."""
    row = await _query_scalar(
        "SELECT rolsuper, rolcreatedb, rolcreaterole, current_setting('server_version_num') "
        "FROM pg_roles WHERE rolname = current_user",
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )
    parts = row.split("|")
    if len(parts) != 4 or not parts[3].isdigit():
        raise DrillError(f"could not read the database role's rights: {row[:120]!r}")
    return parts[0] == "t", parts[1] == "t", parts[2] == "t", int(parts[3])


async def _create_drill_account(name: str, *, live_db_url: str) -> str:
    """Make the drill's role and return the live URL with it in."""
    superuser, _createdb, _createrole, _version = await _role_rights(live_db_url=live_db_url)
    password = secrets_mod.token_hex(32)
    await _run_maintenance_sql(
        drill_account.create_statements(name, password, creator_is_superuser=superuser),
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )
    return drill_account.account_url(live_db_url, name, password)


async def _close_drill_login(name: str, *, live_db_url: str) -> None:
    """Stop the drill's role from logging in. The sessions it already has stay.

    SQL can change its own role's password, so the archive's text runs only
    once this has committed: nobody can then open another session as it.
    """
    await _run_maintenance_sql(
        f'ALTER ROLE "{name}" NOLOGIN',
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )


async def _end_drill_sessions(name: str, *, live_db_url: str) -> None:
    """End whatever the drill's role still has running: a statement outlives
    the ``psql`` that sent it."""
    await _run_maintenance_sql(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity " f"WHERE usename = '{name}'",
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )


async def _drop_drill_account(name: str, *, live_db_url: str) -> bool:
    """Drop a drill's role, best-effort. Its database must be gone first."""
    if not name.startswith(SCRATCH_DB_PREFIX):
        logger.error("restore_drill_refusing_role_drop", role=name)
        return False
    try:
        await _end_drill_sessions(name, live_db_url=live_db_url)
        # CONNECT on the live database is PUBLIC's by default, so a login
        # with this role could have left something there (a large object
        # needs no grant), and a role that owns anything cannot be dropped.
        # ``DROP OWNED`` reaches only the database it runs in.
        drop_owned = (
            "DO $drop$ BEGIN "
            f"IF EXISTS (SELECT FROM pg_roles WHERE rolname = '{name}') THEN "
            f"""EXECUTE 'DROP OWNED BY "{name}"'; """
            "END IF; END $drop$"
        )
        for database in (_pg_env_from_url(live_db_url)[1], "postgres"):
            await _run_maintenance_sql(
                drop_owned,
                live_db_url=live_db_url,
                timeout=_MAINTENANCE_TIMEOUT_SECONDS,
                database=database,
            )
        await _run_maintenance_sql(
            f'DROP ROLE IF EXISTS "{name}"',
            live_db_url=live_db_url,
            timeout=_MAINTENANCE_TIMEOUT_SECONDS,
        )
    except DrillError as exc:
        logger.error("restore_drill_role_drop_failed", role=name, error=str(exc))
        return False
    return True


async def _create_scratch_db(name: str, *, live_db_url: str, owner: str | None = None) -> None:
    owned_by = f' OWNER "{owner}"' if owner else ""
    await _run_maintenance_sql(
        f'CREATE DATABASE "{name}"{owned_by}',
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )


async def _drop_scratch_db(name: str, *, live_db_url: str) -> bool:
    """Drop the scratch database, best-effort. Returns whether it was dropped.

    Runs in a ``finally`` — a failure to clean up must not mask the
    drill's actual verdict, so this logs and returns rather than
    raising. ``WITH (FORCE)`` kicks any connection we left behind
    (Postgres 13+); the scratch database is ours alone, so there is
    nothing else that could legitimately be attached.

    Tried more than once: a role that is not a superuser may not end an
    autovacuum worker that happens to be on the database, and the DROP is
    refused until the worker has moved on.
    """
    if not name.startswith(SCRATCH_DB_PREFIX):
        logger.error("restore_drill_refusing_drop", dbname=name)
        return False
    for attempt in range(1, _DROP_ATTEMPTS + 1):
        try:
            await _run_maintenance_sql(
                f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)',
                live_db_url=live_db_url,
                timeout=_MAINTENANCE_TIMEOUT_SECONDS,
            )
            return True
        except DrillError as exc:
            # The database's owner is the drill's role, and an owner may mark
            # its database a template, which DROP DATABASE refuses.
            if "template database" in str(exc):
                try:
                    await _run_maintenance_sql(
                        f'ALTER DATABASE "{name}" IS_TEMPLATE false',
                        live_db_url=live_db_url,
                        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
                    )
                except DrillError as alter_exc:
                    logger.warning("restore_drill_untemplate_failed", error=str(alter_exc))
            if attempt == _DROP_ATTEMPTS:
                # Leaves a stray database behind; the reaper tries again.
                logger.error("restore_drill_scratch_drop_failed", dbname=name, error=str(exc))
            else:
                await asyncio.sleep(attempt)
    return False


# A scratch database younger than this is never reaped. It covers the gap
# between CREATE DATABASE and the keeper connection (#5583), during which
# the database exists with no backend. A crashed drill's database is
# still collected once it is older than this.
_REAP_GRACE_SECONDS = 300

_DROP_ATTEMPTS = 4


def _scratch_db_age_seconds(name: str, *, now: float) -> float | None:
    """Age encoded in a scratch name (``<prefix><epoch>_<hex>``), or
    ``None`` for a name without a timestamp (left by an older release)."""
    stamp, sep, _rest = name[len(SCRATCH_DB_PREFIX) :].partition("_")
    if not sep or not stamp.isdigit():
        return None
    return now - int(stamp)


def _scratch_lock_key(name: str) -> int:
    """Stable signed 64-bit advisory-lock key for a scratch database name."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big", signed=True)


async def _connect_maintenance(live_db_url: str) -> tuple[Any, Any]:
    """Open a dedicated connection to the ``postgres`` maintenance database.

    The advisory locks below live in this database, so the drill and the
    reaper must both use it. It is a direct connection (``NullPool``), never
    a transaction-pooled one: a session lock belongs to the backend, and a
    pooler that hands the backend to another client would lose it.

    The connection sits unused for as long as the lock is held, a whole drill,
    so no server timeout may end it: it is in autocommit (never idle inside a
    transaction, ``idle_in_transaction_session_timeout``) and turns off
    ``idle_session_timeout`` for itself (#5926).
    """
    engine = create_async_engine(
        _scratch_url(live_db_url, "postgres"), poolclass=NullPool, isolation_level="AUTOCOMMIT"
    )
    conn = None
    try:
        conn = await engine.connect()
        # Read from ``pg_settings`` so a server without the setting (before
        # PostgreSQL 14) is left alone rather than refused.
        await conn.execute(
            text(
                "SELECT set_config(name, '0', false) FROM pg_settings "
                "WHERE name = 'idle_session_timeout'"
            )
        )
        return engine, conn
    except Exception as exc:
        await _close_maintenance(engine, conn)
        raise DrillError(f"could not connect to the maintenance database: {exc}") from exc


async def _close_maintenance(engine: Any, conn: Any) -> None:
    """Close the maintenance connection; Postgres then releases its session
    locks, which is also what frees a killed drill's lock."""
    try:
        if conn is not None:
            await conn.close()
    except Exception as exc:  # noqa: BLE001
        logger.debug("restore_drill_maintenance_close_failed", error=str(exc))
    finally:
        if engine is not None:
            await engine.dispose()


async def _acquire_scratch_lock(scratch_db: str, *, live_db_url: str) -> tuple[Any, Any]:
    """Take the session advisory lock that says "a drill owns this scratch
    database", on a connection of the drill's own (not the keeper: the
    drill's ``DROP DATABASE ... WITH (FORCE)`` terminates that one).

    Held from before CREATE DATABASE until after the DROP has committed.
    Unlike a backend on the scratch database, it covers the stretch where the
    database is still in ``pg_database`` with its last backend already gone
    (#5637). A drill that is killed loses the connection, so the lock goes
    with it and the reaper collects the database.
    """
    engine, conn = await _connect_maintenance(live_db_url)
    try:
        await conn.execute(
            text("SELECT pg_advisory_lock(CAST(:k AS bigint))"),
            {"k": _scratch_lock_key(scratch_db)},
        )
    except Exception as exc:
        await _close_maintenance(engine, conn)
        raise DrillError(f"could not take the scratch-database lock: {exc}") from exc
    return engine, conn


async def reap_orphaned_scratch_dbs(*, live_db_url: str) -> list[str]:
    """Drop ``spatiumddi_drill_*`` databases and roles left behind by a
    drill that never reached its ``finally``.

    The in-process cleanup covers every path the drill can *return*
    through, but not a SIGKILL — a pod eviction, an OOM kill, or a node
    drain mid-replay leaves a full-size copy of the production database
    on the instance forever. Nothing else would ever remove it, and the
    stale-mutex path re-drills under a *fresh* random name, so each
    killed drill would permanently add another copy until the volume
    filled. The fixed prefix exists precisely so this sweep is possible.

    Liveness is the safety signal, not age. A candidate carries the prefix
    and has no backend attached; that alone cannot match a drill that is
    still working, because the drill holds a keeper connection from right
    after CREATE DATABASE. Two gaps remain, each closed separately:

    * between CREATE DATABASE and the keeper connecting, a database whose
      name-encoded creation time is within ``_REAP_GRACE_SECONDS`` is
      skipped (#5583);
    * while the drill's own ``DROP DATABASE ... WITH (FORCE)`` is running,
      the keeper is already gone but the database is still listed
      (#5637). The drill holds a session advisory lock keyed on the name
      for its whole life, so the reaper takes the same lock per candidate
      and skips any it cannot get, without a warning. The lock disappears
      with a killed drill's connection, so that database is reaped.

    A killed drill can also leave a statement running on the server, which
    keeps a backend on the database. Where the database has its drill role,
    the lock is free and the replay time limit has passed, that session is
    ended and both are dropped.
    """
    # Roles too: a drill killed between making its role and its database
    # leaves only the role. Only roles this one may administer are listed.
    listing = await _query_scalar(
        "SELECT string_agg(n, ',') FROM ("
        "SELECT datname::text AS n FROM pg_database "
        "WHERE datname LIKE 'spatiumddi\\_drill\\_%' "
        "UNION SELECT rolname::text FROM pg_roles "
        "WHERE rolname LIKE 'spatiumddi\\_drill\\_%' AND pg_has_role(oid, 'MEMBER')"
        ") AS candidates",
        live_db_url=live_db_url,
        timeout=_MAINTENANCE_TIMEOUT_SECONDS,
    )
    names = [n.strip() for n in listing.split(",") if n.strip()]
    reaped: list[str] = []
    for name in names:
        if not name.startswith(SCRATCH_DB_PREFIX):
            continue
        age = _scratch_db_age_seconds(name, now=time.time())
        if age is not None and age < _REAP_GRACE_SECONDS:
            continue
        engine, conn = await _connect_maintenance(live_db_url)
        try:
            got = (
                await conn.execute(
                    text("SELECT pg_try_advisory_lock(CAST(:k AS bigint))"),
                    {"k": _scratch_lock_key(name)},
                )
            ).scalar()
            if not got:
                continue  # a drill owns it (possibly mid-DROP)
            # Look again under the lock: the drill may have dropped them
            # since the listing, and what no longer exists is no orphan.
            found = (
                await conn.execute(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = :n), "
                        "EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :n), "
                        "EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = :n)"
                    ),
                    {"n": name},
                )
            ).one()
            has_db, has_role, in_use = found
            if in_use and not (has_role and age is not None and age > _REPLAY_TIMEOUT_SECONDS):
                continue
            if not has_db and not has_role:
                continue
            if has_role:
                try:
                    await _end_drill_sessions(name, live_db_url=live_db_url)
                except DrillError as exc:
                    logger.warning("restore_drill_reap_sessions_failed", error=str(exc))
            # A failed drop is already logged; leave it for the next sweep
            # rather than reporting it as reaped.
            if has_db and not await _drop_scratch_db(name, live_db_url=live_db_url):
                continue
            if has_role and not await _drop_drill_account(name, live_db_url=live_db_url):
                continue
            reaped.append(name)
        finally:
            await _close_maintenance(engine, conn)
    if reaped:
        logger.warning(
            "restore_drill_reaped_orphans",
            count=len(reaped),
            databases=reaped,
            note="left behind by drills that were killed before cleanup",
        )
    return reaped


async def _open_keeper(scratch_db: str, *, live_db_url: str) -> tuple[Any, Any]:
    """Open the connection that keeps the reaper off a live drill's
    scratch database (see the call site)."""
    engine = create_async_engine(_scratch_url(live_db_url, scratch_db), poolclass=NullPool)
    try:
        return engine, await engine.connect()
    except Exception:
        await engine.dispose()
        raise


async def _close_keeper(engine: Any, conn: Any, *, dropped: bool = False) -> None:
    """Release the connection that marks a scratch database as live.

    ``dropped``: the database was already force-dropped, which terminated
    the connection, so a failing close is expected and not worth a warning.
    """
    try:
        if conn is not None:
            await conn.close()
    except Exception as exc:  # noqa: BLE001
        if dropped:
            logger.debug("restore_drill_keeper_close_after_drop", error=str(exc))
        else:
            logger.warning("restore_drill_keeper_close_failed", error=str(exc))
    finally:
        if engine is not None:
            await engine.dispose()


def _scratch_url(live_db_url: str, scratch_db: str) -> str:
    """Swap the database name in a SQLAlchemy URL, preserving driver,
    credentials, and any query string (``?ssl=require`` and friends).
    """
    head, sep, query = live_db_url.partition("?")
    base, _, _old_dbname = head.rpartition("/")
    if not base:
        raise DrillError(f"could not derive a scratch URL from {live_db_url!r}")
    return f"{base}/{scratch_db}{sep}{query}"


# ── replay ────────────────────────────────────────────────────────────


async def _replay_into_scratch(
    db_bytes: bytes,
    *,
    dump_format: str,
    scratch_db: str,
    drill_url: str,
    on_connected: Callable[[], Awaitable[None]],
) -> None:
    """Replay the archive's dump member into the scratch database, as the
    drill's own account (``drill_url``).

    ``psql`` reads the script from stdin, so that ``on_connected`` runs once
    it is logged in and before it has been given any of the archive. A
    custom-format dump goes through ``pg_restore``'s script output, the way a
    restore replays it: ``pg_restore`` connected to the server itself would
    run the archive's SQL the moment it logged in.

    Raises :class:`BackupArchiveError` on a non-zero exit — a dump
    that won't replay is a finding about the archive (``failed``),
    not an infrastructure error — and :class:`DrillError` when ``psql``
    never got as far as the archive.
    """
    env = drill_account.child_env(drill_url, database=scratch_db)
    with tempfile.TemporaryDirectory(prefix="spatium-drill-") as tmpdir:
        dump_path: Path | None = None
        if dump_format != "plain":
            dump_path = Path(tmpdir) / "database.dump"
            with dump_path.open("wb") as fh:
                os.chmod(dump_path, 0o600)
                fh.write(db_bytes)
        procs: list[asyncio.subprocess.Process] = []
        try:
            async with asyncio.timeout(_REPLAY_TIMEOUT_SECONDS):
                await _feed_replay(
                    db_bytes,
                    dump_path=dump_path,
                    env=env,
                    on_connected=on_connected,
                    procs=procs,
                )
        except TimeoutError as exc:
            raise BackupArchiveError(f"replay exceeded {_REPLAY_TIMEOUT_SECONDS}s timeout") from exc
        finally:
            for proc in procs:
                if proc.returncode is None:
                    proc.kill()
                # A killed producer's stdout still holds output, and
                # ``wait()`` returns only once every pipe is drained.
                if proc.stdout is not None:
                    await proc.stdout.read()
                await proc.wait()


async def _feed_replay(
    db_bytes: bytes,
    *,
    dump_path: Path | None,
    env: dict[str, str],
    on_connected: Callable[[], Awaitable[None]],
    procs: list[asyncio.subprocess.Process],
) -> None:
    """Start ``psql``, wait until it is logged in, then stream the script in:
    ``pg_restore``'s for the custom-format ``dump_path``, else ``db_bytes``."""
    psql = await asyncio.create_subprocess_exec(
        "psql",
        "--no-psqlrc",
        "--set=ON_ERROR_STOP=1",
        "--single-transaction",
        "--file=-",
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    procs.append(psql)
    stdin, stderr = psql.stdin, psql.stderr
    assert stdin is not None and stderr is not None

    # ``psql`` logs in before it reads anything, so this line coming back
    # means the session is up.
    ready = f"spatium-drill-ready-{secrets_mod.token_hex(16)}".encode("ascii")
    try:
        stdin.write(b"\\warn " + ready + b"\n")
        await stdin.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass  # psql has gone; its stderr says why
    early = b""
    while line := await stderr.readline():
        if line.rstrip() == ready:
            break
        early += line
    else:
        msg = early.decode(errors="replace")[:800]
        raise DrillError(f"psql could not connect to the scratch database: {msg}")
    await on_connected()

    errors = asyncio.ensure_future(stderr.read())
    producer: asyncio.subprocess.Process | None = None
    producer_errors: asyncio.Future[bytes] | None = None

    async def script() -> AsyncIterator[bytes]:
        if producer is None or producer.stdout is None:
            for chunk in restricted_script(db_bytes):
                yield chunk
            return
        while chunk := await producer.stdout.read(_REPLAY_CHUNK_BYTES):
            yield chunk

    try:
        if dump_path is not None:
            producer = await asyncio.create_subprocess_exec(
                "pg_restore",
                "--no-owner",
                "--no-acl",
                "--file=-",
                str(dump_path),
                env=_pg_subprocess_env({}),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            procs.append(producer)
            assert producer.stderr is not None
            producer_errors = asyncio.ensure_future(producer.stderr.read())
        complete = True
        try:
            async for chunk in script():
                # Once psql has exited, writes are dropped without an error.
                if psql.returncode is not None or stdin.is_closing():
                    complete = False
                    break
                stdin.write(chunk)
                await stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            complete = False
        if complete and producer is not None and producer_errors is not None:
            await producer.wait()
            if producer.returncode != 0:
                msg = (await producer_errors).decode(errors="replace")[:1500]
                raise BackupArchiveError(f"pg_restore failed (exit {producer.returncode}): {msg}")
        stdin.close()
        await psql.wait()
        if psql.returncode != 0 or not complete:
            msg = (await errors).decode(errors="replace")[:1500]
            raise BackupArchiveError(f"replay failed (exit {psql.returncode}): {msg}")
    finally:
        errors.cancel()
        if producer_errors is not None:
            producer_errors.cancel()


# ── assertions ────────────────────────────────────────────────────────

# Tables whose emptiness would make a restore useless. Deliberately
# short: a drill asserts the archive is *usable*, not that the
# operator's data looks a particular way.
_REQUIRED_NONEMPTY = ("user", "alembic_version")


async def _assert_against_scratch(conn: AsyncConnection) -> list[Assertion]:
    """Run the post-replay checks on ``conn``, a connection to the restored
    scratch database. They all stay on it: the drill's account can no longer
    log in by the time they run."""
    out: list[Assertion] = []
    async with AsyncSession(bind=conn, expire_on_commit=False) as session:
        head = await _assert_alembic_head(session, out)
        await _assert_required_tables(session, out)
        await _assert_audit_chain(session, out, restored_head=head)
    return out


async def _assert_alembic_head(session: AsyncSession, out: list[Assertion]) -> str | None:
    """Assert the restored database declares exactly one alembic
    revision, and report how it relates to the bundled head.

    A restored head *behind* the bundled head is not a failure — the
    real restore path runs ``alembic upgrade head`` afterwards
    (``maybe_upgrade_after_restore``). A head the running build has
    never heard of is a failure: nothing can migrate it forward.
    """
    from app.core.schema_check import expected_alembic_head  # noqa: PLC0415

    try:
        rows = (await session.execute(text("SELECT version_num FROM alembic_version"))).scalars()
        versions = list(rows)
    except Exception as exc:  # noqa: BLE001 — any DB error is a finding
        out.append(
            Assertion(
                "alembic_version_present",
                FAIL,
                f"could not read alembic_version from the restored database: {exc}",
            )
        )
        return None

    if len(versions) != 1:
        out.append(
            Assertion(
                "alembic_version_present",
                FAIL,
                f"expected exactly 1 alembic_version row, found {len(versions)}"
                + (" (multi-head schema)" if len(versions) > 1 else ""),
            )
        )
        return None

    restored = versions[0]
    bundled, err = expected_alembic_head()
    if bundled is None:
        out.append(
            Assertion(
                "alembic_version_present",
                PASS,
                f"restored at {restored}; could not compare to the bundled head ({err})",
            )
        )
        return restored

    if restored == bundled:
        out.append(
            Assertion("alembic_version_present", PASS, f"restored at bundled head {restored}")
        )
        return restored

    if _is_known_revision(restored):
        out.append(
            Assertion(
                "alembic_version_present",
                PASS,
                f"restored at {restored}, behind bundled head {bundled} — "
                f"a real restore would migrate it forward",
            )
        )
        return restored

    out.append(
        Assertion(
            "alembic_version_present",
            FAIL,
            f"restored at {restored}, which this build does not know — "
            f"it cannot be migrated to the bundled head {bundled}. The "
            f"archive was taken by a newer SpatiumDDI than this one.",
        )
    )
    return restored


def _is_known_revision(revision: str) -> bool:
    """True when the bundled alembic scripts contain ``revision``."""
    try:
        from alembic.config import Config  # noqa: PLC0415
        from alembic.script import ScriptDirectory  # noqa: PLC0415

        from app.core.schema_check import _locate_alembic_ini  # noqa: PLC0415

        ini = _locate_alembic_ini()
        if ini is None:
            return False
        script = ScriptDirectory.from_config(Config(str(ini)))
        return script.get_revision(revision) is not None
    except Exception:  # noqa: BLE001
        # Unknown revision id raises; so does a malformed script dir.
        # Either way we can't vouch for it.
        return False


async def _assert_required_tables(session: AsyncSession, out: list[Assertion]) -> None:
    """Assert the tables a restore is useless without came back with
    rows in them."""
    counts: dict[str, int | None] = {}
    for table in _REQUIRED_NONEMPTY:
        try:
            result = await session.execute(text(f'SELECT count(*) FROM "{table}"'))
            counts[table] = int(result.scalar_one())
        except Exception as exc:  # noqa: BLE001 — missing table is a finding
            out.append(
                Assertion(
                    "core_tables_populated",
                    FAIL,
                    f'could not count rows in "{table}": {exc}',
                )
            )
            return

    empty = [name for name, n in counts.items() if not n]
    summary = ", ".join(f"{name}={n}" for name, n in counts.items())
    if empty:
        out.append(
            Assertion(
                "core_tables_populated",
                FAIL,
                f"restored but empty: {', '.join(empty)} — an install restored "
                f"from this archive would have no way in ({summary})",
            )
        )
        return
    out.append(Assertion("core_tables_populated", PASS, summary))


async def _assert_audit_chain(
    session: AsyncSession, out: list[Assertion], *, restored_head: str | None
) -> None:
    """Verify the restored audit log's tamper-evident hash chain.

    Skipped when the restored schema isn't at the bundled head: the
    verifier selects through the ORM model, so a column added since
    the archive was taken would raise ``UndefinedColumn`` and read
    as tampering when it is really schema skew.
    """
    from app.core.schema_check import expected_alembic_head  # noqa: PLC0415
    from app.services.audit_chain import verify_chain  # noqa: PLC0415

    bundled, _err = expected_alembic_head()
    if bundled is not None and restored_head is not None and restored_head != bundled:
        out.append(
            Assertion(
                "audit_chain_intact",
                SKIP,
                f"restored schema is at {restored_head}, not the bundled head "
                f"{bundled} — the ORM-based verifier would misread schema skew "
                f"as tampering",
            )
        )
        return

    try:
        result = await verify_chain(session, max_rows=_CHAIN_VERIFY_MAX_ROWS)
    except Exception as exc:  # noqa: BLE001
        out.append(
            Assertion("audit_chain_intact", SKIP, f"chain verification could not run: {exc}")
        )
        return

    if result.ok:
        capped = (
            f" (capped at {_CHAIN_VERIFY_MAX_ROWS}; the nightly verify task walks the full table)"
            if result.rows_checked >= _CHAIN_VERIFY_MAX_ROWS
            else ""
        )
        out.append(
            Assertion("audit_chain_intact", PASS, f"{result.rows_checked} rows verified{capped}")
        )
        return
    first = result.breaks[0] if result.breaks else None
    detail = f"{len(result.breaks)} break(s) across {result.rows_checked} rows" + (
        f"; first at seq {first.seq} ({first.reason}: {first.action} "
        f"{first.resource_type} {first.resource_id})"
        if first is not None
        else ""
    )
    out.append(Assertion("audit_chain_intact", FAIL, detail))


# ── readiness rollup ──────────────────────────────────────────────────


async def compute_drill_readiness(db: AsyncSession) -> list[dict[str, Any]]:
    """Per-target recovery readiness: *can this be restored, and how do
    we know?*

    Shared by the REST endpoint, the Operator Copilot tool, and the
    admin UI so all three answer identically — the question is too
    load-bearing to have three implementations that can drift.

    ``verified`` is deliberately NOT "the last drill passed":

    * A target whose latest drill hit ``error`` (destination briefly
      unreachable) has not been disproven — the alert path treats an
      error as leaving the previous verdict standing, and this must
      agree, or a transient S3 blip would report a backup proven 24 h
      ago as unverified.
    * A target that has never passed is unverified regardless of what
      else it has done. An untested backup is an unknown, not a pass.

    So: verified = has passed at some point AND the most recent
    *finished* verdict is not a failure. ``hours_since_last_pass``
    carries the staleness so callers can judge how old the proof is.

    So does a target whose latest verdict is ``cannot_drill`` because no
    temporary database account can be made (:mod:`.drill_account`): the
    reason, with its remedy, is its ``undrillable_reason`` until a drill
    reaches a verdict again.

    A **write-only** target (#989 item 1) carries ``undrillable_reason``
    and is forced to ``verified: false`` — an unverifiable backup is an
    unknown, the same category as an untested one, and that holds even
    when the target passed drills before write-only was switched on. ``cannot_drill`` behaves like ``error`` here: it is
    not in the ``latest_finished_verdict`` set, so it neither counts as
    a pass nor erases an earlier one.
    """
    targets = (
        (await db.execute(select(BackupTarget).order_by(BackupTarget.name.asc()))).scalars().all()
    )
    now = datetime.now(UTC)
    out: list[dict[str, Any]] = []
    for t in targets:
        last_pass = await db.scalar(
            select(RestoreDrill.finished_at)
            .where(RestoreDrill.target_id == t.id, RestoreDrill.state == "passed")
            .order_by(RestoreDrill.finished_at.desc())
            .limit(1)
        )
        latest_finished = await db.scalar(
            select(RestoreDrill.state)
            .where(RestoreDrill.target_id == t.id, RestoreDrill.state.in_(("passed", "failed")))
            .order_by(RestoreDrill.started_at.desc())
            .limit(1)
        )
        age_hours = round((now - last_pass).total_seconds() / 3600, 1) if last_pass else None
        # A write-only destination cannot be drilled from here (#989
        # item 1). That is a supported configuration, not a fault — but
        # it must never read as healthy, so it is surfaced as its own
        # field rather than being folded into ``verified`` (which would
        # make "unverifiable by design" indistinguishable from "failed a
        # drill last night").
        undrillable_reason = (
            "this target is write-only, so SpatiumDDI cannot list or read its "
            "archives back — verify it from the destination side, or keep a second "
            "readable destination"
            if t.write_only
            else None
        )
        if undrillable_reason is None:
            # The last drill that got as far as a verdict about drilling at
            # all: a refusal there outlasts any pass before it.
            blocked = (
                await db.execute(
                    select(RestoreDrill.state, RestoreDrill.error)
                    .where(
                        RestoreDrill.target_id == t.id,
                        RestoreDrill.state.in_(("passed", "failed", CANNOT_DRILL)),
                    )
                    .order_by(RestoreDrill.started_at.desc())
                    .limit(1)
                )
            ).first()
            if blocked and (blocked.error or "").startswith(drill_account.REFUSAL_PREFIX):
                undrillable_reason = blocked.error
        out.append(
            {
                "target_id": str(t.id),
                "target_name": t.name,
                "kind": t.kind,
                "enabled": t.enabled,
                "write_only": t.write_only,
                "undrillable_reason": undrillable_reason,
                "drills_scheduled": bool(t.drill_enabled and t.drill_cron),
                "drill_cron": t.drill_cron,
                "latest_verdict": t.drill_last_status,
                "latest_finished_verdict": latest_finished,
                "latest_drill_at": t.drill_last_at.isoformat() if t.drill_last_at else None,
                "last_passed_at": last_pass.isoformat() if last_pass else None,
                "hours_since_last_pass": age_hours,
                # An undrillable target is NEVER verified — asserted, not
                # inferred.
                #
                # The first cut left the expression alone, reasoning that
                # such a target "has never passed, so last_pass is None".
                # That holds only for a target created write-only on day
                # one, and the shipped hardening advice is the opposite:
                # prove an S3 target with drills for months, THEN add
                # Object Lock and tick write-only. After that flip every
                # drill returns ``cannot_drill``, which is excluded from
                # the ``latest_finished`` set — so ``last_pass`` kept
                # pointing at the old success and ``verified`` stayed true
                # forever, off a proof that can never be refreshed, while
                # ``hours_since_last_pass`` grew without bound. That is
                # precisely the "unverifiable must never read as healthy"
                # invariant this block exists to hold.
                "verified": (
                    undrillable_reason is None
                    and last_pass is not None
                    and latest_finished != "failed"
                ),
            }
        )
    return out


# ── orchestration ─────────────────────────────────────────────────────


async def run_drill_for_target(
    db: AsyncSession,
    *,
    target: BackupTarget,
    triggered_by: str = "manual",
    actor_id: uuid.UUID | None = None,
    actor_display: str = "system (schedule)",
    actor_source: str | None = None,
) -> RestoreDrill:
    """Run one restore-verification drill against ``target``.

    Persists a ``running`` row up front so a long drill is visible
    in the UI while it works, then stamps the terminal state and commits
    it, while still holding the row's liveness lock (#6039). The row is
    returned attached to ``db``.

    The audit row is written *here* rather than in the API handler so
    scheduled drills are audited too — this function mutates
    ``backup_target`` and inserts a ``restore_drill`` row on every run,
    and non-negotiable #4 admits no "unless a cron did it" exception.
    Mirrors ``run_backup_for_target``, which audits from the runner for
    the same reason.
    """
    started = datetime.now(UTC)
    row = RestoreDrill(target_id=target.id, state="running", triggered_by=triggered_by)
    db.add(row)
    target.drill_last_status = "in_progress"
    # While a drill is running this holds its *start* time, which is
    # what lets the sweep spot a mutex stranded by a killed worker
    # (see STALE_IN_PROGRESS_SECONDS). It's overwritten with the
    # finish time below.
    target.drill_last_at = started
    await db.commit()
    await db.refresh(row)
    # The refresh opened a transaction, and nothing uses this session until
    # the drill is over: left open, ``idle_in_transaction_session_timeout``
    # would end the connection and the verdict could not be saved (#5926).
    await db.commit()

    live_db_url = str(settings.database_url)
    lock_engine, lock_conn = await _hold_drill_row_lock(row.id, live_db_url=live_db_url)
    try:
        outcome = await _execute(target, live_db_url=live_db_url)
        await _record_outcome(
            db,
            target=target,
            row=row,
            outcome=outcome,
            started=started,
            triggered_by=triggered_by,
            actor_id=actor_id,
            actor_display=actor_display,
            actor_source=actor_source,
        )
        await db.commit()
    finally:
        await _close_maintenance(lock_engine, lock_conn)
    return row


async def _record_outcome(
    db: AsyncSession,
    *,
    target: BackupTarget,
    row: RestoreDrill,
    outcome: DrillOutcome,
    started: datetime,
    triggered_by: str,
    actor_id: uuid.UUID | None,
    actor_display: str,
    actor_source: str | None,
) -> None:
    """Stamp the verdict on the row and the destination, and audit it."""
    finished = datetime.now(UTC)
    row.state = outcome.state
    row.assertions = [a.as_dict() for a in outcome.assertions]
    row.filename = outcome.filename
    row.archive_bytes = outcome.archive_bytes
    row.manifest = outcome.manifest
    row.scratch_db = outcome.scratch_db
    row.error = outcome.error
    # Written even when None. A reaper in another process may have stamped its
    # reason on this row (this drill's lock was lost, or never taken), and this
    # session still holds the value it inserted, so it would see no change and
    # leave "never finished" on a finished drill (#6039).
    flag_modified(row, "error")
    row.finished_at = finished
    row.duration_ms = int((finished - started).total_seconds() * 1000)

    target.drill_last_status = outcome.state
    target.drill_last_at = finished
    if target.drill_enabled and target.drill_cron:
        from app.services.backup.schedule import compute_next_run  # noqa: PLC0415

        try:
            target.drill_next_run_at = compute_next_run(target.drill_cron, after=finished)
        except Exception as exc:  # noqa: BLE001
            # A bad cron shouldn't wedge the sweep on this row forever.
            logger.warning(
                "restore_drill_next_run_failed",
                target_id=str(target.id),
                cron=target.drill_cron,
                error=str(exc),
            )
            target.drill_next_run_at = None

    db.add(
        AuditLog(
            action="backup_restore_drill",
            resource_type="backup_target",
            resource_id=str(target.id),
            resource_display=target.name,
            user_id=actor_id,
            user_display_name=actor_display,
            auth_source=actor_source or "local",
            result="success" if outcome.state == "passed" else "failure",
            error_detail=outcome.error,
            new_value={
                "drill_id": str(row.id),
                "state": outcome.state,
                "triggered_by": triggered_by,
                "filename": outcome.filename,
                "duration_ms": row.duration_ms,
                "assertions": row.assertions,
            },
        )
    )

    logger.info(
        "restore_drill_finished",
        target_id=str(target.id),
        state=outcome.state,
        filename=outcome.filename,
        duration_ms=row.duration_ms,
    )


async def _own_tag(target: BackupTarget, *, live_db_url: str) -> str | None:
    """:func:`ownership.target_tag` for the drill, which holds no session here."""
    try:
        identity = await _query_scalar(
            ownership.DATABASE_IDENTITY_SQL, live_db_url=live_db_url, timeout=30
        )
    except Exception as exc:  # noqa: BLE001 — only decides which archive is preferred
        logger.warning("backup_database_identity_unavailable", error=str(exc)[:200])
        identity = ""
    return ownership.tag_for_target(target.id, identity.strip())


async def _execute(target: BackupTarget, *, live_db_url: str) -> DrillOutcome:
    """Do the work, translating every failure mode into a verdict.

    Never raises: the caller always gets a ``DrillOutcome`` to
    persist.
    """
    assertions: list[Assertion] = []

    # 0. Prove the drill can run at all before creating anything. Both
    #    gates are infrastructure facts, so a failure is ``error`` —
    #    it says nothing about the archive.
    try:
        await preflight(live_db_url=live_db_url)
    except DrillBlocked as exc:
        return DrillOutcome(state=CANNOT_DRILL, error=str(exc))
    except DrillError as exc:
        return DrillOutcome(state="error", error=str(exc))

    # 1. Fetch the newest archive from the destination, this destination's
    #    own before anyone else's in the same place (#6578). Pre-restore
    #    safety dumps are not this target's backups (#1574): they are
    #    encrypted with the public constant passphrase, so drilling one
    #    would report a healthy target's archive as unrestorable.
    try:
        driver = get_destination(target.kind)
        plain_config = decrypt_config_secrets(driver, target.config)
        listings = [
            listing
            for listing in await driver.list_archives(config=plain_config)
            if not is_pre_restore_archive(listing.filename)
        ]
    except (BackupDestinationError, SecretFieldError, ValueError) as exc:
        if target.write_only:
            # A write-only target whose credential cannot list is the
            # recommended shape, not a fault (#989 item 1). Reporting it
            # as ``error`` every week would train the operator to ignore
            # the one state that means "we cannot verify this backup".
            return DrillOutcome(
                state=CANNOT_DRILL,
                error=(
                    "this target is write-only and its destination cannot be listed, "
                    f"so the archive cannot be verified from here ({exc}). Recovery "
                    "readiness reports it as UNVERIFIED — restore-test it from the "
                    "destination side, or keep a second readable destination."
                ),
            )
        return DrillOutcome(state="error", error=f"could not reach the destination: {exc}")

    if not listings:
        if target.write_only:
            # THE important branch. An empty listing from a destination
            # we are not permitted to list is not evidence that there
            # are no archives — and ``failed`` would state exactly that,
            # in an alert, about a target that is very likely fine. The
            # honest verdict is that we cannot tell.
            return DrillOutcome(
                state=CANNOT_DRILL,
                error=(
                    "this target is write-only, so SpatiumDDI cannot enumerate what it "
                    "holds; an empty listing here is not evidence that the destination "
                    "is empty. Recovery readiness reports it as UNVERIFIED."
                ),
            )
        elsewhere = node_local.drill_note(target, [])
        if elsewhere:
            # #1838 — a node-local destination on a multi-node appliance:
            # this node's directory is empty because the archive is on
            # the node that wrote it. That is no verdict about the backup,
            # so ``error`` (could not drill), never ``failed`` (no archive).
            return DrillOutcome(state="error", error=f"could not drill here: {elsewhere}")
        assertions.append(
            Assertion(
                "archive_available",
                FAIL,
                "the destination holds no archives — there is nothing to restore from",
            )
        )
        return DrillOutcome(state="failed", assertions=assertions)

    own_tag = await _own_tag(target, live_db_url=live_db_url)
    newest = ownership.newest_backup(listings, own_tag)
    assert newest is not None  # ``listings`` is non-empty and holds no dumps
    available = f"{newest.filename} ({newest.size_bytes} bytes)"
    if not ownership.is_own(newest.filename, own_tag):
        available += (
            "; no archive made by this destination is here, so this is the newest "
            "of those that are"
        )
    # #1838 — the newest archive VISIBLE here is older than the target's
    # last run when that run's archive sits on another node's disk. Drill
    # what is here, but say it is not the newest backup.
    elsewhere = node_local.drill_note(target, [a.filename for a in listings])
    if elsewhere:
        available += f"; this is the newest on this node, not the newest backup: {elsewhere}"
    assertions.append(Assertion("archive_available", PASS, available))

    if newest.size_bytes > MAX_ARCHIVE_BYTES:
        # Same destination-download cap as the API (#1568): the
        # listing already declares the size, so refuse before the
        # bytes are fetched into memory at all.
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            assertions=assertions,
            error=(
                f"archive {newest.filename} declares {newest.size_bytes} bytes, "
                f"which exceeds the {MAX_ARCHIVE_BYTES}-byte cap for "
                "destination downloads"
            ),
        )

    try:
        # Bounded explicitly: the destination drivers impose no ceiling
        # of their own, and an unbounded fetch would make the sweep's
        # stale-mutex threshold meaningless (see
        # STALE_IN_PROGRESS_SECONDS).
        # ``max_bytes`` backs up the declared-size check above: the
        # listing's size is the destination's word, and the driver stops
        # reading at the cap whatever the archive turns out to be.
        archive_bytes = await asyncio.wait_for(
            driver.download(
                config=plain_config, filename=newest.filename, max_bytes=MAX_ARCHIVE_BYTES
            ),
            timeout=_DOWNLOAD_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            assertions=assertions,
            error=(
                f"downloading {newest.filename} from the destination exceeded "
                f"{_DOWNLOAD_TIMEOUT_SECONDS}s"
            ),
        )
    except ArchiveTooLargeError as exc:
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            assertions=assertions,
            error=str(exc),
        )
    except BackupDestinationError as exc:
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            assertions=assertions,
            error=f"download failed: {exc}",
        )
    if not archive_bytes:
        assertions.append(
            Assertion("archive_readable", FAIL, "archive downloaded empty from the destination")
        )
        return DrillOutcome(state="failed", filename=newest.filename, assertions=assertions)

    base = DrillOutcome(
        state="failed",
        filename=newest.filename,
        archive_bytes=len(archive_bytes),
        assertions=assertions,
    )

    # 2. Parse it, and prove the stored passphrase opens it.
    try:
        manifest, db_bytes, dump_format, secrets_enc = extract_archive_members(archive_bytes)
    except BackupArchiveError as exc:
        assertions.append(Assertion("archive_readable", FAIL, str(exc)))
        return base
    base.manifest = manifest
    # The real restore path refuses an archive whose format_version this
    # build doesn't support, so a drill that waved it through would
    # report "restorable" for something restore would reject outright —
    # the one failure mode this whole feature exists to catch. Checked
    # against the same constant restore.apply_backup_restore uses.
    fmt_version = manifest.get("format_version")
    if fmt_version not in SUPPORTED_FORMAT_VERSIONS:
        assertions.append(
            Assertion(
                "archive_readable",
                FAIL,
                f"unsupported backup format_version {fmt_version!r} — this build "
                f"restores {sorted(SUPPORTED_FORMAT_VERSIONS)}. The archive was "
                f"written by a newer SpatiumDDI; a restore would refuse it.",
            )
        )
        return base
    assertions.append(
        Assertion(
            "archive_readable",
            PASS,
            f"format_version={fmt_version} dump_format={dump_format}",
        )
    )

    try:
        passphrase = decrypt_str(target.passphrase_encrypted)
    except Exception as exc:  # noqa: BLE001
        # The stored passphrase itself is unreadable — that's this
        # install's key management, not the archive.
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            archive_bytes=len(archive_bytes),
            manifest=manifest,
            assertions=assertions,
            error=f"could not decrypt the target's stored passphrase: {exc}",
        )

    try:
        # Same off-loop derivation as the restore path (#1568): the
        # PBKDF2 cost is deliberate CPU work, not event-loop work.
        payload = await asyncio.to_thread(decrypt_secrets, secrets_enc, passphrase=passphrase)
    except BackupCryptoError as exc:
        assertions.append(
            Assertion(
                "passphrase_opens_secrets",
                FAIL,
                f"the passphrase stored on this target does not open the archive's "
                f"secrets.enc — a restore from it would be impossible ({exc})",
            )
        )
        return base
    assertions.append(
        Assertion(
            "passphrase_opens_secrets",
            PASS,
            f"{len(payload)} secret key(s) recovered",
        )
    )
    try:
        db_bytes = await asyncio.to_thread(open_dump_member, manifest, db_bytes, passphrase)
    except BackupCryptoError as exc:
        assertions.append(
            Assertion(
                "archive_readable",
                FAIL,
                f"the archive's encrypted database member does not open — a restore "
                f"from it would be impossible ({exc})",
            )
        )
        return base

    # 3. Replay into a throwaway database and assert against it.
    try:
        _pg_env, live_dbname = _pg_env_from_url(live_db_url)
        scratch_db = _scratch_db_name(live_dbname)
    except (BackupArchiveError, DrillError) as exc:
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            archive_bytes=len(archive_bytes),
            manifest=manifest,
            assertions=assertions,
            error=str(exc),
        )
    base.scratch_db = scratch_db

    # Own the scratch name for the drill's whole life (#5637): see
    # ``_acquire_scratch_lock``. Released in the ``finally`` below, after the
    # DROP, by closing this connection.
    try:
        lock_engine, lock_conn = await _acquire_scratch_lock(scratch_db, live_db_url=live_db_url)
    except DrillError as exc:
        return DrillOutcome(
            state="error",
            filename=newest.filename,
            archive_bytes=len(archive_bytes),
            manifest=manifest,
            scratch_db=scratch_db,
            assertions=assertions,
            error=str(exc),
        )

    def _could_not(error: str, *, state: str = "error") -> DrillOutcome:
        return DrillOutcome(
            state=state,
            filename=newest.filename,
            archive_bytes=len(archive_bytes),
            manifest=manifest,
            scratch_db=scratch_db,
            assertions=assertions,
            error=error,
        )

    try:
        try:
            drill_url = await _create_drill_account(scratch_db, live_db_url=live_db_url)
        except DrillError as exc:
            return _could_not(f"could not create the drill's database account: {exc}")
        try:
            await _create_scratch_db(scratch_db, live_db_url=live_db_url, owner=scratch_db)
        except DrillError as exc:
            await _drop_drill_account(scratch_db, live_db_url=live_db_url)
            return _could_not(f"could not create the scratch database: {exc}")

        # Hold a backend on the scratch database from the moment it exists
        # (#2272). ``reap_orphaned_scratch_dbs`` treats "no backend" as
        # "orphaned", and until pg_restore connects there is none: writing the
        # dump to a temp file takes minutes at the size cap. Closed in the
        # ``finally`` below, after the DROP (whose FORCE ends it). It is also
        # the first login of the drill's account.
        try:
            keeper_engine, keeper_conn = await _open_keeper(scratch_db, live_db_url=drill_url)
        except Exception as exc:  # noqa: BLE001
            await _drop_scratch_db(scratch_db, live_db_url=live_db_url)
            await _drop_drill_account(scratch_db, live_db_url=live_db_url)
            # SQLSTATE class 28: the server or a pooler turned the login away.
            if str(getattr(getattr(exc, "orig", exc), "sqlstate", "")).startswith("28"):
                return _could_not(drill_account.login_refusal(str(exc)), state=CANNOT_DRILL)
            return _could_not(f"could not hold a connection on the scratch database: {exc}")

        checker_engine = checker_conn = None
        try:
            # The checks' own connection, opened while the account can still
            # log in (see ``_close_drill_login``).
            try:
                checker_engine, checker_conn = await _open_keeper(scratch_db, live_db_url=drill_url)
                if checker_conn is not None:
                    # It sits unused for the whole replay.
                    await checker_conn.execute(
                        text(
                            "SELECT set_config(name, '0', false) FROM pg_settings "
                            "WHERE name = 'idle_session_timeout'"
                        )
                    )
                    await checker_conn.commit()
            except Exception as exc:  # noqa: BLE001
                return _could_not(f"could not open a connection for the checks: {exc}")

            async def _no_more_logins() -> None:
                await _close_drill_login(scratch_db, live_db_url=live_db_url)

            try:
                await _replay_into_scratch(
                    db_bytes,
                    dump_format=dump_format,
                    scratch_db=scratch_db,
                    drill_url=drill_url,
                    on_connected=_no_more_logins,
                )
            except BackupArchiveError as exc:
                assertions.append(Assertion("dump_replays_cleanly", FAIL, str(exc)))
                return base
            except DrillError as exc:
                return _could_not(str(exc))
            assertions.append(
                Assertion("dump_replays_cleanly", PASS, f"replayed into {scratch_db}")
            )

            try:
                assertions.extend(
                    await asyncio.wait_for(
                        _assert_against_scratch(checker_conn),
                        timeout=_ASSERT_TIMEOUT_SECONDS,
                    )
                )
            except TimeoutError:
                return DrillOutcome(
                    state="error",
                    filename=newest.filename,
                    archive_bytes=len(archive_bytes),
                    manifest=manifest,
                    scratch_db=scratch_db,
                    assertions=assertions,
                    error=f"post-replay assertions exceeded {_ASSERT_TIMEOUT_SECONDS}s",
                )
            except Exception as exc:  # noqa: BLE001
                return DrillOutcome(
                    state="error",
                    filename=newest.filename,
                    archive_bytes=len(archive_bytes),
                    manifest=manifest,
                    scratch_db=scratch_db,
                    assertions=assertions,
                    error=f"post-replay assertions could not run: {exc}",
                )
        finally:
            # ``WITH (FORCE)`` ends the keeper first, so from here until the
            # DROP commits the database is listed with no backend. The
            # advisory lock taken above (held until the outer ``finally``) is
            # what keeps the reaper off it in that window (#5637); the keeper
            # only covers the time before. The close is then quiet.
            await _drop_scratch_db(scratch_db, live_db_url=live_db_url)
            await _drop_drill_account(scratch_db, live_db_url=live_db_url)
            await _close_keeper(checker_engine, checker_conn, dropped=True)
            await _close_keeper(keeper_engine, keeper_conn, dropped=True)
    finally:
        await _close_maintenance(lock_engine, lock_conn)

    base.state = "failed" if any(a.status == FAIL for a in assertions) else "passed"
    return base
