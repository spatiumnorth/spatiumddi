"""Database snapshot taken by the migrate step before it migrates (#5101).

``alembic upgrade head`` is the one moment the schema moves forward, and
once it has, the previous release cannot take the database back (#1227).
So the migrate step (the Kubernetes / appliance Job and the Compose
``migrate`` service both run ``python -m app.services.backup.pre_upgrade``
through ``sh``, then ``exec alembic upgrade head``) first writes an ordinary
backup archive of the database as it stands.

A snapshot is taken only when the database is at an OLDER alembic head than
this image's: a fresh database (no ``alembic_version`` row), a database
already at head, and one this image cannot migrate (a head outside its
chain) get none. It never blocks the upgrade: every failure is logged as one
``pre_upgrade_snapshot_failed`` warning, recorded in ``status.json`` beside
the snapshots, and the migration carries on.

Layout, under ``<backups dir>/pre-upgrade/`` (a subdirectory, so backup
retention and the local-volume listing, which read the top level, never see
it)::

    pre-upgrade-<from head>-<UTC timestamp>.zip   the newest generation only
    status.json                                   what the last run did
    last-run.json                                 the release the last run ran as

The archive is the backup service's own: ``manifest.json`` + ``database.dump``
(``pg_dump --format=custom``) + ``secrets.enc`` + ``README.txt``, readable by
the restore code. Its manifest carries a ``pre_upgrade`` block with
``from_head`` / ``to_head`` / ``from_version`` / ``to_version`` / ``created_at``.
``secrets.enc`` is wrapped with the fixed constant :data:`PASSPHRASE`, so a
restore needs no operator-held secret, and for that reason it carries none of
the install's keys (``omit_keys``): the dump's encrypted rows open under the
key already in the install, which is the one this snapshot goes back to. The
directory is 0700 and the files 0600.

The directory only counts when it is a mountpoint (a volume, a hostPath): a
container's own layer is gone with the pod, so a snapshot written there would
look like a rollback path and not be one. Without a mount the run records
``state: skipped``. ``PRE_UPGRADE_SNAPSHOT=off`` disables the step.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.db import task_connect_args
from app.services.backup import archive
from app.services.backup.migrations import _alembic_ini, _is_ancestor

logger = structlog.get_logger(__name__)

#: Fixed on purpose: step 2 of #5101 has to open the archive without asking
#: anyone. Safe only because the archive's ``secrets.enc`` holds no keys.
PASSPHRASE = "pre-upgrade-snapshot"
SNAPSHOT_DIR = Path("/var/lib/spatiumddi/backups/pre-upgrade")
SNAPSHOT_PREFIX = "pre-upgrade-"
STATUS_FILE = "status.json"
LAST_RUN_FILE = "last-run.json"
#: How long the dump may take before it is abandoned and the upgrade goes on.
TIMEOUT_ENV = "PRE_UPGRADE_SNAPSHOT_TIMEOUT_SECONDS"
DEFAULT_TIMEOUT_SECONDS = 600
DISABLE_ENV = "PRE_UPGRADE_SNAPSHOT"


def _now() -> datetime:
    return datetime.now(UTC)


def _write_json(path: Path, doc: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def read_status(directory: Path | None = None) -> dict[str, Any]:
    """What the last migrate run did and the snapshot it left, for the API.

    ``{"status": <status.json or None>, "snapshots": [...]}``; a snapshot
    that is not a readable archive is not listed.
    """
    d = directory or SNAPSHOT_DIR
    snapshots: list[dict[str, Any]] = []
    try:
        names = sorted(
            n for n in os.listdir(d) if n.startswith(SNAPSHOT_PREFIX) and n.endswith(".zip")
        )
    except OSError:
        names = []
    for name in names:
        path = d / name
        try:
            with zipfile.ZipFile(path) as zf:
                manifest = json.loads(zf.read("manifest.json"))
            info = manifest.get("pre_upgrade") or {}
            snapshots.append({"filename": name, "bytes": path.stat().st_size, **info})
        except (OSError, ValueError, KeyError, zipfile.BadZipFile):
            continue
    return {"status": _read_json(d / STATUS_FILE), "snapshots": snapshots}


def _verify(path: Path) -> dict[str, Any]:
    """The archive is complete: a whole zip, with a manifest and a dump."""
    with zipfile.ZipFile(path) as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"corrupt member {bad}")
        names = set(zf.namelist())
        if "database.dump" not in names:
            raise ValueError("no database.dump member")
        manifest = json.loads(zf.read("manifest.json"))
    if not isinstance(manifest.get("pre_upgrade"), dict):
        raise ValueError("manifest has no pre_upgrade block")
    return manifest


def _prune(directory: Path, keep: str) -> None:
    for name in os.listdir(directory):
        if name.startswith(".") and name.endswith(".partial"):
            # Left by a run that was killed mid-write (a live one has no peer).
            (directory / name).unlink(missing_ok=True)
            continue
        if name != keep and name.startswith(SNAPSHOT_PREFIX) and name.endswith(".zip"):
            try:
                (directory / name).unlink()
                logger.info("pre_upgrade_snapshot_pruned", filename=name)
            except OSError as exc:
                logger.warning("pre_upgrade_snapshot_prune_failed", filename=name, error=str(exc))


async def _database_head() -> str | None:
    """The single ``alembic_version`` row, or None for a fresh database."""
    engine = create_async_engine(
        str(settings.database_url), poolclass=NullPool, connect_args=task_connect_args()
    )
    try:
        async with engine.connect() as conn:
            exists = (await conn.execute(text("SELECT to_regclass('alembic_version')"))).scalar()
            if exists is None:
                return None
            rows = (await conn.execute(text("SELECT version_num FROM alembic_version"))).all()
    finally:
        await engine.dispose()
    if len(rows) > 1:
        raise RuntimeError(f"database is at several heads: {sorted(r[0] for r in rows)}")
    return str(rows[0][0]) if rows else None


def _image_head() -> tuple[ScriptDirectory, str]:
    ini = _alembic_ini()
    if ini is None:
        raise RuntimeError("alembic.ini not found")
    script = ScriptDirectory.from_config(Config(str(ini)))
    heads = script.get_heads()
    if len(heads) != 1:
        raise RuntimeError(f"migration tree has {len(heads)} heads")
    return script, heads[0]


async def _take(directory: Path, doc: dict[str, Any]) -> dict[str, Any]:
    """Write, verify and rename the archive; prune the older generations."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError as exc:  # a directory this uid does not own; files stay 0600
        logger.warning("pre_upgrade_snapshot_chmod_failed", error=str(exc))
    stamp = _now().strftime("%Y%m%dT%H%M%SZ")
    final = f"{SNAPSHOT_PREFIX}{doc['from_head']}-{stamp}.zip"
    # A temp name that no listing matches: a partial file is never a snapshot.
    tmp = directory / f".{final}.{secrets.token_hex(3)}.partial"
    timeout = int(os.environ.get(TIMEOUT_ENV) or DEFAULT_TIMEOUT_SECONDS)
    engine = create_async_engine(
        str(settings.database_url),
        poolclass=NullPool,
        connect_args=task_connect_args(command_timeout=float(timeout)),
    )
    saved = archive._PG_DUMP_TIMEOUT_SECONDS
    archive._PG_DUMP_TIMEOUT_SECONDS = timeout  # the dump is killed, not just abandoned
    try:
        # O_EXCL-style 0600 creation: zipfile opens the path itself, so make it first.
        os.close(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        async with AsyncSession(engine) as db:
            await archive.build_backup_archive(
                db,
                passphrase=PASSPHRASE,
                passphrase_hint="auto pre-upgrade snapshot (see #5101)",
                omit_keys=True,
                whole=True,
                manifest_extra={"pre_upgrade": doc},
                out_path=tmp,
            )
        manifest = _verify(tmp)
        os.replace(tmp, directory / final)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    finally:
        archive._PG_DUMP_TIMEOUT_SECONDS = saved
        await engine.dispose()
    _prune(directory, keep=final)
    return {
        "filename": final,
        "bytes": (directory / final).stat().st_size,
        **manifest["pre_upgrade"],
    }


async def maybe_snapshot(directory: Path | None = None, *, require_mount: bool = True) -> dict:
    """Snapshot the database if migrations are pending. Never raises.

    Returns the record written to ``status.json`` (or the reason nothing was
    written when there is no directory to write it to).
    """
    d = directory or SNAPSHOT_DIR
    result: dict[str, Any] = {"at": _now().isoformat(), "to_version": settings.version}
    if os.environ.get(DISABLE_ENV, "").lower() in {"off", "false", "0", "no"}:
        return {**result, "state": "skipped", "reason": f"{DISABLE_ENV}=off"}
    try:
        script, to_head = _image_head()
        from_head = await _database_head()
        result["to_head"] = to_head
        result["from_head"] = from_head
        if from_head is None:
            return {**result, "state": "skipped", "reason": "fresh database"}
        if from_head == to_head:
            return {**result, "state": "skipped", "reason": "already at head"}
        if not _is_ancestor(script, from_head, to_head):
            return {**result, "state": "skipped", "reason": "database head is not in this chain"}
        if require_mount and not os.path.ismount(d.parent):
            return {
                **result,
                "state": "skipped",
                "reason": f"{d.parent} is not a persistent mount; a snapshot there would not "
                "survive the pod",
            }
        last = _read_json(d / LAST_RUN_FILE) or {}
        # The release that last migrated this database. A retry runs as the
        # target release already, so its record carries the answer forward.
        result["from_version"] = (
            last.get("from_version")
            if last.get("version") == settings.version
            else last.get("version")
        )
        prior = _read_json(d / STATUS_FILE) or {}
        have = {s["filename"] for s in read_status(d)["snapshots"]}
        if (
            prior.get("state") == "ok"
            and prior.get("snapshot") in have
            and prior.get("to_head") == to_head
            and prior.get("to_version") == settings.version
            and prior.get("from_head") != from_head
        ):
            # A retry of the same migration: the database is part way up the
            # chain now (its head moved off the snapshot's), and the good
            # snapshot must not be replaced by it. A database still at the
            # snapshot's head (a rollback put it back, or the first revision
            # failed) is snapshotted again: that is a good copy, and newer.
            return {
                **result,
                "state": "skipped",
                "reason": "snapshot already taken for this target",
            }
        snap = await _take(
            d,
            {
                "from_head": from_head,
                "to_head": to_head,
                "from_version": result["from_version"],
                "to_version": settings.version,
                "created_at": _now().isoformat(),
            },
        )
        return {**result, "state": "ok", "snapshot": snap["filename"], "bytes": snap["bytes"]}
    except BaseException as exc:  # noqa: BLE001 — nothing here may stop the upgrade
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        logger.warning("pre_upgrade_snapshot_failed", error=f"{type(exc).__name__}: {exc}"[:500])
        return {**result, "state": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]}


def _record(directory: Path, result: dict[str, Any]) -> None:
    """Persist the run's outcome where step 2 and the operator read it."""
    if result.get("state") == "skipped" and result.get("reason", "").startswith(DISABLE_ENV):
        return
    try:
        if not directory.parent.is_dir():
            return
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _write_json(
            directory / LAST_RUN_FILE,
            {
                "version": settings.version,
                "from_version": result.get("from_version"),
                "at": result["at"],
            },
        )
        # A skip must not hide the record of the last good snapshot.
        prior = _read_json(directory / STATUS_FILE) or {}
        if result["state"] == "skipped" and prior.get("state") == "ok":
            return
        _write_json(directory / STATUS_FILE, result)
    except OSError as exc:
        logger.warning("pre_upgrade_snapshot_status_unwritable", error=str(exc))


async def _bounded() -> dict[str, Any]:
    """``maybe_snapshot`` under one ceiling that covers the database reads too."""
    timeout = int(os.environ.get(TIMEOUT_ENV) or DEFAULT_TIMEOUT_SECONDS)
    try:
        return await asyncio.wait_for(maybe_snapshot(), timeout=timeout + 120)
    except TimeoutError:
        logger.warning("pre_upgrade_snapshot_failed", error="timed out")
        return {"at": _now().isoformat(), "state": "failed", "error": "timed out"}


def main() -> None:
    """Snapshot if due. Always returns normally: the migrate command is
    ``sh -c 'python -m ...pre_upgrade || true; exec alembic upgrade head'``, so
    nothing here, an import error included, can stop the migration."""
    result = asyncio.run(_bounded())
    _record(SNAPSHOT_DIR, result)
    logger.info("pre_upgrade_snapshot_done", **{k: v for k, v in result.items() if k != "at"})
    sys.stdout.flush()


if __name__ == "__main__":
    main()
