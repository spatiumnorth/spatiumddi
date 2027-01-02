"""Run a backup against one configured target (issue #117 Phase 1b).

Threads :func:`build_backup_archive` (Phase 1a) into the
destination drivers + the per-target retention sweep + the
``last_run_*`` state-machine on ``backup_target``. Used by both
the on-demand "Run Now" button and the beat-driven schedule
sweep.

State machine on the row:

* Pre-run → ``last_run_status = "in_progress"``, all other
  ``last_run_*`` cleared — via ONE atomic conditional UPDATE
  (:func:`claim_backup_run`, #1571), so two callers cannot both
  claim the same target. Stamp committed before the destination
  write so a stuck driver can't leave the row in ambiguous state.
* On success → ``last_run_status = "success"``, filename / bytes
  / duration_ms populated, ``last_run_error = NULL``,
  ``next_run_at`` recomputed from the cron string.
* On failure → ``last_run_status = "failed"``, error captured,
  ``next_run_at`` still recomputed so the next tick retries
  rather than getting wedged.

Audit-log row written for both outcomes — same shape as the
on-demand backup endpoint emits.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.crypto import decrypt_str
from app.models.audit import AuditLog
from app.models.backup import BackupTarget
from app.services.backup import ownership
from app.services.backup.archive import (
    BackupArchiveError,
    build_backup_archive,
)
from app.services.backup.health import RUN_PRESUMED_DEAD_AFTER
from app.services.backup.schedule import compute_next_run
from app.services.backup.targets import (
    PRE_RESTORE_KEEP_LAST_N,
    BackupDestinationError,
    DestinationConfigError,
    RetentionLockedError,
    SecretFieldError,
    decrypt_config_secrets,
    get_destination,
    is_pre_restore_archive,
)

logger = structlog.get_logger(__name__)


# A failed run's audit row is forwarded as-is (syslog / webhook / SMTP
# targets, the ``system.backup_failed`` event), but a driver's error text
# routinely names the destination: NFS server and export, SMB share, S3
# bucket, SCP host and path. The audit row therefore carries only one of
# these fixed categories (#1617); the full text stays on the target
# (``last_run_error``, superadmin-only) and in ``error_detail``, which no
# forwarder emits. Checked in order, first match wins.
_FAILURE_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("timeout", ("timed out", "timeout")),
    (
        "unreachable",
        (
            "connection refused",
            "unreachable",
            "no route to host",
            "name or service not known",
            "could not resolve",
            "could not connect",
            "connection reset",
            "temporary failure in name resolution",
        ),
    ),
    (
        "permission_denied",
        ("permission denied", "access denied", "forbidden", "not permitted", "unauthorized"),
    ),
    (
        "auth_failed",
        ("authentication", "auth failed", "login failed", "logon failure", "logon_failure"),
    ),
    ("no_space", ("no space", "disk full", "quota")),
    ("not_found", ("not found", "no such file", "no such bucket", "does not exist")),
)


def backup_failure_category(exc: BaseException) -> str:
    """A short, non-identifying category for a failed backup run.

    Never echoes any part of the error text, only one of a fixed set of
    words, so it is safe on a forwarded audit row.
    """
    if isinstance(exc, SecretFieldError):
        return "secret_unreadable"
    if isinstance(exc, BackupArchiveError):
        return "archive_error"
    if isinstance(exc, DestinationConfigError):
        return "config_invalid"
    if isinstance(exc, RetentionLockedError):
        return "retention_locked"
    text = str(exc).lower()
    for category, needles in _FAILURE_CATEGORIES:
        if any(n in text for n in needles):
            return category
    if isinstance(exc, BackupDestinationError):
        return "destination_error"
    return "unexpected"


class BackupRunBusyError(Exception):
    """Another run already holds this target's ``in_progress`` claim.

    Raised by :func:`run_backup_for_target` when its atomic claim
    loses the race (#1571). Callers translate it: Run Now answers
    409, the schedule sweep counts a skip. Distinct from a run
    *failure* — nothing was attempted, so nothing is stamped and no
    audit row is written.
    """


async def claim_backup_run(
    db: AsyncSession,
    *,
    target: BackupTarget,
    started: datetime,
) -> bool:
    """Atomically claim ``target`` for a run: one conditional UPDATE
    that stamps ``in_progress`` only when the row is not already
    claimed (#1571).

    The old shape — read the status, decide, stamp, commit — let two
    callers (Run Now double-clicked, Run Now racing the sweep) both
    read "not running" and both run, interleaving writes to the same
    destination filename. Here the WHERE is evaluated against the
    committed row under its lock: concurrent claimers serialise, and
    exactly one gets the row back. Mirrors the WOL scheduler's claim
    (#533). Both exits leave a persistent ``target`` refreshed:
    the success path after its commit, the lost-race path after
    its rollback (which would otherwise leave every attribute
    expired, so the next read trips a lazy refresh outside a
    greenlet).
    """
    claimed_id = (
        await db.execute(
            update(BackupTarget)
            .where(
                BackupTarget.id == target.id,
                BackupTarget.last_run_status != "in_progress",
            )
            .values(
                last_run_status="in_progress",
                last_run_at=started,
                last_run_filename=None,
                last_run_node=None,
                last_run_bytes=None,
                last_run_duration_ms=None,
                last_run_error=None,
            )
            .returning(BackupTarget.id)
        )
    ).scalar_one_or_none()
    if claimed_id is None:
        await db.rollback()
        # The rollback expires ``target``'s attributes; refresh so
        # callers can read the committed state (the winner's
        # ``in_progress`` stamp) without tripping a lazy load —
        # the success path below refreshes for the same reason.
        # Only when the instance is persistent: a never-committed
        # target is transient again after the rollback and has no
        # committed state to read back (refresh would raise).
        if sa_inspect(target).persistent:
            await db.refresh(target)
        return False
    await db.commit()
    await db.refresh(target)
    return True


def backup_run_is_stale(target: BackupTarget, now: datetime) -> bool:
    """True when an ``in_progress`` claim was stranded by a dead
    process rather than being genuinely held (#1515).

    The runner stamps ``in_progress`` and commits BEFORE doing any
    work, so a process that dies mid-run (OOM kill, pod restart, a
    native-library crash) never reaches a terminal branch — and the
    sweep used to skip the row forever, silently stopping that
    target's schedule. The age test reuses the health module's
    presumption threshold (:data:`RUN_PRESUMED_DEAD_AFTER`, 2 h —
    far above a legitimate run: pg_dump is capped at 30 min and the
    destination write has its own timeouts), so the alerting code
    and the recovery code agree on when a run is dead. A NULL
    ``last_run_at`` on an ``in_progress`` row was never stamped
    properly at all, which is also stale.
    """
    if target.last_run_status != "in_progress":
        return False
    if target.last_run_at is None:
        return True
    return now - target.last_run_at >= RUN_PRESUMED_DEAD_AFTER


async def reap_stale_backup_run(
    db: AsyncSession,
    *,
    target: BackupTarget,
    actor_display: str = "system (stale-run reaper)",
    actor_source: str | None = None,
) -> bool:
    """Stamp a stranded ``in_progress`` run ``failed`` so the target
    can run again (#1515). Returns True when it reaped.

    Writes the same terminal state + audit shape the runner's own
    failure branch writes, recomputes ``next_run_at`` so the
    schedule resumes, and commits — after which the caller proceeds
    with the due run in the same tick.
    """
    now = datetime.now(UTC)
    if not backup_run_is_stale(target, now):
        return False
    # #2097 — a restore puts back the claim its archive holds, two hours old
    # if the archive is, and settles it only after the replay has committed.
    # Reaping in between stamps a run that succeeded ``failed`` and lets the
    # caller fire a new one, which the settle then leaves alone as live. So:
    # lock the row and read it again (the caller's copy may predate the
    # replay or the settle), then refuse while a restore holds its lock. The
    # row lock is what makes the order safe: the settle commits before the
    # restore lock is released, and it cannot commit this row while we hold
    # it, so either the re-read sees the settled row or the lock is still
    # held when we look.
    from app.services.backup.restore import restore_lock_held  # noqa: PLC0415

    current = (
        await db.execute(
            select(BackupTarget)
            .where(BackupTarget.id == target.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if current is None or not backup_run_is_stale(current, now):
        # commit, not rollback: a rollback expires every loaded object, and
        # the sweep goes on reading the rest of its rows.
        await db.commit()
        return False
    target = current
    if await restore_lock_held(db):
        await db.commit()
        logger.info("backup_stale_reap_deferred_restore", target_id=str(target.id))
        return False
    started_at = target.last_run_at
    error = (
        f"run marked in progress since {started_at.isoformat() if started_at else 'an unknown time'} "
        "never finished — the process running it most likely died (OOM kill, "
        "pod restart, deploy). Stamped failed by the staleness reaper so the "
        "schedule can resume."
    )
    target.last_run_status = "failed"
    target.last_run_error = error[:5000]
    if target.schedule_cron:
        try:
            target.next_run_at = compute_next_run(target.schedule_cron, after=now)
        except Exception as exc:  # noqa: BLE001 — a bad cron must not wedge the reaper
            logger.warning(
                "backup_stale_reap_next_run_failed",
                target_id=str(target.id),
                cron=target.schedule_cron,
                error=str(exc),
            )
            target.next_run_at = None
    db.add(
        AuditLog(
            action="backup_target_run_failed",
            resource_type="backup_target",
            resource_id=str(target.id),
            resource_display=target.name,
            user_id=None,
            user_display_name=actor_display,
            auth_source=actor_source or "local",
            result="failure",
            new_value={
                "triggered_by": "stale_reaper",
                "kind": target.kind,
                "failure_category": "run_died",
            },
            error_detail=error,
        )
    )
    await db.commit()
    await db.refresh(target)
    logger.warning(
        "backup_stale_run_reaped",
        target_id=str(target.id),
        in_progress_since=started_at.isoformat() if started_at else None,
    )
    return True


async def reconcile_restored_run_claims(
    db: AsyncSession,
    *,
    manifest: dict[str, Any],
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Settle the ``in_progress`` claims a restore brought back (#2097).

    The runner commits its claim BEFORE the dump, so every archive a
    target's own run writes holds that target ``in_progress``; restoring
    it put the claim back with no process behind it. The target then
    refused Run now (409) and was held off its schedule until the 2 h
    reap stamped a run that had succeeded ``failed``.

    Only claims the archive can have produced are touched: ``in_progress``
    with ``last_run_at`` at or before the archive's ``created_at``. A
    claim made after the dump was not restored from it, so it is a live
    run's and is left alone (a restore that skips the backup-target table
    never reaches here). Of those:

    * the target named by ``manifest["run"]`` wrote this archive, so its
      run succeeded: ``success`` with the archive's filename and node
      (``last_run_node``, #1838/#1901). Bytes and duration are unknown.
      Its claim is recognised by the exact ``claimed_at`` the manifest
      records (by the window, for a record without one). ``success`` is
      honest because every destination writes atomically (temp + rename,
      or one PUT) and the archive leaves the process only through that
      write: an intact archive under its name exists only where the
      write landed;
    * any other (a run in flight when the dump was taken, or an archive
      from before the manifest recorded its run) has an unknown outcome:
      ``failed`` with a message saying so. If its process is in fact
      still alive its own terminal stamp overwrites this.

    ``next_run_at`` is recomputed so a scheduled target is not held.
    Returns one dict per settled target, for the restore's audit.
    """
    now = now or datetime.now(UTC)
    created_raw = manifest.get("created_at")
    try:
        created_at = datetime.fromisoformat(str(created_raw))
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
    except ValueError:
        return []
    raw_run = manifest.get("run")
    run: dict[str, Any] = raw_run if isinstance(raw_run, dict) else {}
    owner_id = str(run.get("target_id") or "")
    # The exact ``last_run_at`` the writing run's claim stamped. When
    # present the owner is recognised by it rather than by the window
    # below, so a clock stepped between the claim and the dump cannot
    # turn the archive's own claim into "unknown outcome".
    claimed_at: datetime | None = None
    if run.get("claimed_at"):
        try:
            claimed_at = datetime.fromisoformat(str(run["claimed_at"]))
            if claimed_at.tzinfo is None:
                claimed_at = claimed_at.replace(tzinfo=UTC)
        except ValueError:
            claimed_at = None
    rows = (
        (
            await db.execute(
                select(BackupTarget).where(BackupTarget.last_run_status == "in_progress")
            )
        )
        .scalars()
        .all()
    )
    settled: list[dict[str, Any]] = []
    for target in rows:
        is_owner = (
            bool(owner_id)
            and str(target.id) == owner_id
            and bool(run.get("filename"))
            and (claimed_at is None or target.last_run_at == claimed_at)
        )
        # Anything else must predate the dump to have come from it. A
        # claim stamped later is a live run's (the restore replaced the
        # table, so only a run started since can have made it) and is
        # left alone. Claims are stamped by the clock of whichever node
        # ran them: an archived claim from a node running ahead reads as
        # newer and is left for the 2 h reap (the old behaviour, not a
        # wrong stamp), and a live claim reads as archived only from a
        # clock lagging by more than the archive's age.
        if (
            not (is_owner and claimed_at is not None)
            and target.last_run_at is not None
            and target.last_run_at > created_at
        ):
            continue
        if is_owner:
            target.last_run_status = "success"
            target.last_run_filename = str(run["filename"])
            target.last_run_node = run.get("node") or None
            target.last_run_error = None
            outcome = "success"
        else:
            target.last_run_status = "failed"
            target.last_run_error = (
                "this run was in progress when the restored archive was taken; "
                "its outcome was not recorded in the archive. If it was running "
                "on another node it will stamp its own result when it ends."
            )
            outcome = "failed"
        if target.schedule_cron:
            try:
                target.next_run_at = compute_next_run(target.schedule_cron, after=now)
            except Exception:  # noqa: BLE001 — a bad cron must not wedge the restore
                target.next_run_at = None
        db.add(
            AuditLog(
                action="backup_target_run_reconciled",
                resource_type="backup_target",
                resource_id=str(target.id),
                resource_display=target.name,
                user_id=None,
                user_display_name="system (restore reconcile)",
                result="success",
                new_value={
                    "reason": "in_progress claim restored from an archive",
                    "settled_as": outcome,
                    "filename": target.last_run_filename,
                    "node": target.last_run_node,
                },
            )
        )
        settled.append(
            {
                "target_id": str(target.id),
                "name": target.name,
                "settled_as": outcome,
                "filename": target.last_run_filename,
            }
        )
    if settled:
        await db.commit()
    return settled


def _decrypt_passphrase(target: BackupTarget) -> str:
    """Pull the operator's per-target passphrase out of the
    Fernet-encrypted column. Surfaces a clean
    :class:`BackupArchiveError` if the column is somehow corrupt
    so the runner's ``except (BackupArchiveError, ...)`` catch
    grounds the failure message in something operator-readable.
    """
    try:
        return decrypt_str(target.passphrase_encrypted)
    except ValueError as exc:
        raise BackupArchiveError(
            "could not decrypt the target's stored passphrase — "
            "re-save the target with a fresh passphrase"
        ) from exc


async def _retention_sweep(
    db: AsyncSession,
    *,
    target: BackupTarget,
    config: dict[str, Any],
    just_written: str | None = None,
    unowned: list[str] | None = None,
) -> int:
    """Drop archives outside the target's retention window.

    Only archives this destination of this install wrote are counted or
    deleted (:mod:`app.services.backup.ownership`, #6578); the names of the
    other backups in the listing are added to ``unowned``. One of
    ``retention_keep_last_n`` / ``retention_keep_days`` may be set
    (mutually exclusive at the validator layer); both NULL means
    "no automatic pruning" of BACKUPS — pre-restore safety dumps
    are still pruned to their own keep-last-N either way (#1574),
    so this sweep lists the destination even when no backup
    retention is configured. Returns the number of archives
    deleted.
    """
    if target.write_only:
        # Write-only destination (#989): retention belongs to the
        # destination, not to us. Pruning here would need a delete
        # credential — which is the exact thing this flag exists to make
        # unnecessary — and on an Object-Lock bucket every attempt would
        # be refused anyway, logging a warning per file per night about
        # the feature working correctly.
        return 0
    # No early return when both backup-retention fields are NULL:
    # the listing is still needed to prune safety dumps under their
    # own allowance below (#1574). The backup branches no-op on
    # their own when their field is unset.
    backup_retention = (
        target.retention_keep_last_n is not None or target.retention_keep_days is not None
    )
    driver = get_destination(target.kind)
    try:
        archives = await driver.list_archives(config=config)
    except Exception as exc:
        if backup_retention:
            raise
        # With no backup retention configured this listing only serves
        # the safety-dump allowance, so it is best effort: a credential
        # that may write but not list must not turn a backup that was
        # just written into a failed run.
        logger.warning(
            "backup_safety_dump_prune_skipped",
            target_id=str(target.id),
            error=str(exc),
        )
        return 0
    # Split the listing BEFORE any retention arithmetic (#1574). The
    # recommended local-volume path is also where restore writes its
    # ``pre-restore-*.zip`` safety dumps, and the name pattern matches
    # both. Counted together, every restore pushed one real backup out
    # of a keep-last-N window early, and a keep-days policy deleted
    # the rollback copy on the backups' schedule. Safety dumps are
    # listed (an operator may still want one) but pruned under their
    # own keep-last-N, below.
    #
    # And before that, drop what is not ours (#6578): the place may hold the
    # archives of another destination or another install.
    identity = await ownership.database_identity(db)
    if identity is None:
        if backup_retention:
            # Said on the run, not only logged: the place fills up otherwise.
            raise BackupDestinationError(ownership.IDENTITY_UNREADABLE)
        return 0
    mine = ownership.tag_for_target(target.id, identity)
    my_dumps = ownership.tag_for_safety_dumps(identity)
    listed = [a for a in archives if not is_pre_restore_archive(a.filename)]
    backups = [a for a in listed if ownership.is_own(a.filename, mine)]
    safety_dumps = [
        a
        for a in archives
        if is_pre_restore_archive(a.filename) and ownership.is_own(a.filename, my_dumps)
    ]
    if unowned is not None and backup_retention:
        unowned.extend(
            a.filename
            for a in listed
            if not ownership.is_own(a.filename, mine) and a.filename != just_written
        )
    # Archives an Object Lock refused. Counted and reported rather than
    # only logged at DEBUG: a target with a 30-day lock and a keep-7
    # policy prunes NOTHING every night while the run reports success and
    # the UI keeps showing "keep last 7" — the same silent no-op the
    # write-only retention guard exists to prevent, one field over.
    locked: list[str] = []

    async def _prune(filename: str) -> bool:
        """Delete one archive, distinguishing "refused because it is
        under a retention lock" from a real failure.

        A locked object is the feature working: an S3 bucket in
        compliance mode refuses the delete until the retain-until date,
        and logging that at WARNING once per file per night turns a
        correctly-configured install into a nightly warning storm. So it
        is skipped quietly at DEBUG, and only unexpected failures warn.
        """
        try:
            await driver.delete(config=config, filename=filename)
        except RetentionLockedError:
            # Ordered before the base class rather than re-tested with an
            # isinstance helper — Python's own dispatch does this, and the
            # helper was one boolean spread over four files.
            locked.append(filename)
            logger.debug(
                "backup_retention_object_locked",
                target_id=str(target.id),
                filename=filename,
            )
            return False
        except BackupDestinationError as exc:
            logger.warning(
                "backup_retention_delete_failed",
                target_id=str(target.id),
                filename=filename,
                error=str(exc),
            )
            return False
        except Exception as exc:  # noqa: BLE001
            # A driver bug must not escape the retention sweep either
            # (#1515): this runs AFTER the archive was written, so an
            # escape here would strand the run's terminal stamp.
            logger.warning(
                "backup_retention_delete_failed",
                target_id=str(target.id),
                filename=filename,
                error=f"unexpected: {exc}",
            )
            return False
        return True

    deleted = 0
    # Retention never removes the newest backup, nor the archive this run
    # just wrote, whatever the stored policy says (#2503). A stored 0 (the
    # API used to accept it) or a keep-days cutoff at "now" would otherwise
    # match the whole listing and leave the target with no backup at all
    # while the run reported success.
    backups = sorted(backups, key=lambda a: a.created_at, reverse=True)
    protected: set[str] = {backups[0].filename} if backups else set()
    if just_written:
        protected.add(just_written)
        if target.retention_keep_last_n is not None and target.retention_keep_last_n < 1:
            # A legacy stored 0 reads as 1, which would keep only the file
            # just written and prune the newest archive that existed before
            # this run. Keep that one too; keep-last-N >= 1 counts as before.
            previous = next((a.filename for a in backups if a.filename != just_written), None)
            if previous:
                protected.add(previous)
    if target.retention_keep_last_n is not None:
        keep_n = max(target.retention_keep_last_n, 1)
        for stale in backups[keep_n:]:
            if stale.filename in protected:
                continue
            deleted += 1 if await _prune(stale.filename) else 0
    elif target.retention_keep_days is not None:
        cutoff = datetime.now(UTC).timestamp() - target.retention_keep_days * 86400
        for archive in backups:
            if archive.filename in protected:
                continue
            if archive.created_at.timestamp() < cutoff:
                deleted += 1 if await _prune(archive.filename) else 0
    # Safety dumps: their own keep-last-N, independent of which (if
    # any) retention policy the backups use (#1574). Without this the
    # rollback copies accumulated forever; with the backups' policy
    # they vanished on a schedule nobody chose for them.
    for stale_dump in safety_dumps[PRE_RESTORE_KEEP_LAST_N:]:
        deleted += 1 if await _prune(stale_dump.filename) else 0
    if locked:
        logger.info(
            "backup_retention_blocked_by_object_lock",
            target_id=str(target.id),
            locked=len(locked),
            hint=(
                "retention is configured on this target but the destination's "
                "Object Lock refused every delete — the archives will not be "
                "pruned until their retention period expires"
            ),
        )
    return deleted


async def _stamp_end_on_fresh_session(
    *,
    target_id: Any,
    started: datetime,
    stamp: dict[str, Any],
    audit_kwargs: dict[str, Any],
    original: BaseException,
    stamp_session: Callable[[], AbstractAsyncContextManager[AsyncSession]] | None = None,
) -> None:
    """Record a run's end when its own session was closed under it (#2353).

    The stamp is conditional on the row still carrying THIS run's
    claim (``in_progress`` at ``started``), so it never overwrites a
    newer run, or a claim a restore replaced and #2175 already settled.
    The audit row is written regardless: the run happened. Re-raises
    ``original`` when even a fresh session cannot write.

    ``stamp_session`` opens that fresh session. The Celery sweep builds a
    new event loop every tick, so it passes ``task_session`` (an engine
    bound to the running loop): the shared ``AsyncSessionLocal`` pool can
    hold a connection from an earlier tick's loop, which fails with
    "Event loop is closed" and strands the row ``in_progress`` (#3939).
    Without one (Run now, on the api's own loop) the shared pool is used.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415

    open_session = stamp_session or AsyncSessionLocal
    try:
        async with open_session() as fresh:
            await fresh.execute(
                update(BackupTarget)
                .where(
                    BackupTarget.id == target_id,
                    BackupTarget.last_run_status == "in_progress",
                    BackupTarget.last_run_at == started,
                )
                .values(**stamp)
            )
            fresh.add(AuditLog(**audit_kwargs))
            await fresh.commit()
    except Exception as exc:
        raise original from exc


async def run_backup_for_target(
    db: AsyncSession,
    *,
    target: BackupTarget,
    triggered_by: str,
    actor_id: Any | None = None,
    actor_display: str = "system",
    actor_source: str | None = None,
    stamp_session: Callable[[], AbstractAsyncContextManager[AsyncSession]] | None = None,
) -> dict[str, Any]:
    """Build + write + prune for one target. Caller passes the
    fully-loaded ``target`` row + a label for ``triggered_by``
    (``"manual"`` / ``"schedule"``) which lands in the audit row.

    Returns a result dict the caller can render straight to the
    UI: ``{success, filename, bytes, duration_ms, error, deleted,
    kept_unowned}``.

    The run is claimed atomically first (:func:`claim_backup_run`);
    a target already ``in_progress`` raises
    :class:`BackupRunBusyError` rather than running twice (#1571).

    ``stamp_session`` is forwarded to :func:`_stamp_end_on_fresh_session`
    (a loop-safe session opener for callers on their own event loop, #3939).
    """
    started = datetime.now(UTC)
    if not await claim_backup_run(db, target=target, started=started):
        raise BackupRunBusyError(f"backup target {target.name!r} already has a run in progress")

    result: dict[str, Any] = {
        "success": False,
        "filename": None,
        "bytes": None,
        "duration_ms": None,
        "error": None,
        "deleted": 0,
        "kept_unowned": 0,
        "node_name": None,
    }

    try:
        # An exclude-secrets archive restores a target without its passphrase
        # and with its address and secrets masked. Say both in one refusal,
        # or the operator mends one only to be told about the other (#6585).
        passphrase = ""
        passphrase_error: BackupArchiveError | None = None
        try:
            passphrase = _decrypt_passphrase(target)
        except BackupArchiveError as exc:
            passphrase_error = exc
        driver = get_destination(target.kind)
        # Decrypt the per-driver secret fields (S3 access keys,
        # future SCP private keys, Azure account keys) once at the
        # top so every downstream call sees plaintext.
        try:
            plain_config = decrypt_config_secrets(driver, target.config)
            driver.validate_config(plain_config)
        except (DestinationConfigError, SecretFieldError) as exc:
            if passphrase_error is None:
                raise
            raise BackupArchiveError(f"{passphrase_error}; {exc}") from exc
        if passphrase_error is not None:
            raise passphrase_error

        archive_bytes, filename = await build_backup_archive(
            db,
            passphrase=passphrase,
            passphrase_hint=target.passphrase_hint or None,
            run_target_id=str(target.id),
            run_claimed_at=started,
            encrypt_archive=target.encrypt_archive,
        )
        await driver.write(config=plain_config, filename=filename, archive_bytes=archive_bytes)
        # The archive is already on the destination here, so a retention
        # failure (listing refused, driver bug) must not stamp the run
        # failed: the backup exists. It is logged and surfaced on the
        # target's ``last_run_error`` instead (#2503).
        deleted = 0
        retention_error: str | None = None
        retention_exc: Exception | None = None
        unowned: list[str] = []
        try:
            deleted = await _retention_sweep(
                db, target=target, config=plain_config, just_written=filename, unowned=unowned
            )
        except Exception as exc:  # noqa: BLE001
            retention_exc = exc
            retention_error = str(exc)
            logger.warning(
                "backup_retention_sweep_failed",
                target_id=str(target.id),
                kind=target.kind,
                error=retention_error,
            )

        finished = datetime.now(UTC)
        duration_ms = int((finished - started).total_seconds() * 1000)
        target.last_run_status = "success"
        target.last_run_error = (
            f"Backup written, but retention could not run: {retention_error}"[:5000]
            if retention_error
            else None
        )
        target.last_run_filename = filename
        # #1838 — where the archive physically is when the destination
        # is node-local (a ``local_volume`` hostPath on a multi-node
        # appliance). Empty on Compose, which stores NULL (unknown).
        target.last_run_node = settings.node_name or None
        target.last_run_bytes = len(archive_bytes)
        target.last_run_duration_ms = duration_ms
        if target.schedule_cron:
            target.next_run_at = compute_next_run(target.schedule_cron, after=finished)
        result.update(
            {
                "success": True,
                "filename": filename,
                "bytes": len(archive_bytes),
                "duration_ms": duration_ms,
                "deleted": deleted,
                "kept_unowned": len(unowned),
                "node_name": target.last_run_node,
            }
        )
        if retention_exc is not None:
            result["retention_failure_category"] = backup_failure_category(retention_exc)
        action = "backup_target_run_success"
        result_state = "success"
    except (BackupArchiveError, BackupDestinationError, SecretFieldError) as exc:
        finished = datetime.now(UTC)
        duration_ms = int((finished - started).total_seconds() * 1000)
        target.last_run_status = "failed"
        target.last_run_duration_ms = duration_ms
        target.last_run_error = str(exc)[:5000]
        if target.schedule_cron:
            target.next_run_at = compute_next_run(target.schedule_cron, after=finished)
        result.update(
            {
                "error": str(exc),
                "failure_category": backup_failure_category(exc),
                "duration_ms": duration_ms,
            }
        )
        action = "backup_target_run_failed"
        result_state = "failed"
        logger.warning(
            "backup_target_run_failed",
            target_id=str(target.id),
            kind=target.kind,
            error=str(exc),
        )
    except Exception as exc:  # noqa: BLE001
        # The catch-all IS the fix (#1515). The typed catch above
        # covers the errors drivers are SUPPOSED to raise; anything
        # else — a driver bug, a bare OSError that escaped
        # translation, a library exception — used to propagate past
        # the terminal stamp entirely, leaving the row ``in_progress``
        # (which the sweep then skipped forever) and giving the API
        # caller a bare 500. Stamp it failed, recompute next_run_at,
        # write the audit row below; the run is recorded, the
        # schedule survives, and the failure is visible in the UI
        # instead of only in a traceback.
        finished = datetime.now(UTC)
        duration_ms = int((finished - started).total_seconds() * 1000)
        target.last_run_status = "failed"
        target.last_run_duration_ms = duration_ms
        target.last_run_error = f"unexpected error: {exc}"[:5000]
        if target.schedule_cron:
            target.next_run_at = compute_next_run(target.schedule_cron, after=finished)
        result.update(
            {
                "error": f"unexpected error: {exc}",
                "failure_category": backup_failure_category(exc),
                "duration_ms": duration_ms,
            }
        )
        action = "backup_target_run_failed"
        result_state = "failed"
        logger.exception(
            "backup_target_run_unexpected_error",
            target_id=str(target.id),
            kind=target.kind,
            error=str(exc),
        )

    audit_kwargs: dict[str, Any] = {
        "action": action,
        "resource_type": "backup_target",
        "resource_id": str(target.id),
        "resource_display": target.name,
        "user_id": actor_id,
        "user_display_name": actor_display,
        "auth_source": actor_source or "local",
        "result": result_state,
        # No ``error`` here: this row is forwarded, and the text can name
        # the destination (#1617). ``failure_category`` says why.
        "new_value": {
            "triggered_by": triggered_by,
            "kind": target.kind,
            **{k: v for k, v in result.items() if k != "error"},
        },
        "error_detail": result.get("error"),
    }
    # Captured before the commit: if the commit fails the session is
    # unusable and the row's attributes may be expired (#2353).
    target_id = target.id
    stamp = {
        "last_run_status": target.last_run_status,
        "last_run_filename": target.last_run_filename,
        "last_run_node": target.last_run_node,
        "last_run_bytes": target.last_run_bytes,
        "last_run_duration_ms": target.last_run_duration_ms,
        "last_run_error": target.last_run_error,
        "next_run_at": target.next_run_at,
    }
    try:
        db.add(AuditLog(**audit_kwargs))
        await db.commit()
        await db.refresh(target)
    except Exception as exc:  # noqa: BLE001
        # #2353 — a restore ends every other session on the database
        # (``pg_terminate_backend``), including this run's, so the
        # terminal stamp cannot be written on it. Left alone the claim
        # stays ``in_progress`` and every later Run now answers 409
        # until the 2 h presumed-dead reap. The run knows how it ended,
        # so record that on a fresh session.
        logger.warning(
            "backup_run_stamp_session_lost",
            target_id=str(target_id),
            error=str(exc)[:200],
        )
        await _stamp_end_on_fresh_session(
            target_id=target_id,
            started=started,
            stamp=stamp,
            audit_kwargs=audit_kwargs,
            original=exc,
            stamp_session=stamp_session,
        )
        try:
            await db.rollback()
            await db.refresh(target)
        except Exception:  # noqa: BLE001
            # The caller's session is gone; the result dict carries
            # everything the caller renders, and the row is stamped.
            logger.debug("backup_run_refresh_after_session_loss_failed")
    return result
