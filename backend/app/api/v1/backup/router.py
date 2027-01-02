"""Backup + restore endpoints (issue #117 Phase 1a).

Two endpoints today, both superadmin-only:

* ``POST /backup/create-and-download`` — synchronous: build the
  archive in memory, stream it back via ``Content-Disposition:
  attachment``. Same shape as the conformity PDF export.
* ``POST /backup/restore`` — multipart upload (zip file +
  passphrase + confirmation phrase). Validates the archive, takes
  a pre-restore safety dump, replays the SQL via
  ``psql`` in one transaction, returns a JSON outcome summary.

Phase 1b will add backup-target rows + scheduled remote
destinations (S3 / SCP / Azure / etc.) under the same router
prefix.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

import structlog
from fastapi import (
    APIRouter,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
)
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import DB, SuperAdmin
from app.api.pre_body_auth import PreBodyAuthRoute
from app.api.stepup import require_operator_stepup
from app.config import settings
from app.core.content_disposition import content_disposition
from app.core.request_meta import get_trusted_client_ip
from app.core.responses import ZipResponse
from app.models.audit import AuditLog
from app.models.settings import PlatformSettings
from app.services.api_token_scopes import token_write
from app.services.backup import (
    BackupArchiveError,
    BackupCryptoError,
    BackupRestoreError,
    access_restrictions,
    apply_backup_restore,
    build_backup_archive,
)
from app.services.backup.crypto import HINT_REVEALS_PASSPHRASE, hint_reveals_passphrase
from app.services.backup.restore_audit import record_failed_restore
from app.services.backup.sections import SECTIONS, SECTIONS_BY_KEY, also_restored_by_section


class _ArrivalStampedRoute(PreBodyAuthRoute):
    """Also notes when a request began to arrive, so an authenticator code sent
    with an upload is judged at that moment and not when the upload ends."""

    async def before_body(self, request: Request) -> None:
        request.state.received_at = datetime.now(UTC)


# nginx admits up to 2 GiB on /api/v1/backup/ with request buffering off,
# so every body here is authorised from its headers before it is read
# (app.api.pre_body_auth).
router = APIRouter(route_class=_ArrivalStampedRoute)
logger = structlog.get_logger(__name__)

# Hard ceiling on uploaded backup archives. SpatiumDDI installs are
# single-digit-GB at most (see Phase 1a scope notes); anything past
# 2 GB is almost certainly an accident or a malicious payload.
_MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024


# ── /backup/create-and-download ──────────────────────────────────────


class BackupSectionReach(BaseModel):
    """Tables of one other section that a selective restore also replaces."""

    key: str  #: owning section's key; "" for tables no section claims
    label: str
    tables: list[str]


class BackupSection(BaseModel):
    """One selectable slice of the backup, as offered to the operator."""

    key: str
    label: str
    description: str
    table_count: int
    #: Volatile sections (caches, transient metrics) restore cleanly but are
    #: rarely worth including — flagged so the UI can default them off.
    volatile: bool
    #: False for sections that must always be included; the UI renders those
    #: as fixed rather than as an unticked checkbox.
    selectable: bool
    #: What a selective restore of this section also replaces from the
    #: archive, because those tables hold a foreign key into it (#4333).
    also_restores: list[BackupSectionReach]


class BackupSectionCatalog(BaseModel):
    sections: list[BackupSection]


@router.get("/sections", response_model=BackupSectionCatalog)
async def list_backup_sections(current_user: SuperAdmin) -> BackupSectionCatalog:
    """Catalog of backup sections (issue #117 Phase 2a). Drives
    the upcoming selective-backup + selective-restore checkboxes —
    operators tick which sections to include / apply.
    """
    return BackupSectionCatalog(
        sections=[
            BackupSection(
                key=s.key,
                label=s.label,
                description=s.description,
                table_count=len(s.tables),
                volatile=s.volatile,
                selectable=s.selectable,
                also_restores=[
                    BackupSectionReach(
                        key=k,
                        label=SECTIONS_BY_KEY[k].label if k else "Other tables",
                        tables=tables,
                    )
                    for k, tables in also_restored_by_section(s.key).items()
                ],
            )
            for s in SECTIONS
        ]
    )


@router.post(
    "/create-and-download",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # leaving the route declaring a JSON body it never produces.
    response_class=ZipResponse,
    responses={200: {"description": "Backup archive"}},
)
async def create_and_download_backup(
    db: DB,
    current_user: SuperAdmin,
    passphrase: str = Form(..., min_length=8, max_length=512),
    passphrase_hint: str = Form(default="", max_length=200),
    exclude_secrets: bool = Form(default=False),
    encrypt_archive: bool = Form(default=False),
    stepup_password: str | None = Form(default=None),
    stepup_totp_code: str | None = Form(default=None),
) -> StreamingResponse:
    """Build a backup archive synchronously and stream it as a
    zip download. Operator passphrase is required (min 8 chars) so
    the secret-bearing payload inside ``secrets.enc`` is never
    written in clear.

    ``exclude_secrets`` (Phase 3 diagnostic mode): NULL every
    Fernet-encrypted column inside a transaction whose snapshot
    drives pg_dump, then roll back. The dumped archive contains
    no decryptable credentials — operators can share it with
    support / consultants without leaking integration creds /
    auth-provider secrets / TSIG keys / etc. A login or token typed
    inside an address or header line is masked, the host kept.
    Restoring such an archive yields an install with empty credential
    fields and masked addresses; the operator re-enters them by hand.

    Unless ``exclude_secrets`` is set, the archive carries the install's own
    keys, so it needs the operator step-up: ``stepup_password``, or
    ``stepup_totp_code`` for an account with no local password.
    """
    if hint_reveals_passphrase(passphrase, passphrase_hint):
        raise HTTPException(status_code=422, detail=HINT_REVEALS_PASSPHRASE)
    # #296 Phase H — refuse if a rolling upgrade is in flight. The
    # backup snapshot captures schema + data state; running one mid-
    # upgrade would capture a half-upgraded cluster that would surprise
    # the operator on restore.
    from app.services.upgrades.safety import (  # noqa: PLC0415
        assert_no_upgrade_in_flight,
    )

    await assert_no_upgrade_in_flight(db, operation_hint="backup creation")
    method: str | None = None
    if not exclude_secrets:
        method = await require_operator_stepup(
            db,
            current_user,
            password=stepup_password,
            totp_code=stepup_totp_code,
            action="backup_created",
            resource_type="platform",
            resource_id="backup",
            resource_display="full backup download",
        )
    try:
        archive_bytes, filename = await build_backup_archive(
            db,
            passphrase=passphrase,
            passphrase_hint=passphrase_hint,
            exclude_secrets=exclude_secrets,
            encrypt_archive=encrypt_archive,
        )
    except BackupArchiveError as exc:
        logger.warning("backup_create_failed", error=str(exc))
        raise HTTPException(status_code=500, detail=f"backup failed: {exc}") from exc

    db.add(
        AuditLog(
            action="backup_created",
            resource_type="platform",
            resource_id="backup",
            resource_display=filename,
            user_id=current_user.id,
            user_display_name=current_user.username,
            auth_source=current_user.auth_source,
            result="success",
            new_value={
                "filename": filename,
                "bytes": len(archive_bytes),
                "passphrase_hint": passphrase_hint or None,
                "secrets_excluded": exclude_secrets,
                "archive_encrypted": encrypt_archive,
                **({"stepup_method": method} if method else {}),
            },
        )
    )
    await db.commit()

    def _iter() -> Any:
        # Single-shot iterator — the archive lives in memory at
        # this point, we just hand it off in one chunk so the
        # browser sees Content-Length and can show a real
        # progress bar. Streaming a generator one-byte-at-a-time
        # would defeat that.
        yield archive_bytes

    return StreamingResponse(
        _iter(),
        media_type="application/zip",
        headers={
            "Content-Disposition": content_disposition(filename),
            "Content-Length": str(len(archive_bytes)),
        },
    )


# ── /backup/restore ──────────────────────────────────────────────────


class RewrapOutcomeResponse(BaseModel):
    """Per-restore counters for the cross-install secret rewrap
    pass (issue #117 Phase 2). ``same_install=True`` means the
    archive came from this install — the rewrap was skipped and
    every other counter is zero.
    """

    same_install: bool
    rewrapped_rows: int
    rewrapped_jsonb_fields: int
    skipped_idempotent_rows: int
    failed_rows: int
    columns_visited: int
    # True when the walk stopped early — the counters above then
    # describe a HALF-migrated credential store, not a clean pass
    # (#781). Read this before reading the counters.
    aborted: bool = False
    failures: list[dict[str, Any]] = []


class MigrationOutcomeResponse(BaseModel):
    """Result of the alembic upgrade-on-restore pass (issue #117
    Phase 2). ``state`` is one of:

    * ``up_to_date`` — source + destination on the same head
    * ``upgraded`` — source was on an older head; ``alembic
      upgrade head`` ran and applied ``migrations_applied``
    * ``incompatible_newer`` — source head isn't an ancestor of
      this install's head; the operator must upgrade SpatiumDDI
      before relying on this restored install
    * ``unknown`` — manifest didn't carry a schema_version or
      the local install has multiple alembic heads
    * ``failed`` — alembic upgrade subprocess failed; ``error``
      carries the message
    """

    state: str
    source_head: str | None
    local_head: str | None
    migrations_applied: list[str]
    error: str | None = None


class RestoreOutcomeResponse(BaseModel):
    success: bool
    pre_restore_safety_path: str | None
    duration_ms: int
    manifest: dict[str, Any]
    secrets_payload_keys: list[str]
    note: str
    selective: bool = False
    restored_sections: list[str] | None = None
    # Tables restored because TRUNCATE ... CASCADE would otherwise have
    # emptied them, not because their section was selected (#781).
    cascade_widened_tables: list[str] = []
    migration: MigrationOutcomeResponse | None = None
    rewrap: RewrapOutcomeResponse | None = None
    # Operator-actionable post-restore advisories (issue #127
    # Phase 4d). Currently surfaces the PowerDNS DNSSEC re-sign
    # caveat — the destination agent regenerates LMDB keys on
    # first sync and produces new DS records.
    warnings: list[str] = []
    # Sessions that were live when the restore ended them; None when the
    # restore did not touch the session table, -1 when ending them failed.
    sessions_ended: int | None = None


def _restore_note(outcome: Any) -> str:
    """The operator-facing summary line(s) of a restore outcome."""
    migration = outcome.migration
    rewrap = outcome.rewrap
    # An Exclude-secrets archive cleared every password, so none of the
    # "credentials are usable, sign in again" wording holds for it (#6695).
    excluded = bool(outcome.manifest.get("secrets_excluded"))
    if excluded:
        note = (
            "Restore complete. The archive was made with Exclude secrets and held no "
            "credentials: every local password and API token is cleared, so no local "
            "user can sign in until an account is recovered on the host with "
            "python -m app.core.recover_admin in the api container or pod (Resetting "
            "the admin password in docs/TROUBLESHOOTING.md). Then enter the credentials "
            "of integrations and auth providers again."
        )
    elif rewrap is None or rewrap.same_install:
        note = (
            "Restore complete. Source archive came from this install — " "no key rewrap was needed."
        )
    elif rewrap.failed_rows == 0:
        rewrapped_total = rewrap.rewrapped_rows + rewrap.rewrapped_jsonb_fields
        note = (
            f"Restore complete. Cross-install rewrap re-encrypted "
            f"{rewrapped_total} secret value{'s' if rewrapped_total != 1 else ''} "
            f"with this install's SECRET_KEY. All credentials should be "
            f"usable without manual key copy."
        )
    else:
        rewrapped_total = rewrap.rewrapped_rows + rewrap.rewrapped_jsonb_fields
        note = (
            f"Restore complete. Cross-install rewrap re-encrypted "
            f"{rewrapped_total} secret value{'s' if rewrapped_total != 1 else ''}, "
            f"but {rewrap.failed_rows} row{'s' if rewrap.failed_rows != 1 else ''} "
            f"could not be decrypted with either the source or "
            f"destination key. Those credentials must be re-entered "
            f"manually — see the failures list below."
        )

    # Migration commentary is appended after the rewrap copy so
    # operators see both stages in order on the success screen.
    if migration is not None and migration.state == "upgraded":
        n = len(migration.migrations_applied)
        note += (
            f" Schema upgraded from {migration.source_head!r} to "
            f"{migration.local_head!r} ({n} migration{'s' if n != 1 else ''} "
            f"applied)."
        )
    elif migration is not None and migration.state == "auto_recovered":
        n = len(migration.migrations_applied)
        note += (
            f" Schema-version drift detected ({migration.source_head!r} → "
            f"{migration.local_head!r}) and auto-recovered via "
            f"`alembic stamp head`: the upgrade stopped on an object that "
            f"already exists, and every table and column the local head "
            f"declares was found in the restored schema"
            + (
                f" ({n} migration{'s' if n != 1 else ''} committed before the stop)."
                if n
                else ", so no migrations actually needed to run."
            )
        )
    elif migration is not None and migration.state == "incompatible_newer":
        note += (
            f" WARNING: archive is from a newer release of SpatiumDDI "
            f"(schema head {migration.source_head!r} is not in this "
            f"install's chain). Upgrade SpatiumDDI on this destination, "
            f"then re-run the restore."
        )
    elif migration is not None and migration.state == "failed":
        note += (
            f" WARNING: alembic upgrade failed after the data load — "
            f"run `alembic upgrade head` in the api container before relying "
            f"on this install (the command for each deployment is under "
            f"§2.9 Backup and Restore in docs/features/SYSTEM_ADMIN.md). Reason: {migration.error}"
        )
    elif migration is not None and migration.state == "unknown":
        note += f" Schema-version skew check skipped: {migration.error or 'unknown reason'}."

    if outcome.sessions_ended is not None and outcome.sessions_ended >= 0:
        note += (
            " Every session was ended." if excluded else " Every session was ended; sign in again."
        )

    if outcome.pre_restore_path is None:
        note += (
            " WARNING: pre-restore safety dump was NOT written "
            "(no writable /var/lib/spatiumddi/backups path). If you "
            "need to roll back, the only path is restoring from a "
            "prior backup."
        )
    return note


class RestorePreflightRequest(BaseModel):
    """The operator step-up, checked before an archive is uploaded."""

    stepup_password: str | None = None
    stepup_totp_code: str | None = None


async def _assert_restore_possible_now(db: DB) -> None:
    """The refusals a restore makes whatever archive it is given."""
    # #296 Phase H — restoring a backup mid-upgrade would rip the
    # schema + data state out from under the orchestrator. Refuse.
    from app.services.upgrades.safety import (  # noqa: PLC0415
        assert_no_upgrade_in_flight,
    )

    await assert_no_upgrade_in_flight(db, operation_hint="backup restore")

    # #4678 — not while the booted slot and the serving api are different releases.
    from app.services.upgrades.schema_rollback import (  # noqa: PLC0415
        assert_restore_allowed_for_release,
    )

    assert_restore_allowed_for_release()


@router.post("/restore/preflight", status_code=204)
@token_write(
    "Checks the operator's password or code ahead of a restore upload; it spends the attempt budget and audits a refusal"
)
async def restore_preflight(
    db: DB, current_user: SuperAdmin, body: RestorePreflightRequest | None = None
) -> None:
    """Check the step-up of a restore before its archive is uploaded.

    ``POST /backup/restore`` asks for the same answer again, so this grants
    nothing. It only spares an operator an upload that would be refused.
    """
    await _assert_restore_possible_now(db)
    body = body or RestorePreflightRequest()
    await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="backup_restored",
        resource_type="platform",
        resource_id="backup",
        resource_display="restore from an uploaded archive",
    )


@router.post("/restore", response_model=RestoreOutcomeResponse)
async def restore_backup(
    request: Request,
    db: DB,
    current_user: SuperAdmin,
    archive: UploadFile = File(...),
    passphrase: str = Form(..., min_length=8, max_length=512),
    confirmation_phrase: str = Form(...),
    sections: str = Form(default=""),
    allow_newer_schema: bool = Form(default=False),
    stepup_password: str | None = Form(default=None),
    stepup_totp_code: str | None = Form(default=None),
) -> RestoreOutcomeResponse:
    """Apply a backup archive — hard overwrite OR selective per
    sections. It needs the operator step-up (``stepup_password``, or
    ``stepup_totp_code`` for an account with no local password). The answer
    is a form field, so the server has already received the upload when it
    checks it (the console asks ``/restore/preflight`` first); without it the
    archive is never opened. The operator must type the literal phrase
    ``RESTORE-FROM-BACKUP`` so accidental drag-and-drops don't
    nuke the install. A pre-restore safety dump is taken before
    any destructive change so botched restores have a recovery
    path on the local filesystem.

    When ``sections`` is empty (Phase 1 default) the call is a
    full restore. Pass a comma-separated list of section keys
    (from ``GET /backup/sections``) for a selective restore;
    those sections' tables are TRUNCATEd CASCADE and re-loaded
    from the archive.

    A selective restore necessarily reaches past the sections you
    pick: ``TRUNCATE … CASCADE`` empties every table holding a foreign
    key into a selected one, so those are restored from the archive
    too rather than left empty (#781). ``cascade_widened_tables`` on
    the response lists exactly which, and a warning repeats it.

    ``allow_newer_schema`` overrides the refusal to restore an archive
    whose schema head this build does not know. It exists for the
    A/B-rollback case — an operator who rolled back *because* the new
    build broke would otherwise be told to upgrade into it. The
    override is audited, and the response warns that the api's
    schema-head readiness gate may now fail.
    """
    await _assert_restore_possible_now(db)
    method = await require_operator_stepup(
        db,
        current_user,
        password=stepup_password,
        totp_code=stepup_totp_code,
        action="backup_restored",
        resource_type="platform",
        resource_id="backup",
        resource_display="restore from an uploaded archive",
        totp_at=getattr(request.state, "received_at", None),
    )

    archive_bytes = await archive.read()
    sections_list = [s.strip() for s in sections.split(",") if s.strip()] or None
    # Read now: the restore closes ``db`` and replaces the user row behind it.
    user_id, username = current_user.id, current_user.username
    auth_source = current_user.auth_source
    try:
        if not archive_bytes:
            raise HTTPException(status_code=422, detail="archive is empty")
        if len(archive_bytes) > _MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"archive exceeds {_MAX_UPLOAD_BYTES} bytes",
            )
        outcome = await apply_backup_restore(
            db,
            archive_bytes=archive_bytes,
            passphrase=passphrase,
            confirmation_phrase=confirmation_phrase,
            db_url=str(settings.database_url),
            sections=sections_list,
            allow_newer_schema=allow_newer_schema,
            restorer_ip=get_trusted_client_ip(request),
        )
    except Exception as exc:
        logger.warning(
            "backup_restore_failed",
            error=str(exc),
            error_class=type(exc).__name__,
            archive_bytes=len(archive_bytes),
        )
        await db.rollback()
        await record_failed_restore(
            exc,
            user_id=user_id,
            username=username,
            auth_source=auth_source,
            resource_type="platform",
            resource_id="backup",
            resource_display="uploaded archive",
            source="upload",
            filename=(archive.filename or "")[:255],
            archive_bytes=archive_bytes,
        )
        # Same shape for archive / crypto / restore errors — the
        # message is enough for the operator to know whether to
        # re-export, retype the passphrase, or upgrade the
        # destination install. Surfacing class names would just
        # confuse non-engineers without adding info.
        if isinstance(exc, (BackupArchiveError, BackupCryptoError, BackupRestoreError)):
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        raise

    # The restore replayed the archive's SQL, which means the
    # ``audit_log`` table is now whatever was in the archive — our
    # own commit below survives because it's a NEW row inserted
    # post-replay. We deliberately log the restore *after* the
    # destructive step so the trail of evidence sits in the freshly
    # restored database, not in the wiped one.
    #
    # Re-open the session via a fresh insertion. The current ``db``
    # session was closed inside ``apply_backup_restore``; reach for
    # AsyncSessionLocal here instead.
    from app.db import AsyncSessionLocal  # noqa: PLC0415

    note = _restore_note(outcome)
    async with AsyncSessionLocal() as fresh:
        fresh.add(
            AuditLog(
                action="backup_restored",
                resource_type="platform",
                resource_id="backup",
                resource_display=str(outcome.manifest.get("hostname", "unknown-source")),
                user_id=current_user.id,
                user_display_name=current_user.username,
                auth_source=current_user.auth_source,
                result="success",
                new_value={
                    "stepup_method": method,
                    "manifest": outcome.manifest,
                    "pre_restore_safety_path": outcome.pre_restore_path,
                    "duration_ms": outcome.duration_ms,
                    "note": note,
                    "secrets_payload_keys": outcome.secrets_payload_keys,
                    "migration": (
                        {
                            "state": outcome.migration.state,
                            "source_head": outcome.migration.source_head,
                            "local_head": outcome.migration.local_head,
                            "migrations_applied": outcome.migration.migrations_applied,
                            "error": outcome.migration.error,
                        }
                        if outcome.migration is not None
                        else None
                    ),
                    "rewrap": (
                        {
                            "same_install": outcome.rewrap.same_install,
                            "rewrapped_rows": outcome.rewrap.rewrapped_rows,
                            "rewrapped_jsonb_fields": (outcome.rewrap.rewrapped_jsonb_fields),
                            "skipped_idempotent_rows": (outcome.rewrap.skipped_idempotent_rows),
                            "failed_rows": outcome.rewrap.failed_rows,
                            "columns_visited": outcome.rewrap.columns_visited,
                            "aborted": outcome.rewrap.aborted,
                            "failures": outcome.rewrap.failures,
                        }
                        if outcome.rewrap is not None
                        else None
                    ),
                    "selective": outcome.selective,
                    "restored_sections": outcome.restored_sections,
                    "cascade_widened_tables": outcome.cascade_widened_tables,
                    # Both of these change what the operator got versus
                    # what they asked for, so the trail has to carry them
                    # (#781): the override bypassed a safety refusal, and
                    # the widening restored tables outside the selection.
                    "allow_newer_schema": allow_newer_schema,
                    "warnings": outcome.warnings,
                    "reconciled_backup_targets": outcome.reconciled_backup_targets,
                    "sessions_ended": outcome.sessions_ended,
                    "adopted_appliances": outcome.adopted_appliances,
                    "set_aside_appliances": outcome.set_aside_appliances,
                },
            )
        )
        await fresh.commit()

    migration = outcome.migration
    migration_resp: MigrationOutcomeResponse | None = None
    if migration is not None:
        migration_resp = MigrationOutcomeResponse(
            state=migration.state,
            source_head=migration.source_head,
            local_head=migration.local_head,
            migrations_applied=migration.migrations_applied,
            error=migration.error,
        )

    rewrap = outcome.rewrap
    rewrap_resp: RewrapOutcomeResponse | None = None
    if rewrap is not None:
        rewrap_resp = RewrapOutcomeResponse(
            same_install=rewrap.same_install,
            rewrapped_rows=rewrap.rewrapped_rows,
            rewrapped_jsonb_fields=rewrap.rewrapped_jsonb_fields,
            skipped_idempotent_rows=rewrap.skipped_idempotent_rows,
            failed_rows=rewrap.failed_rows,
            columns_visited=rewrap.columns_visited,
            aborted=rewrap.aborted,
            failures=rewrap.failures,
        )

    return RestoreOutcomeResponse(
        success=True,
        pre_restore_safety_path=outcome.pre_restore_path,
        duration_ms=outcome.duration_ms,
        manifest=outcome.manifest,
        secrets_payload_keys=outcome.secrets_payload_keys,
        note=note,
        selective=outcome.selective,
        restored_sections=outcome.restored_sections,
        cascade_widened_tables=outcome.cascade_widened_tables,
        migration=migration_resp,
        rewrap=rewrap_resp,
        warnings=outcome.warnings,
        sessions_ended=outcome.sessions_ended,
    )


class LastRestoreResponse(RestoreOutcomeResponse):
    performed_at: datetime
    performed_by: str | None = None


@router.get("/restore/last", response_model=LastRestoreResponse | None)
async def last_restore_outcome(db: DB, current_user: SuperAdmin) -> LastRestoreResponse | None:
    """The outcome of the most recent restore, read from its audit row.

    A restore replaces the auth tables, which revokes every session,
    so the browser that applied it is signed out before the
    ``POST /backup/restore`` response (duration, warnings, the
    pre-restore safety dump path) can be shown (#4676). The audit row is
    written after the replay and survives it, so the same outcome is
    fetchable here after signing in again. ``null`` (200) when no restore
    has been recorded, so a never-restored install does not log a failed
    request on every visit to the Backup page (#5149).

    A restore that failed after it took its safety dump counts too, with
    ``success`` false and the reason as ``note``: it can have signed everyone
    out as well (#7476). One refused before that changed nothing and leaves
    the earlier outcome in place.
    """
    from sqlalchemy import and_, or_, select  # noqa: PLC0415

    row = (
        await db.execute(
            select(AuditLog)
            .where(
                or_(
                    and_(AuditLog.action == "backup_restored", AuditLog.result == "success"),
                    and_(
                        AuditLog.action == "backup_restore_failed",
                        AuditLog.new_value["pre_restore_safety_path"].astext.is_not(None),
                    ),
                )
            )
            .order_by(AuditLog.timestamp.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    v: dict[str, Any] = row.new_value or {}
    if row.action == "backup_restore_failed":
        return LastRestoreResponse(
            success=False,
            pre_restore_safety_path=v["pre_restore_safety_path"],
            duration_ms=0,
            manifest={},
            secrets_payload_keys=[],
            note=row.error_detail or "The restore failed.",
            performed_at=row.timestamp,
            performed_by=row.user_display_name,
        )
    return LastRestoreResponse(
        success=True,
        pre_restore_safety_path=v.get("pre_restore_safety_path"),
        duration_ms=v.get("duration_ms") or 0,
        manifest=v.get("manifest") or {},
        secrets_payload_keys=v.get("secrets_payload_keys") or [],
        note=v.get("note") or "Restore complete.",
        selective=bool(v.get("selective")),
        restored_sections=v.get("restored_sections"),
        cascade_widened_tables=v.get("cascade_widened_tables") or [],
        migration=v.get("migration"),
        rewrap=v.get("rewrap"),
        warnings=v.get("warnings") or [],
        sessions_ended=v.get("sessions_ended"),
        performed_at=row.timestamp,
        performed_by=row.user_display_name,
    )


# ── /backup/pre-upgrade-snapshot ─────────────────────────────────────


class PreUpgradeSnapshotEntry(BaseModel):
    """One snapshot archive on disk, with its manifest's ``pre_upgrade`` block."""

    model_config = ConfigDict(extra="allow")

    filename: str
    bytes: int
    from_head: str | None = None
    to_head: str | None = None
    from_version: str | None = None
    to_version: str | None = None
    created_at: str | None = None


class PreUpgradeSnapshotResponse(BaseModel):
    """What the migrate step's last run did, and the snapshot it left."""

    status: dict[str, Any] | None = None
    snapshots: list[PreUpgradeSnapshotEntry] = []


@router.get("/pre-upgrade-snapshot", response_model=PreUpgradeSnapshotResponse)
async def pre_upgrade_snapshot(current_user: SuperAdmin) -> dict[str, Any]:
    """The database snapshot the migrate step took before the last upgrade
    (#5101), and what that step did: ``status`` is the last run's record
    (``ok`` / ``failed`` / ``skipped``, with the reason) and ``snapshots`` the
    archive on disk with its heads and releases. Read-only.
    """
    import asyncio  # noqa: PLC0415

    from app.services.backup.pre_upgrade import read_status  # noqa: PLC0415

    return await asyncio.to_thread(read_status)


class PutBackRequest(BaseModel):
    """The typed confirmation. Both parts are required."""

    confirm_filename: str = Field(
        ..., min_length=1, max_length=255, description="The snapshot's filename, exactly."
    )
    acknowledge_changes_lost: Literal[True] = Field(
        ...,
        description="Must be true: every change made since the snapshot's created_at is lost.",
    )
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


class PutBackResponse(BaseModel):
    snapshot: str
    snapshot_created_at: str | None = None
    from_head: str
    to_head: str
    from_version: str | None = None
    to_version: str | None = None
    duration_ms: int
    warnings: list[str] = []
    #: False when the audit row could not be written into the put-back database.
    audit_recorded: bool = True


@router.post("/pre-upgrade-snapshot/put-back", response_model=PutBackResponse)
@token_write(
    "Replaces the whole database with the pre-upgrade snapshot after a schema rollback; a write by any measure, SuperAdmin only, never for a read token"
)
async def put_back_pre_upgrade_snapshot(
    body: PutBackRequest, request: Request, db: DB, current_user: SuperAdmin
) -> PutBackResponse:
    """Replace the database with the pre-upgrade snapshot (#5101).

    A restore like any other, so it needs the operator step-up
    (``stepup_password`` / ``stepup_totp_code``).

    Only for the state after an acknowledged schema rollback: the database is
    at the snapshot's ``to_head`` and the host has booted the release built
    with its ``from_head``. Anything else is a 409 with a ``code``. The
    snapshot is replayed in one transaction under the restore lock, and no
    migration runs afterwards, so the older release's waiting pods start on
    the finished schema. **Every change made since the snapshot's
    ``created_at`` is lost**; take a backup first to keep the way forward.
    """
    from app.services.backup.pre_upgrade_putback import (  # noqa: PLC0415
        PutBackRefused,
        check_preconditions,
        put_back,
    )

    try:
        plan = await check_preconditions(db, confirm_filename=body.confirm_filename)
    except PutBackRefused as exc:
        logger.warning("pre_upgrade_put_back_refused", code=exc.code, message=exc.message)
        raise HTTPException(status_code=exc.status, detail=exc.detail()) from exc
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="pre_upgrade_put_back",
        resource_type="platform",
        resource_id="backup",
        resource_display=plan.filename,
    )
    try:
        outcome = await put_back(db, plan, restorer_ip=get_trusted_client_ip(request))
    except (BackupArchiveError, BackupCryptoError, BackupRestoreError) as exc:
        logger.warning(
            "pre_upgrade_put_back_failed", error=str(exc), error_class=type(exc).__name__
        )
        raise HTTPException(
            status_code=409, detail={"code": "put_back_failed", "message": str(exc)}
        ) from exc

    # The replay replaced ``audit_log`` with the snapshot's, so the row goes in
    # after the commit, into the database that is now live. The structured line
    # is the record that does not depend on that table.
    summary = {
        "stepup_method": method,
        "snapshot": plan.filename,
        "snapshot_created_at": plan.created_at,
        "from_head": plan.from_head,
        "to_head": plan.to_head,
        "from_version": plan.from_version,
        "to_version": plan.to_version,
        "booted_slot_version": plan.booted_version,
        "duration_ms": outcome.duration_ms,
        "pre_restore_safety_path": outcome.pre_restore_path,
        "warnings": outcome.warnings,
    }
    logger.warning("pre_upgrade_put_back_applied", performed_by=current_user.username, **summary)
    from app.db import AsyncSessionLocal  # noqa: PLC0415

    audit_recorded = True
    try:
        async with AsyncSessionLocal() as fresh:
            fresh.add(
                AuditLog(
                    action="pre_upgrade_put_back",
                    resource_type="platform",
                    resource_id="backup",
                    resource_display=plan.filename,
                    user_id=current_user.id,
                    user_display_name=current_user.username,
                    auth_source=current_user.auth_source,
                    result="success",
                    new_value=summary,
                )
            )
            await fresh.commit()
    except Exception as exc:  # noqa: BLE001 — the put-back is done; the log line stands
        # The api serving this request may be newer than the schema it just
        # wrote, so the insert can fail on a column the older schema lacks.
        audit_recorded = False
        logger.error("pre_upgrade_put_back_audit_failed", error=str(exc))
    return PutBackResponse(
        snapshot=plan.filename,
        snapshot_created_at=plan.created_at,
        from_head=plan.from_head,
        to_head=plan.to_head,
        from_version=plan.from_version,
        to_version=plan.to_version,
        duration_ms=outcome.duration_ms,
        warnings=outcome.warnings,
        audit_recorded=audit_recorded,
    )


# ── /backup/manifest-preview ─────────────────────────────────────────


@router.post("/manifest-preview")
@token_write(
    "Parses manifest.json from an uploaded platform backup, no write and no outbound call; kept write-scoped because it takes a whole archive and is a step of the SuperAdmin-only restore flow"
)
async def preview_archive_manifest(
    request: Request,
    db: DB,
    current_user: SuperAdmin,
    archive: UploadFile = File(...),
) -> dict[str, Any]:
    """Pull just ``manifest.json`` from an uploaded archive without
    applying anything. Lets the restore UI show the operator
    "you're about to restore from <hostname> @ <created_at>" before
    they commit to the typed-confirmation step. ``access_warnings`` names
    any Web UI or SSH source restriction of the archive's that does not
    include the caller's address (#7376).
    """
    archive_bytes = await archive.read()
    if not archive_bytes:
        raise HTTPException(status_code=422, detail="archive is empty")
    if len(archive_bytes) > _MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"archive exceeds {_MAX_UPLOAD_BYTES} bytes",
        )
    from app.services.backup.archive import (  # noqa: PLC0415
        manifest_preview_payload,
    )

    try:
        payload = manifest_preview_payload(archive_bytes)
    except BackupArchiveError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    payload["access_warnings"] = await access_restrictions.preview_warnings(
        archive_bytes, await db.get(PlatformSettings, 1), get_trusted_client_ip(request)
    )
    return payload
