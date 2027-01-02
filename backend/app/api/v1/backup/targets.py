"""Backup-target CRUD + run-now + test endpoints (issue #117).

All gated to superadmin. Audit-logged on every mutation. Mounted
at ``/backup/targets`` by the parent backup router.

The router accepts any kind registered in the
:mod:`app.services.backup.targets` driver registry — the API
layer doesn't have to learn each new kind. Tier 1 (Phase 1):
``local_volume`` / ``s3`` / ``scp`` / ``azure_blob``.
Tier 2 (Phase 2): ``smb`` / ``ftp`` / ``gcs``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from email.utils import format_datetime
from types import SimpleNamespace
from typing import Any, Literal, NoReturn

import structlog
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import attributes

from app.api.deps import DB, SuperAdmin
from app.api.pre_body_auth import PreBodyAuthRoute
from app.api.stepup import STEPUP_REQUIRED_HEADER, require_operator_stepup
from app.core.content_disposition import content_disposition
from app.core.crypto import decrypt_str, encrypt_str
from app.core.demo_mode import forbid_in_demo_mode
from app.core.http_etag import etag_matches, format_etag
from app.core.request_meta import get_trusted_client_ip
from app.core.responses import ZipResponse
from app.core.stored_secret_guard import require_secret_with_destination_change
from app.models.audit import AuditLog
from app.models.backup import BackupTarget
from app.models.settings import PlatformSettings
from app.services.api_token_scopes import token_outbound, token_write
from app.services.backup import access_restrictions, node_local, ownership
from app.services.backup.archive import MAX_ARCHIVE_BYTES
from app.services.backup.crypto import HINT_REVEALS_PASSPHRASE, hint_reveals_passphrase
from app.services.backup.restore_audit import record_failed_restore
from app.services.backup.runner import (
    BackupRunBusyError,
    reap_stale_backup_run,
    run_backup_for_target,
)
from app.services.backup.schedule import (
    InvalidCronExpression,
    compute_next_run,
    validate_cron,
)
from app.services.backup.targets import (
    ARCHIVE_NAME_RE,
    ArchiveNotFoundError,
    ArchiveTooLargeError,
    BackupDestinationError,
    DestinationConfigError,
    InvalidArchiveNameError,
    SecretFieldError,
    UnsupportedOperationError,
    check_config_value_types,
    decrypt_config_secrets,
    encrypt_config_secrets,
    get_destination,
    is_pre_restore_archive,
    list_destination_kinds,
    merge_config_for_update,
    normalize_config_for_create,
    redact_config_secrets,
    safe_filename,
    secret_field_names,
)
from app.services.backup.targets.base import BackupDestination
from app.services.backup.targets.secrets_config import ENC_PREFIX, REDACTED_SENTINEL

# nginx admits up to 2 GiB on /api/v1/backup/ with request buffering off,
# so every body here is authorised from its headers before it is read
# (app.api.pre_body_auth).
router = APIRouter(route_class=PreBodyAuthRoute)
logger = structlog.get_logger(__name__)


def _enforce_download_size(size_bytes: int, *, filename: str) -> None:
    """Refuse a destination download past the archive size cap (#1568).

    The 2 GB ceiling used to apply only to archives uploaded TO the
    api; an archive fetched FROM a destination had no cap, so a
    shared or compromised destination could serve an unbounded
    payload into api memory (and into restore). Callers with a
    listing check the declared size before downloading and the
    actual length after.
    """
    if size_bytes > MAX_ARCHIVE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=(
                f"archive {filename!r} is {size_bytes} bytes, which exceeds the "
                f"{MAX_ARCHIVE_BYTES}-byte cap for destination downloads"
            ),
        )


async def _enforce_declared_size(driver: Any, plain_config: dict[str, Any], filename: str) -> None:
    """Refuse a named archive the destination's listing declares past the cap.

    Runs before the download so an oversized archive is refused without a
    byte of it being read. A listing that fails, or that does not carry the
    name, refuses nothing here: the download then reports the destination
    failure or the miss itself, and every driver's ``download`` stops at
    ``max_bytes`` on its own.
    """
    try:
        archives = await driver.list_archives(config=plain_config)
    except BackupDestinationError:
        return
    for archive in archives:
        if archive.filename == filename:
            _enforce_download_size(archive.size_bytes, filename=filename)
            return


def _too_large(exc: ArchiveTooLargeError) -> HTTPException:
    """413 for an archive a driver stopped reading at the cap."""
    return HTTPException(status_code=413, detail=str(exc))


# Pulled from the driver registry rather than hardcoded so new
# destination drivers are accepted by the API the moment they're
# registered in ``app.services.backup.targets.__init__``.
def _valid_kinds() -> set[str]:
    from app.services.backup.targets.base import DESTINATIONS  # noqa: PLC0415

    return set(DESTINATIONS)


def _resolve_write_only(driver, requested: bool) -> bool:
    """A kind with no listing and no delete is write-only whatever the
    operator asked for (#989 item 2).

    Forcing it is not paternalism: with ``write_only=False`` the row
    would accept a retention policy that can never run, and the nightly
    prune would report success while deleting nothing. Better to make
    the row state true than to let two settings disagree.
    """
    return True if driver.inherently_write_only else requested


def _assert_retention_is_reachable(driver, *, write_only: bool, keep_n, keep_days) -> None:
    """Refuse a retention policy that could never be applied.

    A write-only target skips the prune by design, so accepting
    ``retention_keep_last_n`` alongside it would leave the operator with
    a number on screen that does nothing — the failure mode this whole
    item exists to remove, reintroduced one field over.
    """
    if not write_only:
        return
    if keep_n is None and keep_days is None:
        return
    reason = (
        "this destination kind cannot delete, so retention is the receiver's own policy"
        if driver.inherently_write_only
        else "a write-only target never prunes — retention is the destination's own policy"
    )
    raise HTTPException(
        status_code=422,
        detail=(
            f"retention cannot be set on a write-only target: {reason}. "
            "Clear retention_keep_last_n / retention_keep_days, or turn write_only off."
        ),
    )


def _assert_hint_keeps_passphrase_secret(passphrase: str | None, hint: str | None) -> None:
    """Refuse a hint that gives the passphrase away.

    Checked before anything is stored, because the update path writes
    the payload (hint included) into the append-only audit log — a hint
    accepted once cannot be taken back out of it.
    """
    if hint_reveals_passphrase(passphrase, hint):
        raise HTTPException(status_code=422, detail=HINT_REVEALS_PASSPHRASE)


def _archive_name(filename: str) -> str:
    """Refuse a caller-supplied archive name that is not one of ours (#1243).

    Two checks, and both are needed. ``safe_filename`` refuses anything
    that is not one plain path component — ``..`` above all, which on a
    WebDAV target used to become the parent collection's URL and turn an
    archive delete into a recursive ``DELETE`` one level up. The name
    pattern then restricts download / restore / delete to what the listing
    shows: every driver filters its listing with ``ARCHIVE_NAME_RE``, so a
    name outside it is one this API never offered, and refusing it keeps a
    destination shared with unrelated files out of reach of these routes.

    422 because the name is the caller's mistake; the drivers still run
    ``safe_filename`` themselves, so a caller that bypasses this helper
    fails closed rather than reaching storage.
    """
    try:
        safe_filename(filename)
    except InvalidArchiveNameError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not ARCHIVE_NAME_RE.match(filename):
        raise HTTPException(
            status_code=422,
            detail=(
                f"{filename!r} is not a SpatiumDDI backup archive name "
                "(spatiumddi-backup-*.zip or pre-restore-*.zip)"
            ),
        )
    return filename


# ── Schemas ────────────────────────────────────────────────────────────


class BackupTargetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field("", max_length=500)
    kind: str = Field(..., min_length=1, max_length=40)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    passphrase: str = Field(..., min_length=8, max_length=512)
    passphrase_hint: str = Field("", max_length=200)
    schedule_cron: str | None = Field(default=None, max_length=120)
    retention_keep_last_n: int | None = Field(default=None, ge=1, le=10_000)
    retention_keep_days: int | None = Field(default=None, ge=1, le=10_000)
    write_only: bool = False
    # Encrypt the database dump as well as secrets.enc (#1362). Opt-in: off
    # for a new target, like the rows that pre-date the option.
    encrypt_archive: bool = False
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("kind")
    @classmethod
    def _v_kind(cls, v: str) -> str:
        valid = _valid_kinds()
        if v not in valid:
            raise ValueError(f"kind must be one of {sorted(valid)}")
        return v


_NULLABLE_UPDATE_KEYS = frozenset({"retention_keep_last_n", "retention_keep_days"})


class BackupTargetUpdate(BaseModel):
    """Partial update — only the explicitly-supplied fields are
    overwritten. Passphrase has its own dedicated rotation
    semantics: pass a non-None value to rotate, omit to leave
    untouched. Empty-string passphrase is rejected at the
    validator below.
    """

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    passphrase: str | None = Field(default=None, min_length=8, max_length=512)
    passphrase_hint: str | None = Field(default=None, max_length=200)
    schedule_cron: str | None = Field(default=None, max_length=120)
    retention_keep_last_n: int | None = Field(default=None, ge=1, le=10_000)
    retention_keep_days: int | None = Field(default=None, ge=1, le=10_000)
    write_only: bool | None = None
    encrypt_archive: bool | None = None
    drill_enabled: bool | None = None
    drill_cron: str | None = Field(default=None, max_length=120)
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


# Small edits, which cannot move an archive or a credential and do not ask for
# the step-up: the label, when the target runs, how long it keeps archives, and
# its restore drill. ``_update_needs_stepup`` decides the other fields.
_NO_STEPUP_UPDATE_KEYS = frozenset(
    {
        "name",
        "description",
        "schedule_cron",
        "retention_keep_last_n",
        "retention_keep_days",
        "drill_enabled",
        "drill_cron",
    }
)


class BackupTargetResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    kind: str
    enabled: bool
    config: dict[str, Any]
    passphrase_set: bool  # never expose the encrypted bytes
    passphrase_hint: str
    schedule_cron: str | None
    retention_keep_last_n: int | None
    retention_keep_days: int | None
    write_only: bool
    encrypt_archive: bool = False
    last_run_status: str
    last_run_at: datetime | None
    last_run_filename: str | None
    # The node whose pod wrote ``last_run_filename`` (#1838). For a
    # node-local ``local_volume`` target on a multi-node appliance this is
    # where that archive is. Null when unknown (pre-#1838 run, Compose).
    last_run_node: str | None = None
    last_run_bytes: int | None
    last_run_duration_ms: int | None
    last_run_error: str | None
    next_run_at: datetime | None
    drill_enabled: bool
    drill_cron: str | None
    drill_next_run_at: datetime | None
    drill_last_status: str
    drill_last_at: datetime | None
    created_at: datetime
    modified_at: datetime


def _to_response(t: BackupTarget) -> BackupTargetResponse:
    # Redact any secret fields per the driver's ``config_fields``
    # spec — operators see ``"<set>"`` rather than the encrypted
    # ciphertext (or, worse, the cleartext if a future bug bypasses
    # encryption). The driver registry knows what's secret per kind.
    try:
        driver = get_destination(t.kind)
        safe_config = redact_config_secrets(driver, t.config)
    except DestinationConfigError:
        # Unknown kind (left over from a kind we removed?). Fall
        # back to the raw config; the kind is dead anyway.
        safe_config = t.config
    return BackupTargetResponse(
        id=t.id,
        name=t.name,
        description=t.description,
        kind=t.kind,
        enabled=t.enabled,
        config=safe_config,
        passphrase_set=bool(t.passphrase_encrypted),
        passphrase_hint=t.passphrase_hint,
        schedule_cron=t.schedule_cron,
        retention_keep_last_n=t.retention_keep_last_n,
        retention_keep_days=t.retention_keep_days,
        write_only=t.write_only,
        encrypt_archive=t.encrypt_archive,
        last_run_status=t.last_run_status,
        last_run_at=t.last_run_at,
        last_run_filename=t.last_run_filename,
        last_run_node=t.last_run_node,
        last_run_bytes=t.last_run_bytes,
        last_run_duration_ms=t.last_run_duration_ms,
        last_run_error=t.last_run_error,
        next_run_at=t.next_run_at,
        drill_enabled=t.drill_enabled,
        drill_cron=t.drill_cron,
        drill_next_run_at=t.drill_next_run_at,
        drill_last_status=t.drill_last_status,
        drill_last_at=t.drill_last_at,
        created_at=t.created_at,
        modified_at=t.modified_at,
    )


def _sent_in_the_clear(value: Any) -> bool:
    """A secret value in a request, not the blank or placeholder that keeps the
    stored one."""
    return (
        isinstance(value, str)
        and bool(value)
        and value != REDACTED_SENTINEL
        and not value.startswith(ENC_PREFIX)
    )


def _update_needs_stepup(row: BackupTarget, driver: Any, payload: dict[str, Any]) -> bool:
    """Whether an update asks for the step-up, judged on what it would change
    in the stored row: a new address, path or login, another hint, write-only
    mode or archive encryption, or turning the target on. Turning it off and the small edits do not.
    A field not named here asks.

    A passphrase or secret sent in the clear always asks, the stored one
    included: answering a right guess differently would let a session that has
    not confirmed find it by trying."""
    for key, value in payload.items():
        if key in _NO_STEPUP_UPDATE_KEYS:
            continue
        # On the fields named here, an explicit null means "leave it".
        if key == "enabled":
            if value and not row.enabled:
                return True
        elif key == "write_only":
            if value is not None and _resolve_write_only(driver, value) != row.write_only:
                return True
        elif key == "encrypt_archive":
            if value is not None and value != row.encrypt_archive:
                return True
        elif key == "passphrase_hint":
            if value is not None and value != row.passphrase_hint:
                return True
        elif key == "passphrase":
            if value is not None:
                return True
        elif key == "config":
            if value is None:
                continue
            if any(_sent_in_the_clear(value.get(n)) for n in secret_field_names(driver)):
                return True
            try:
                check_config_value_types(driver, value)
                merged = merge_config_for_update(driver, incoming=value, existing=row.config)
            except DestinationConfigError:
                return True
            if _changed_config_keys(driver, row.config or {}, merged):
                return True
        else:
            return True
    return False


# ── Endpoints ──────────────────────────────────────────────────────────


class BackupTargetKinds(BaseModel):
    """The destination kinds this build supports (s3 / sftp / …).

    Each entry carries ``inherently_write_only`` so the form can render
    the write-only switch as forced-on for a kind that has no listing
    and no delete at all (#989 item 2), rather than letting the operator
    set a retention policy that could never run.
    """

    kinds: list[dict[str, Any]]


@router.get("/kinds", response_model=BackupTargetKinds)
async def list_kinds(current_user: SuperAdmin) -> BackupTargetKinds:
    """Catalog of available destination kinds + their config-field
    descriptors. The frontend reflects on these to render the
    per-kind config form.
    """
    return BackupTargetKinds(kinds=list_destination_kinds())


@router.get("", response_model=list[BackupTargetResponse])
async def list_targets(db: DB, current_user: SuperAdmin) -> list[BackupTargetResponse]:
    rows = (await db.execute(select(BackupTarget).order_by(BackupTarget.name))).scalars().all()
    return [_to_response(r) for r in rows]


@router.get("/{target_id}", response_model=BackupTargetResponse)
async def get_target(
    target_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> BackupTargetResponse:
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    return _to_response(row)


@router.post("", response_model=BackupTargetResponse, status_code=201)
async def create_target(
    body: BackupTargetCreate, db: DB, current_user: SuperAdmin
) -> BackupTargetResponse:
    forbid_in_demo_mode("Backup target creation is disabled")
    # Before the destination is checked or contacted: a new destination is
    # where every later backup, keys included, is sent.
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="create",
        resource_type="backup_target",
        resource_id="?",
        resource_display=body.name,
    )
    if body.retention_keep_last_n is not None and body.retention_keep_days is not None:
        raise HTTPException(
            status_code=422,
            detail=(
                "retention_keep_last_n and retention_keep_days are mutually "
                "exclusive — set exactly one (or neither for no auto-prune)"
            ),
        )
    _assert_hint_keeps_passphrase_secret(body.passphrase, body.passphrase_hint)

    driver = get_destination(body.kind)
    # ``__enc__:`` marks stored ciphertext. A value arriving on create is
    # never that: accepting it would skip the driver's checks (a driver may
    # treat it as an already-validated stored secret) and be stored unwrapped.
    for name in sorted(secret_field_names(driver)):
        value = body.config.get(name)
        # ``<set>`` is what a read shows for a stored secret. On Edit it means
        # "keep the stored one"; on Add nothing is stored, so it would be saved
        # as the secret itself (#3846).
        if value == REDACTED_SENTINEL:
            raise HTTPException(
                status_code=422,
                detail=f"'{name}' must be the secret itself, not the '<set>' placeholder",
            )
        if isinstance(value, str) and value.startswith(ENC_PREFIX):
            raise HTTPException(
                status_code=422,
                detail=f"'{name}' must be the secret itself, not a stored '{ENC_PREFIX}' value",
            )
    try:
        check_config_value_types(driver, body.config)
        # Same auth-mode rules as Edit (#3696): one mode, no unused credential.
        body.config = normalize_config_for_create(driver, body.config)
        driver.validate_config(body.config)
        # Second pass, allowed to resolve DNS (the https_put SSRF guard).
        # Only at create / update / test — never on the scheduled-run
        # path, which must not depend on a resolver.
        await driver.validate_config_network(body.config)
    except DestinationConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    write_only = _resolve_write_only(driver, body.write_only)
    _assert_retention_is_reachable(
        driver,
        write_only=write_only,
        keep_n=body.retention_keep_last_n,
        keep_days=body.retention_keep_days,
    )

    # #989 item 3 — a removable-disk destination is node-local, so
    # derive which node from the fleet rather than asking the operator
    # to type a Kubernetes node name into a generic text box. No-op for
    # every other path and every other kind.
    from app.services.appliance.removable import stamp_node_name  # noqa: PLC0415

    body.config = await stamp_node_name(db, body.config)

    # Encrypt any ``secret=True`` fields before they hit the
    # JSONB column. Driver got plaintext for validation; storage
    # gets ciphertext.
    stored_config = encrypt_config_secrets(driver, body.config)

    next_run = None
    if body.schedule_cron is not None:
        try:
            validate_cron(body.schedule_cron)
            next_run = compute_next_run(body.schedule_cron)
        except InvalidCronExpression as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    row = BackupTarget(
        name=body.name,
        description=body.description,
        kind=body.kind,
        enabled=body.enabled,
        config=stored_config,
        passphrase_encrypted=encrypt_str(body.passphrase),
        passphrase_hint=body.passphrase_hint,
        schedule_cron=body.schedule_cron,
        retention_keep_last_n=body.retention_keep_last_n,
        retention_keep_days=body.retention_keep_days,
        write_only=write_only,
        encrypt_archive=body.encrypt_archive,
        next_run_at=next_run,
    )
    db.add(row)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    db.add(
        AuditLog(
            action="create",
            resource_type="backup_target",
            resource_id=str(row.id),
            resource_display=body.name,
            user_id=current_user.id,
            user_display_name=current_user.username,
            auth_source=current_user.auth_source,
            result="success",
            new_value={
                "kind": body.kind,
                "enabled": body.enabled,
                "schedule_cron": body.schedule_cron,
                "write_only": write_only,
                "encrypt_archive": body.encrypt_archive,
                "stepup_method": method,
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    return _to_response(row)


# Config keys that decide where the stored credentials are sent. Azure Blob
# builds its endpoint from ``account_name`` (#5151), so that counts too.
_DESTINATION_KEYS = ("host", "port", "server", "url", "endpoint_url", "account_name")


def _text(config: dict[str, Any], key: str, default: str) -> str:
    value = config.get(key)
    return (value if isinstance(value, str) and value.strip() else default).strip().lower()


def _transport_level(kind: str, config: dict[str, Any]) -> int:
    """How well the destination protects a credential in transit, higher is
    better. Defaults match the drivers' own (an unset setting reads the same
    here as when a backup runs)."""
    if kind == "ftp":
        if _text(config, "mode", "ftp") not in {"ftps_explicit", "ftps_implicit"}:
            return 0  # plain FTP
        return 2 if _text(config, "verify_tls", "true") != "false" else 1
    if kind in {"https_put", "webdav"}:
        return 1 if _text(config, "verify_tls", "true") != "false" else 0
    if kind == "scp":
        return 0 if _text(config, "host_key_check", "known_hosts") == "insecure_skip" else 1
    return 1


# Settings that decide who the credential is trusted to reach, per kind; one
# edited to a different value counts as a change of destination, as a new
# host does, even when it is not weaker on its face (a replaced known_hosts).
_TRUST_KEYS = {"scp": ("known_hosts",), "git": ("known_hosts", "ca_bundle")}


def _weakened_transport_keys(
    kind: str, stored: dict[str, Any], incoming: dict[str, Any]
) -> list[str]:
    """Transport settings this edit changes in a way that is weaker for the
    stored credential (FTPS to FTP, TLS verification off, host-key checking
    off), or re-points at other trusted keys."""
    merged = {**stored, **incoming}
    if _transport_level(kind, merged) >= _transport_level(kind, stored):
        changed: list[str] = []
    else:
        changed = [
            k
            for k in ("mode", "verify_tls", "host_key_check")
            if k in incoming and str(incoming[k] or "") != str(stored.get(k) or "")
        ]
    for k in _TRUST_KEYS.get(kind, ()):
        if k in incoming and str(incoming[k] or "") != str(stored.get(k) or ""):
            changed.append(k)
    return changed


def _require_secrets_with_new_destination(
    driver: BackupDestination,
    stored: dict[str, Any],
    incoming: dict[str, Any],
    merged: dict[str, Any],
) -> None:
    """422 when an edit moves the destination, or weakens how the credential
    travels to it, but keeps a stored credential.

    The console leaves a stored secret blank on Edit, so an edit of only the
    host would otherwise carry the credential to the new host unasked; the
    same goes for FTPS to plain FTP, TLS verification off, or host-key
    checking off. A stored secret the edit takes away (``merged``, the config
    as it will be stored, no longer holds it), such as an Azure connection
    string left for an account key, is not kept, so it is not asked for.
    """
    secrets = [name for name in secret_field_names(driver) if merged.get(name)]
    weakened = _weakened_transport_keys(driver.kind, stored, incoming)
    keys = (*_DESTINATION_KEYS, *weakened)
    trust_keys = _TRUST_KEYS.get(driver.kind, ())
    supplied: dict[str, Any] = {k: incoming[k] for k in keys if k in incoming}
    for name in secrets:
        if name not in incoming:
            continue
        value = incoming[name]
        if value is None:
            supplied[name] = ""  # an explicit null takes the stored secret away
        elif (
            isinstance(value, str)
            and value
            and value != REDACTED_SENTINEL
            and not value.startswith(ENC_PREFIX)
        ):
            supplied[name] = value
    require_secret_with_destination_change(
        SimpleNamespace(**{k: stored.get(k) for k in keys}),
        supplied,
        destination=keys,
        secrets={name: stored.get(name) for name in secrets},
        transport=[k for k in weakened if k not in trust_keys],
        trust=[k for k in weakened if k in trust_keys],
        trust_nouns={"ca_bundle": "trusted certificates"},
    )


@router.patch("/{target_id}", response_model=BackupTargetResponse)
async def update_target(
    target_id: uuid.UUID,
    body: BackupTargetUpdate,
    db: DB,
    current_user: SuperAdmin,
) -> BackupTargetResponse:
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")

    payload = body.model_dump(exclude_unset=True, exclude={"stepup_password", "stepup_totp_code"})
    driver = get_destination(row.kind)
    method: str | None = None
    if _update_needs_stepup(row, driver, payload):
        method = await require_operator_stepup(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="update",
            resource_type="backup_target",
            resource_id=str(row.id),
            resource_display=row.name,
        )
    # What the row held before this edit, for the audit diff (#3697).
    before = {k: getattr(row, k, None) for k in payload if k not in ("passphrase", "config")}
    # A driver can force ``write_only`` whatever the form sent.
    before.setdefault("write_only", row.write_only)
    before_config = dict(row.config or {})
    before_passphrase = row.passphrase_encrypted

    new_keep_n = payload.get("retention_keep_last_n", row.retention_keep_last_n)
    new_keep_days = payload.get("retention_keep_days", row.retention_keep_days)
    if new_keep_n is not None and new_keep_days is not None:
        raise HTTPException(
            status_code=422,
            detail=(
                "retention_keep_last_n and retention_keep_days are mutually "
                "exclusive — set exactly one (or neither for no auto-prune)"
            ),
        )

    # Either half of the pair can change on its own, so check the pair
    # as it will be stored: a new hint against the stored passphrase is
    # the common case (the form re-sends the hint on every save), and a
    # rotated passphrase must not turn out to be the old hint.
    if "passphrase_hint" in payload or payload.get("passphrase") is not None:
        new_hint = payload.get("passphrase_hint", row.passphrase_hint)
        new_passphrase = payload.get("passphrase")
        if new_passphrase is None:
            try:
                new_passphrase = decrypt_str(row.passphrase_encrypted)
            except ValueError:
                # Unreadable stored passphrase — nothing to compare
                # against, and the runner already reports it as such.
                new_passphrase = None
        _assert_hint_keeps_passphrase_secret(new_passphrase, new_hint)

    # ``exclude_unset`` keeps a key the client explicitly set to null, and
    # ``write_only`` is ``bool | None`` in the update model — so a literal
    # ``{"write_only": null}`` (which the published OpenAPI declares legal,
    # so a generated client will send it) would otherwise reach a NOT NULL
    # column and answer 500, not 422, because the #922 integrity handler
    # deliberately re-raises a NOT NULL violation. An explicit null means
    # "leave it alone", which is what every nullable field on this handler
    # already does. Same class as #700.
    requested_write_only = payload.get("write_only")
    if requested_write_only is None:
        requested_write_only = row.write_only
    new_write_only = _resolve_write_only(driver, requested_write_only)
    _assert_retention_is_reachable(
        driver, write_only=new_write_only, keep_n=new_keep_n, keep_days=new_keep_days
    )
    row.write_only = new_write_only

    # The secret fields this edit takes away (#3289), by name, for the
    # audit row: which credential went is worth recording, its value is not.
    secrets_cleared: list[str] = []
    # ``config`` is NOT NULL: an explicit null leaves it as stored (#3288)
    # rather than reaching the merge, which needs a dict.
    if payload.get("config") is not None:
        # PATCH semantics for secret fields: an operator who only
        # changes the bucket name shouldn't have to retype the
        # secret access key. ``merge_config_for_update`` keeps the
        # existing encrypted value when the incoming payload omits
        # the secret (or sends "" or the redaction sentinel); an explicit
        # null, or a move to the driver's other auth mode, takes it away
        # (#3289). Validation runs on the merged dict so shape checks see
        # all fields.
        try:
            check_config_value_types(driver, payload["config"])
            merged = merge_config_for_update(
                driver, incoming=payload["config"], existing=row.config
            )
        except DestinationConfigError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _require_secrets_with_new_destination(driver, row.config or {}, payload["config"], merged)
        # #989 item 3 — same derivation as create. No-op unless the path
        # moved under the removable root and no node was set by hand.
        from app.services.appliance.removable import stamp_node_name  # noqa: PLC0415

        merged = await stamp_node_name(db, merged)
        try:
            driver.validate_config(merged)
            await driver.validate_config_network(merged)
        except DestinationConfigError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        # Re-encrypt — fields carried over are already wrapped
        # (the helper detects the prefix and skips them); newly
        # supplied secrets get wrapped fresh.
        secrets_cleared = sorted(
            name
            for name in secret_field_names(driver)
            if row.config.get(name) and not merged.get(name)
        )
        # An unconfirmed save writes only what it changes: writing the same
        # settings back would undo a confirmed save made in between.
        if method or _changed_config_keys(driver, row.config or {}, merged):
            row.config = encrypt_config_secrets(driver, merged)
            attributes.flag_modified(row, "config")

    if "schedule_cron" in payload:
        if payload["schedule_cron"] is None or payload["schedule_cron"] == "":
            row.schedule_cron = None
            row.next_run_at = None
        else:
            try:
                validate_cron(payload["schedule_cron"])
                row.next_run_at = compute_next_run(payload["schedule_cron"])
            except InvalidCronExpression as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            row.schedule_cron = payload["schedule_cron"]

    if "drill_cron" in payload:
        if payload["drill_cron"] is None or payload["drill_cron"] == "":
            row.drill_cron = None
            row.drill_next_run_at = None
        else:
            try:
                validate_cron(payload["drill_cron"])
                row.drill_next_run_at = compute_next_run(payload["drill_cron"])
            except InvalidCronExpression as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            row.drill_cron = payload["drill_cron"]

    if payload.get("passphrase") is not None:
        row.passphrase_encrypted = encrypt_str(payload["passphrase"])

    for key in (
        "name",
        "description",
        "enabled",
        "passphrase_hint",
        "retention_keep_last_n",
        "retention_keep_days",
        "drill_enabled",
        "encrypt_archive",
    ):
        if key in payload:
            # An explicit null on a NOT NULL column means "leave it"
            # (#3288), as ``write_only`` above; it must never reach the
            # database. The retention columns are nullable and a null
            # there clears the limit.
            if payload[key] is None and key not in _NULLABLE_UPDATE_KEYS:
                continue
            setattr(row, key, payload[key])

    # Judge the state the edit leaves behind, not the payload (#4450):
    # blanking the cron of an already-enabled drill sends no drill_enabled,
    # and would otherwise store an enabled drill no sweep can ever fire. An
    # edit touching neither field is left alone so a legacy row saves.
    if (
        ("drill_enabled" in payload or "drill_cron" in payload)
        and row.drill_enabled
        and not row.drill_cron
    ):
        raise HTTPException(
            status_code=422,
            detail="drill_enabled requires drill_cron — set a drill schedule first",
        )

    # Audit only what this edit changed (#3697): the console's Save sends
    # the whole form, so a payload key is not evidence of a change. Config
    # secrets are compared by their stored (wrapped) form, and only the key
    # name is recorded, never a value.
    old_value: dict[str, Any] = {}
    new_value: dict[str, Any] = {}
    for k, old in before.items():
        cur = getattr(row, k, None)
        if cur != old:
            old_value[k] = old
            new_value[k] = cur
    config_keys_changed: list[str] = []
    if "config" in payload and row.config is not None:
        config_keys_changed = _changed_config_keys(driver, before_config, row.config)
    passphrase_changed = row.passphrase_encrypted != before_passphrase
    if passphrase_changed:
        try:
            passphrase_changed = decrypt_str(before_passphrase) != decrypt_str(
                row.passphrase_encrypted
            )
        except ValueError:
            pass
    changed_fields = sorted(
        [
            *new_value,
            *(["config"] if config_keys_changed else []),
            *(["passphrase"] if passphrase_changed else []),
        ]
    )
    if changed_fields:
        if config_keys_changed:
            new_value["config_keys_changed"] = config_keys_changed
        if secrets_cleared:
            new_value["config_fields_cleared"] = secrets_cleared
        if method:
            new_value["stepup_method"] = method
        db.add(
            AuditLog(
                action="update",
                resource_type="backup_target",
                resource_id=str(row.id),
                resource_display=row.name,
                user_id=current_user.id,
                user_display_name=current_user.username,
                auth_source=current_user.auth_source,
                result="success",
                changed_fields=changed_fields,
                old_value=old_value or None,
                new_value=new_value,
            )
        )
    await db.commit()
    await db.refresh(row)
    return _to_response(row)


def _changed_config_keys(driver: Any, before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """The config keys that read differently in ``after``. Secrets are compared
    in the clear, so re-wrapping an unchanged one is not a change."""
    secret_names = set(secret_field_names(driver))
    changed: list[str] = []
    for key in sorted(set(before) | set(after)):
        a, b = before.get(key), after.get(key)
        if _reads_as(a) == _reads_as(b):
            continue
        if key in secret_names and a and b:
            try:
                if (
                    decrypt_config_secrets(driver, {key: a})[key]
                    == decrypt_config_secrets(driver, {key: b})[key]
                ):
                    continue
            except SecretFieldError:
                pass
        changed.append(key)
    return changed


def _reads_as(value: Any) -> str | None:
    """A config value as it reads, for the audit diff (#3947): unset is
    None, and a number reads as its text, so ``21`` and ``"21"`` are one
    setting."""
    if value is None or value == "":
        return None
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


@router.delete("/{target_id}", status_code=204)
async def delete_target(target_id: uuid.UUID, db: DB, current_user: SuperAdmin) -> None:
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    db.add(
        AuditLog(
            action="delete",
            resource_type="backup_target",
            resource_id=str(row.id),
            resource_display=row.name,
            user_id=current_user.id,
            user_display_name=current_user.username,
            auth_source=current_user.auth_source,
            result="success",
        )
    )
    await db.delete(row)
    await db.commit()


# ── Run-now / test / archive listing ───────────────────────────────────


class RunNowResponse(BaseModel):
    success: bool
    filename: str | None
    bytes: int | None
    duration_ms: int | None
    deleted: int
    error: str | None
    # Backups at the destination that retention left alone because this
    # destination of this install did not make them (#6578).
    kept_unowned: int = 0
    # The node whose pod wrote the archive (#1838); null off the appliance.
    node_name: str | None = None
    # Set when the archive was written but the retention sweep failed.
    retention_failure_category: str | None = None


@router.post("/{target_id}/run-now", response_model=RunNowResponse)
async def run_target_now(target_id: uuid.UUID, db: DB, current_user: SuperAdmin) -> RunNowResponse:
    """Kick a one-off backup against this target. Synchronous —
    blocks until ``pg_dump`` + driver write + retention prune
    finish. The schedule sweep uses the same code path.
    """
    # #296 Phase H — refuse if a rolling upgrade is in flight (same
    # rationale as create-and-download: mid-upgrade snapshots are
    # internally inconsistent + surprise the operator on restore).
    from app.services.upgrades.safety import (  # noqa: PLC0415
        assert_no_upgrade_in_flight,
    )

    await assert_no_upgrade_in_flight(db, operation_hint="manual backup run")
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    if not row.enabled:
        raise HTTPException(status_code=409, detail="target is disabled — enable it first")
    # A run stranded by a dead process (#1515) is reaped to ``failed``
    # first — otherwise a manual-only target (which the schedule
    # sweep never visits) would 409 here forever.
    await reap_stale_backup_run(
        db,
        target=row,
        actor_display=current_user.username,
        actor_source=current_user.auth_source,
    )
    try:
        result = await run_backup_for_target(
            db,
            target=row,
            triggered_by="manual",
            actor_id=current_user.id,
            actor_display=current_user.username,
            actor_source=current_user.auth_source,
        )
    except BackupRunBusyError as exc:
        # The runner's atomic claim lost to a run already in flight
        # (a double-click, or the schedule sweep) (#1571). 409, not a
        # second concurrent run.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return RunNowResponse(**result)


@router.post("/{target_id}/test")
async def test_target(target_id: uuid.UUID, db: DB, current_user: SuperAdmin) -> dict[str, Any]:
    """Connectivity probe — write a tiny file at the destination, verify
    it, and remove it. Doesn't touch the DB or build a real archive.

    **The probe object is not always removed, and the result says so.**
    A write-only S3 key has no ``DeleteObject`` grant and ``https_put``
    has no delete verb at all; in both cases the probe still passes and
    reports ``probe_retained: true``, naming the object left behind —
    failing there is what trains operators to widen a deliberately narrow
    credential. On a single-object (presigned) ``https_put`` URL the
    probe is refused outright rather than run, because writing it would
    overwrite the stored archive.
    """
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    driver = get_destination(row.kind)
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        outcome = await driver.test_connection(config=plain_config)
    except SecretFieldError as exc:
        outcome = {"ok": False, "error": str(exc)}
    except BackupDestinationError as exc:
        outcome = {"ok": False, "error": str(exc)}
    # #1838 — on a multi-node appliance a local volume is per node. Only
    # the api can say so: the driver has no database to count nodes with.
    if outcome.get("ok"):
        cluster = node_local.multi_node_warning(row, await node_local.control_plane_size(db))
        if cluster:
            outcome["warning"] = " ".join(w for w in (outcome.get("warning"), cluster) if w)
    return outcome


class ArchiveListingResponse(BaseModel):
    filename: str
    size_bytes: int
    created_at: datetime
    # The node whose disk holds the archive (node-local ``local_volume``
    # on the appliance, #1838); null for network destinations.
    node_name: str | None = None
    # False for an archive retention never deletes: this destination of
    # this install did not make it (#6578).
    retention_owned: bool = True
    # A backup with no owner tag at all, which the admin may delete through
    # ``.../archives/delete-unmarked`` (#6578).
    unmarked: bool = False


async def _archive_miss(db: DB, row: BackupTarget, filename: str, exc: Exception) -> HTTPException:
    """502 for an archive the destination does not have (#1838).

    On a multi-node appliance a ``local_volume`` archive is on the disk of
    the node that wrote it, so the detail names the node that answered and,
    when the run row recorded it, the node that holds the file.
    """
    hint = ""
    if isinstance(exc, ArchiveNotFoundError):
        hint = node_local.miss_hint(row, filename, await node_local.control_plane_size(db))
    return HTTPException(status_code=502, detail=str(exc) + hint)


async def _set_listing_note(
    db: DB, response: Response, row: BackupTarget, filenames: list[str]
) -> None:
    """``X-Archive-Listing-Note``: whose disk a node-local listing is (#1838)."""
    if not node_local.applies(row):
        return
    note = node_local.listing_note(row, filenames, await node_local.control_plane_size(db))
    if note:
        response.headers["X-Archive-Listing-Note"] = note


@router.get("/{target_id}/archives", response_model=list[ArchiveListingResponse])
@token_outbound
async def list_target_archives(
    target_id: uuid.UUID, db: DB, current_user: SuperAdmin, response: Response
) -> list[ArchiveListingResponse]:
    """List archives stored at this target, newest-first.

    409 for a kind that cannot list at all (``inherently_write_only``, #5435).
    """
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    driver = get_destination(row.kind)
    # #5435 — a kind with no listing verb returns ``[]`` from the driver on
    # purpose (retention must not fail), but as the answer to this route that
    # reads as "the destination holds nothing". Say it cannot list instead.
    if driver.inherently_write_only:
        raise HTTPException(
            status_code=409,
            detail=(
                f"SpatiumDDI cannot list the archives at a {row.kind} destination: "
                "the receiver has no listing verb, so an empty list would not mean it "
                "holds none. Check the receiver itself. The destination row names "
                "the archive its last run wrote only when that run succeeded; a "
                "failed run clears it."
            ),
        )
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        archives = await driver.list_archives(config=plain_config)
    except SecretFieldError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except UnsupportedOperationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except BackupDestinationError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    # #1838 — a node-local listing is one node's view, and says so rather
    # than reading as the complete list. When the last successful run's
    # archive is not in it, it is on another node, not missing.
    await _set_listing_note(db, response, row, [a.filename for a in archives])
    identity = await ownership.database_identity(db)
    mine = ownership.tag_for_target(row.id, identity)
    my_dumps = ownership.tag_for_safety_dumps(identity)
    return [
        ArchiveListingResponse(
            filename=a.filename,
            size_bytes=a.size_bytes,
            created_at=a.created_at,
            node_name=a.node_name,
            retention_owned=ownership.is_own(
                a.filename, my_dumps if is_pre_restore_archive(a.filename) else mine
            ),
            unmarked=ownership.is_unmarked_backup(a.filename),
        )
        for a in archives
    ]


class ArchiveDownloadRequest(BaseModel):
    """The operator step-up of an archive download."""

    stepup_password: str | None = None
    stepup_totp_code: str | None = None


async def _confirm_download(
    db: DB,
    user: Any,
    row: BackupTarget,
    body: ArchiveDownloadRequest | None,
    *,
    filename: str,
) -> str:
    """The step-up in front of every read of a stored archive's bytes."""
    body = body or ArchiveDownloadRequest()
    return await require_operator_stepup(
        db,
        user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="backup_archive_downloaded",
        resource_type="backup_target",
        resource_id=str(row.id),
        resource_display=f"{row.name}: {filename}",
    )


async def _audit_download(
    db: DB, user: Any, row: BackupTarget, *, filename: str, method: str
) -> None:
    db.add(
        AuditLog(
            action="backup_archive_downloaded",
            resource_type="backup_target",
            resource_id=str(row.id),
            resource_display=row.name,
            user_id=user.id,
            user_display_name=user.username,
            auth_source=user.auth_source,
            result="success",
            new_value={"filename": filename, "stepup_method": method},
        )
    )
    await db.commit()


async def _refuse_get_download(
    db: DB, user: Any, target_id: uuid.UUID, *, filename: str
) -> NoReturn:
    """A GET carries no body, so it cannot carry the step-up: refuse it the
    way an omitted step-up is refused, and say which method to use."""
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    try:
        await _confirm_download(db, user, row, None, filename=filename)
    except HTTPException as exc:
        if (exc.headers or {}).get(STEPUP_REQUIRED_HEADER):
            exc.detail = f"{exc.detail} Send it in the body of a POST to this same address."
        raise
    raise RuntimeError("a step-up with no answer was accepted")  # pragma: no cover


@router.get("/{target_id}/archives/latest/download", status_code=403, response_model=None)
@token_outbound
async def download_latest_target_archive_unconfirmed(
    target_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> None:
    """Refused: downloading an archive needs the operator step-up, so use
    ``POST`` on this path."""
    await _refuse_get_download(db, current_user, target_id, filename="latest")


@router.post(
    "/{target_id}/archives/latest/download",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # leaving the route declaring a JSON body it never produces.
    response_class=ZipResponse,
    responses={200: {"description": "Backup archive"}},
)
@token_write("Hands out a whole stored archive; SuperAdmin only, behind the operator step-up")
async def download_latest_target_archive(
    target_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
    request: Request,
    body: ArchiveDownloadRequest | None = None,
):
    """One-shot 'give me the newest archive at this target'
    download (issue #117 Phase 3): the newest one this destination made,
    or the newest of the place when it has made none (#6578). Resolves to the same code path
    as the explicit-filename download below — we just look up the
    newest entry from ``driver.list_archives`` first. Returns 404
    when the target has no archives yet.

    This is the pull-mode entry point (#989 item 4): an external backup
    tool (Veeam, Bacula, a cron ``curl``) fetches from here with an API
    token owned by a superadmin, sending that account's step-up
    (``stepup_password`` / ``stepup_totp_code``) in the POST body. The token
    must be unrestricted (no scopes): this is a write method to the scope
    gate and no write scope covers ``/backup`` (#3302). ``allowed_paths``
    cannot narrow it; that column is reserved.

    It is conditional. Archive filenames are timestamped and the bytes
    under a given name never change, so the filename *is* a strong
    validator — ``ETag`` plus ``If-None-Match`` turns a poller's second
    run into a 304 instead of a re-download of a multi-GB archive. The
    ETag is computed from the listing, so an unchanged archive costs one
    list call and no transfer at all.
    """
    from fastapi.responses import StreamingResponse  # noqa: PLC0415

    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    method = await _confirm_download(db, current_user, row, body, filename="latest")
    if row.write_only:
        raise HTTPException(
            status_code=409,
            detail=(
                "this target is write-only, so SpatiumDDI cannot read archives back "
                "from it — pull mode needs a destination it can list and download. "
                "Point the puller at a readable target (a local_volume staging "
                "target is the usual answer), or fetch from the destination directly."
            ),
        )
    driver = get_destination(row.kind)
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        archives = await driver.list_archives(config=plain_config)
    except SecretFieldError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except BackupDestinationError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    if not archives:
        raise HTTPException(status_code=404, detail=f"no archives at target {row.name!r}")
    # "Latest" is the newest this destination made, so a neighbour sharing
    # the place is not served in its stead (#6578). And "latest" means the newest real BACKUP (#1574): a pre-restore
    # safety dump shares this listing on the recommended local-volume
    # path, is newest by mtime right after a restore, and is encrypted
    # with the public constant passphrase rather than this target's —
    # serving it here hands the puller an archive their passphrase
    # cannot open. Safety dumps stay listed and downloadable by name.
    newest = ownership.newest_backup(archives, await ownership.target_tag(db, row.id))
    if newest is None:
        raise HTTPException(status_code=404, detail=f"no archives at target {row.name!r}")
    # ``format_etag`` / ``etag_matches`` from app.core.http_etag rather
    # than a local pair: that module already handles ``*``, comma lists,
    # the ``W/`` prefix and the legacy unquoted spelling, and it mints a
    # WEAK tag — #862's lesson, that nginx's gzip filter strips a strong
    # validator, so a hand-rolled strong ETag silently stops conditioning
    # anything the moment a client sends ``Accept-Encoding: gzip``.
    etag = format_etag(newest.filename)
    if etag_matches(request.headers.get("if-none-match"), newest.filename):
        # 304 must carry the validators and no body (RFC 9110 §15.4.5).
        return Response(
            status_code=304,
            headers={
                "ETag": etag,
                "Last-Modified": format_datetime(newest.created_at, usegmt=True),
                "Cache-Control": "private, no-cache",
            },
        )
    _enforce_download_size(newest.size_bytes, filename=newest.filename)
    try:
        archive_bytes = await driver.download(
            config=plain_config, filename=newest.filename, max_bytes=MAX_ARCHIVE_BYTES
        )
    except ArchiveTooLargeError as exc:
        raise _too_large(exc) from exc
    except BackupDestinationError as exc:
        raise await _archive_miss(db, row, newest.filename, exc) from exc
    _enforce_download_size(len(archive_bytes), filename=newest.filename)
    await _audit_download(db, current_user, row, filename=newest.filename, method=method)

    def _iter():
        yield archive_bytes

    return StreamingResponse(
        _iter(),
        media_type="application/zip",
        headers={
            "Content-Disposition": content_disposition(newest.filename),
            "Content-Length": str(len(archive_bytes)),
            "ETag": etag,
            "Last-Modified": format_datetime(newest.created_at, usegmt=True),
            # Only secrets.enc inside the archive is encrypted; the
            # database dump is not. No shared cache should hold it.
            "Cache-Control": "private, no-cache",
        },
    )


@router.get("/{target_id}/archives/{filename}/download", status_code=403, response_model=None)
@token_outbound
async def download_target_archive_unconfirmed(
    target_id: uuid.UUID, filename: str, db: DB, current_user: SuperAdmin
) -> None:
    """Refused: downloading an archive needs the operator step-up, so use
    ``POST`` on this path."""
    await _refuse_get_download(db, current_user, target_id, filename=_archive_name(filename))


@router.post(
    "/{target_id}/archives/{filename}/download",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # leaving the route declaring a JSON body it never produces.
    response_class=ZipResponse,
    responses={200: {"description": "Backup archive"}},
)
@token_write("Hands out a whole stored archive; SuperAdmin only, behind the operator step-up")
async def download_target_archive(
    target_id: uuid.UUID,
    filename: str,
    db: DB,
    current_user: SuperAdmin,
    request: Request,
    body: ArchiveDownloadRequest | None = None,
):
    """Stream a stored archive back to the operator's browser as a
    zip download. Works the same way for every destination kind —
    the driver's ``download(filename)`` method does the heavy
    lifting; we wrap the bytes in a ``StreamingResponse`` with
    ``Content-Disposition: attachment``. For large archives this
    fetches into memory before streaming; downloads past the
    archive size cap are refused (#1568).
    """
    from fastapi.responses import StreamingResponse  # noqa: PLC0415

    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    driver = get_destination(row.kind)
    safe_name = _archive_name(filename)
    method = await _confirm_download(db, current_user, row, body, filename=safe_name)
    etag = format_etag(safe_name)
    # **The conditional check has to come AFTER the archive is resolved.**
    #
    # The ETag here is derived from the client's own path parameter, so a
    # 304 returned before the lookup asserts "unchanged and present" about
    # something nobody has looked for. A pull-mode poller that cached an
    # archive which retention has since removed would then be told 304
    # forever and never notice its copy is the only one left; and
    # ``If-None-Match: *`` would answer 304 for a name that never existed,
    # which RFC 9110 §13.2.1 forbids — a precondition is only evaluated
    # when the unconditional response would be 2xx. The sibling ``latest``
    # route gets this right by construction, because its validator comes
    # out of a real listing.
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        await _enforce_declared_size(driver, plain_config, safe_name)
        archive_bytes = await driver.download(
            config=plain_config, filename=safe_name, max_bytes=MAX_ARCHIVE_BYTES
        )
    except SecretFieldError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ArchiveTooLargeError as exc:
        raise _too_large(exc) from exc
    except UnsupportedOperationError as exc:
        # A write-only kind cannot read an archive back. 409 rather than
        # the generic 502 below, so the reason is legible instead of
        # looking like the destination is down.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except BackupDestinationError as exc:
        raise await _archive_miss(db, row, safe_name, exc) from exc
    _enforce_download_size(len(archive_bytes), filename=safe_name)

    # The archive exists and is readable — only now is a precondition
    # meaningful.
    if etag_matches(request.headers.get("if-none-match"), safe_name):
        return Response(
            status_code=304,
            headers={"ETag": etag, "Cache-Control": "private, no-cache"},
        )
    await _audit_download(db, current_user, row, filename=safe_name, method=method)

    def _iter():
        yield archive_bytes

    return StreamingResponse(
        _iter(),
        media_type="application/zip",
        headers={
            "Content-Disposition": content_disposition(safe_name),
            "Content-Length": str(len(archive_bytes)),
            "ETag": etag,
            "Cache-Control": "private, no-cache",
        },
    )


class ArchiveManifestPreviewResponse(BaseModel):
    """What ``manifest_preview_payload`` returns, as a published schema.

    Typed so the route does not join the untyped-routes baseline (#917).
    Field for field the body of ``POST /backup/manifest-preview``.
    """

    manifest: dict[str, Any]
    archive_bytes: int
    format_recognised: bool
    dump_format: str | None = None
    selective_restore_supported: bool
    restorable: bool
    restore_refusal: str | None = None
    secrets_excluded: bool = False
    access_warnings: list[str] = []


@router.get(
    "/{target_id}/archives/{filename}/manifest-preview",
    response_model=ArchiveManifestPreviewResponse,
)
@token_outbound
async def preview_target_archive_manifest(
    target_id: uuid.UUID,
    filename: str,
    request: Request,
    db: DB,
    current_user: SuperAdmin,
) -> dict[str, Any]:
    """The manifest preview (``POST /backup/manifest-preview``) for an
    archive already stored at this destination (#2222).

    The destination's Restore-from-archive modal lists archives without
    their manifest, so it could not tell a plain-SQL archive (which a
    selective restore refuses) from a custom-format one until the restore
    was refused. The modal calls this once, for the archive the operator
    picked, so the whole listing never has to be downloaded. A zip's
    central directory is at the end, so the archive is fetched under the
    same size cap as a download; nothing is inflated and nothing applied.
    """
    from app.services.backup.archive import (  # noqa: PLC0415
        BackupArchiveError,
        manifest_preview_payload,
    )

    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    driver = get_destination(row.kind)
    safe_name = _archive_name(filename)
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        await _enforce_declared_size(driver, plain_config, safe_name)
        archive_bytes = await driver.download(
            config=plain_config, filename=safe_name, max_bytes=MAX_ARCHIVE_BYTES
        )
    except SecretFieldError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ArchiveTooLargeError as exc:
        raise _too_large(exc) from exc
    except UnsupportedOperationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except BackupDestinationError as exc:
        raise await _archive_miss(db, row, safe_name, exc) from exc
    _enforce_download_size(len(archive_bytes), filename=safe_name)
    try:
        payload = manifest_preview_payload(archive_bytes)
    except BackupArchiveError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    payload["access_warnings"] = await access_restrictions.preview_warnings(
        archive_bytes, await db.get(PlatformSettings, 1), get_trusted_client_ip(request)
    )
    return payload


class RestoreFromArchiveBody(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    passphrase: str = Field(..., min_length=8, max_length=512)
    confirmation_phrase: str
    #: Optional list of section keys (from ``GET /backup/sections``)
    #: for selective restore. Empty / None → full hard-overwrite
    #: restore (Phase 1 behaviour).
    sections: list[str] | None = None
    stepup_password: str | None = None
    stepup_totp_code: str | None = None
    #: Override the refusal to restore an archive whose schema head this
    #: build doesn't know. Exists for the A/B-rollback case, where the
    #: operator rolled back *because* the newer build broke and would
    #: otherwise be told to upgrade into it (#781). Audited; the response
    #: warns that the schema-head readiness gate may then fail.
    allow_newer_schema: bool = False


@router.post("/{target_id}/archives/restore")
async def restore_from_archive(
    target_id: uuid.UUID,
    body: RestoreFromArchiveBody,
    request: Request,
    db: DB,
    current_user: SuperAdmin,
) -> dict[str, Any]:
    """Pull ``filename`` from the destination, decrypt + replay
    via the same code path as ``POST /backup/restore`` (Phase 1a).
    Operator types the passphrase even though the target stores
    one — symmetric with the upload-based restore. It needs the
    operator step-up (``stepup_password`` / ``stepup_totp_code``), checked
    before anything is fetched from the destination.
    """
    _archive_name(body.filename)
    # #4678 — same refusal as POST /backup/restore.
    from app.services.upgrades.schema_rollback import (  # noqa: PLC0415
        assert_restore_allowed_for_release,
    )

    assert_restore_allowed_for_release()
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="backup_restored",
        resource_type="backup_target",
        resource_id=str(row.id),
        resource_display=f"{row.name}: {body.filename}",
    )
    driver = get_destination(row.kind)
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        await _enforce_declared_size(driver, plain_config, body.filename)
        archive_bytes = await driver.download(
            config=plain_config, filename=body.filename, max_bytes=MAX_ARCHIVE_BYTES
        )
    except SecretFieldError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ArchiveTooLargeError as exc:
        raise _too_large(exc) from exc
    except BackupDestinationError as exc:
        raise await _archive_miss(db, row, body.filename, exc) from exc

    # Reuse the Phase 1a restore path so the safety dump +
    # passphrase verify + psql replay + post-replay audit row all
    # behave the same as the upload-based restore.
    from app.config import settings  # noqa: PLC0415
    from app.services.backup import (  # noqa: PLC0415
        BackupArchiveError,
        BackupCryptoError,
        BackupRestoreError,
        apply_backup_restore,
    )

    # Read now: the restore closes ``db`` and replaces the row behind it.
    target_id_str, target_name = str(row.id), row.name
    user_id, username = current_user.id, current_user.username
    auth_source = current_user.auth_source
    try:
        if not archive_bytes:
            raise HTTPException(
                status_code=502,
                detail=f"archive {body.filename!r} fetched empty from destination",
            )
        _enforce_download_size(len(archive_bytes), filename=body.filename)
        outcome = await apply_backup_restore(
            db,
            archive_bytes=archive_bytes,
            passphrase=body.passphrase,
            confirmation_phrase=body.confirmation_phrase,
            db_url=str(settings.database_url),
            sections=body.sections or None,
            allow_newer_schema=body.allow_newer_schema,
            restorer_ip=get_trusted_client_ip(request),
        )
    except Exception as exc:
        await db.rollback()
        await record_failed_restore(
            exc,
            user_id=user_id,
            username=username,
            auth_source=auth_source,
            resource_type="backup_target",
            resource_id=target_id_str,
            resource_display=target_name,
            source="destination",
            filename=body.filename,
            archive_bytes=archive_bytes,
        )
        if isinstance(exc, (BackupArchiveError, BackupCryptoError, BackupRestoreError)):
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        raise

    # Post-replay audit on a fresh session — the current ``db``
    # session was closed inside ``apply_backup_restore`` (engine
    # disposed). Same shape the Phase 1a upload-restore endpoint
    # uses.
    from app.api.v1.backup.router import _restore_note  # noqa: PLC0415
    from app.db import AsyncSessionLocal  # noqa: PLC0415

    note = _restore_note(outcome)
    async with AsyncSessionLocal() as fresh:
        fresh.add(
            AuditLog(
                action="backup_restored",
                resource_type="backup_target",
                resource_id=str(row.id),
                resource_display=row.name,
                user_id=current_user.id,
                user_display_name=current_user.username,
                auth_source=current_user.auth_source,
                result="success",
                new_value={
                    "source": "destination",
                    "stepup_method": method,
                    "target_kind": row.kind,
                    "filename": body.filename,
                    "manifest": outcome.manifest,
                    "duration_ms": outcome.duration_ms,
                    # GET /backup/restore/last reads these back (#4676).
                    "note": note,
                    "secrets_payload_keys": outcome.secrets_payload_keys,
                    "selective": outcome.selective,
                    "restored_sections": outcome.restored_sections,
                    "pre_restore_safety_path": outcome.pre_restore_path,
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
                    # Both change what the operator got versus what they
                    # asked for, so the trail has to carry them — and this
                    # endpoint has to match POST /backup/restore or a
                    # destination-based restore is the less auditable of
                    # two paths doing the same thing (#781).
                    "cascade_widened_tables": outcome.cascade_widened_tables,
                    "allow_newer_schema": body.allow_newer_schema,
                    "warnings": outcome.warnings,
                    "reconciled_backup_targets": outcome.reconciled_backup_targets,
                    "sessions_ended": outcome.sessions_ended,
                    "adopted_appliances": outcome.adopted_appliances,
                    "set_aside_appliances": outcome.set_aside_appliances,
                },
            )
        )
        await fresh.commit()

    return {
        "success": True,
        "filename": body.filename,
        "duration_ms": outcome.duration_ms,
        "manifest": outcome.manifest,
        "pre_restore_safety_path": outcome.pre_restore_path,
        "selective": outcome.selective,
        "restored_sections": outcome.restored_sections,
        "cascade_widened_tables": outcome.cascade_widened_tables,
        "sessions_ended": outcome.sessions_ended,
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
                "rewrapped_jsonb_fields": outcome.rewrap.rewrapped_jsonb_fields,
                "skipped_idempotent_rows": outcome.rewrap.skipped_idempotent_rows,
                "failed_rows": outcome.rewrap.failed_rows,
                "columns_visited": outcome.rewrap.columns_visited,
                "aborted": outcome.rewrap.aborted,
                "failures": outcome.rewrap.failures,
            }
            if outcome.rewrap is not None
            else None
        ),
        # This response omitted ``warnings`` entirely, so a
        # destination-based restore never surfaced the DNSSEC
        # registrar-republish advisory. Pre-existing, but it matters more
        # now: the cascade-widening, half-migrated-rewrap and
        # schema-override notices all ride this channel (#781).
        "warnings": outcome.warnings,
    }


_WRITE_ONLY_DELETE_REFUSAL = (
    "this target is write-only: archives cannot be deleted through "
    "SpatiumDDI. Retention is the destination's own policy — a bucket "
    "lifecycle rule, an Object Lock retention period, or the receiver's "
    "cleanup task. Remove it at the destination if you really need to."
)

#: How many names one clean-up request may carry. Each delete is a round trip
#: to the destination (a clone and a push, for git), so the page sends more
#: than this in several requests.
_MAX_CLEANUP_NAMES = 100


class DeleteUnmarkedRequest(BaseModel):
    # The names the admin was shown. Not "all of them": a file that appeared
    # since is not deleted.
    filenames: list[str] = Field(..., min_length=1, max_length=_MAX_CLEANUP_NAMES)


class DeleteUnmarkedResult(BaseModel):
    filename: str
    outcome: Literal["deleted", "not_found", "refused", "failed"]
    detail: str | None = None


class DeleteUnmarkedResponse(BaseModel):
    results: list[DeleteUnmarkedResult]


def _cleanup_refusal(filename: str) -> str | None:
    """Why ``filename`` is not one the clean-up may delete, or None."""
    try:
        _archive_name(filename)
    except HTTPException as exc:
        return str(exc.detail)
    if is_pre_restore_archive(filename):
        return "a pre-restore safety dump, not a backup"
    if ownership.tag_of(filename) is not None:
        return "marked as made by a destination; only unmarked backups are cleaned up here"
    return None


@router.post("/{target_id}/archives/delete-unmarked", response_model=DeleteUnmarkedResponse)
@token_write("deletes backup archives at the destination")
async def delete_unmarked_archives(
    target_id: uuid.UUID,
    body: DeleteUnmarkedRequest,
    db: DB,
    current_user: SuperAdmin,
) -> DeleteUnmarkedResponse:
    """Delete the named backups that carry no owner tag (#6578).

    Retention leaves them alone because it cannot tell whose they are: they
    may be another destination's or another install's in the same place, so
    the caller names each one. Refused while this destination has no backup
    of its own there, which could leave none at all. One failure does not
    stop the rest, and repeating the request is harmless.
    """
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    if row.write_only:
        raise HTTPException(status_code=409, detail=_WRITE_ONLY_DELETE_REFUSAL)
    driver = get_destination(row.kind)
    mine = await ownership.target_tag(db, row.id)
    if mine is None:
        raise HTTPException(status_code=409, detail=ownership.IDENTITY_UNREADABLE)
    row_id, row_name, config = row.id, row.name, row.config
    user_id, username = current_user.id, current_user.username
    auth_source = current_user.auth_source
    # The destination may be slow: hold no transaction across it. Each delete
    # is recorded and committed on its own.
    await db.commit()
    try:
        plain_config = decrypt_config_secrets(driver, config)
        listing = {a.filename for a in await driver.list_archives(config=plain_config)}
    except (SecretFieldError, UnsupportedOperationError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except BackupDestinationError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    if not any(ownership.is_own(n, mine) and not is_pre_restore_archive(n) for n in listing):
        raise HTTPException(
            status_code=409,
            detail=(
                "this destination has no backup of its own here yet, so these may be "
                "the only ones there are. Run a backup first."
            ),
        )

    results: list[DeleteUnmarkedResult] = []
    for filename in dict.fromkeys(body.filenames):
        refusal = _cleanup_refusal(filename)
        if refusal is not None:
            results.append(
                DeleteUnmarkedResult(filename=filename, outcome="refused", detail=refusal)
            )
            continue
        if filename not in listing:
            results.append(DeleteUnmarkedResult(filename=filename, outcome="not_found"))
            continue
        error: str | None = None
        try:
            await driver.delete(config=plain_config, filename=filename)
        except BackupDestinationError as exc:
            error = str(exc)
        except Exception as exc:  # noqa: BLE001 — one file must not stop the rest
            logger.warning("backup_cleanup_delete_failed", filename=filename, error=str(exc))
            error = f"unexpected error: {exc}"
        results.append(
            DeleteUnmarkedResult(
                filename=filename, outcome="failed" if error else "deleted", detail=error
            )
        )
        db.add(
            AuditLog(
                action="backup_archive_deleted",
                resource_type="backup_target",
                resource_id=str(row_id),
                resource_display=row_name,
                user_id=user_id,
                user_display_name=username,
                auth_source=auth_source,
                result="failure" if error else "success",
                new_value={"filename": filename, "reason": "unmarked_cleanup"},
                # Not ``new_value``: that is forwarded, and a driver's error
                # text can name the destination (#1617).
                error_detail=error,
            )
        )
        await db.commit()
    return DeleteUnmarkedResponse(results=results)


@router.delete("/{target_id}/archives/{filename}", status_code=204)
async def delete_target_archive(
    target_id: uuid.UUID,
    filename: str,
    db: DB,
    current_user: SuperAdmin,
) -> None:
    """Manually drop one archive at this target."""
    _archive_name(filename)
    row = await db.get(BackupTarget, target_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup target not found")
    if row.write_only:
        # The point of a write-only target is that nothing SpatiumDDI
        # holds can remove an archive — including this route. Refusing
        # here rather than letting the driver's 403 surface as a 502
        # keeps the reason legible.
        raise HTTPException(status_code=409, detail=_WRITE_ONLY_DELETE_REFUSAL)
    driver = get_destination(row.kind)
    try:
        plain_config = decrypt_config_secrets(driver, row.config)
        await driver.delete(config=plain_config, filename=filename)
    except SecretFieldError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except BackupDestinationError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    db.add(
        AuditLog(
            action="backup_archive_deleted",
            resource_type="backup_target",
            resource_id=str(row.id),
            resource_display=row.name,
            user_id=current_user.id,
            user_display_name=current_user.username,
            auth_source=current_user.auth_source,
            result="success",
            new_value={"filename": filename},
        )
    )
    await db.commit()
