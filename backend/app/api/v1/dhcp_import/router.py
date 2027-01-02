"""DHCP configuration importer endpoints — preview + commit per source.

Three sources behind one shared canonical IR + commit pipeline:

* ``/dhcp/import/kea/{preview,commit}``  — Kea JSON file upload
* ``/dhcp/import/windows/{servers,preview,commit}`` — Windows DHCP live pull
* ``/dhcp/import/isc/{preview,commit}``  — ISC dhcpd.conf file upload
* ``/dhcp/import/runs`` — how each commit is going, and how it ended (#6152)

The split between preview (multipart upload / live pull) and commit
(JSON body carrying the previewed plan) means we don't re-upload /
re-pull on commit. The operator-edited per-scope conflict actions +
IPAM linkage choices ride in the commit body, so the server stays
stateless between the two calls.

A commit answers with its result once it is done. With ``background`` set it
answers 202 at once and runs on in this process, to be followed at
``/dhcp/import/runs/{run_id}``.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Literal

import structlog
from fastapi import APIRouter, Body, File, Form, HTTPException, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.deps import DB, SuperAdmin
from app.api.pre_body_auth import PreBodyAuthRoute
from app.core.agent_wake import collect_wake, collecting_wakes, dhcp_group_channel
from app.models.auth import User
from app.models.dhcp import DHCPServer
from app.services.api_token_scopes import read_only_post, token_write
from app.services.dhcp.option_validation import canonical_domain_options
from app.services.dhcp_import import (
    CommitResult,
    IscImportError,
    KeaImportError,
    WindowsDHCPImportError,
    commit_import,
    describe_client_classes,
    describe_mac_blocks,
    describe_mirrors,
    describe_overwrites,
    describe_raw_options,
    describe_routers,
    detect_conflicts,
    drop_duplicate_reservations,
    drop_invalid_options,
    drop_invalid_pools,
    drop_invalid_relays,
    drop_invalid_reservations,
    drop_unservable_hostnames,
    fix_lease_times,
    leave_out_server_options,
    parse_isc_config,
    parse_kea_config,
    parse_windows_dhcp_server,
    runs,
    windows_group_keeps_state,
)
from app.services.dhcp_import.canonical import (
    ConflictAction,
    ImportedClientClass,
    ImportedMACBlock,
    ImportedPool,
    ImportedReservation,
    ImportedScope,
    ImportPreview,
    ScopeConflict,
)
from app.services.dhcp_import.serve import FOREGROUND_SECONDS, write_imported_scopes
from app.services.dns.record_ops import zone_provision_warnings
from app.services.dns.sync_job import SyncJobStoreUnavailable
from app.services.time_bound_grants import load_user_with_grants

logger = structlog.get_logger(__name__)
# Every body route here checks the login from the request headers before
# the body is read, JSON routes included (app.api.pre_body_auth): these
# routes carry body allowances above the app-wide cap (app.core.body_limit).
router = APIRouter(route_class=PreBodyAuthRoute)

_MAX_UPLOAD_BYTES = 25 * 1024 * 1024


# ── Pydantic IO models ───────────────────────────────────────────────


class ImportedReservationOut(BaseModel):
    ip_address: str
    # Null only for a DHCPv6 reservation keyed on ``duid``.
    mac_address: str | None = None
    hostname: str = ""
    client_id: str | None = None
    options: dict = Field(default_factory=dict)
    duid: str | None = None


class ImportedPoolOut(BaseModel):
    start_ip: str
    end_ip: str
    pool_type: str = "dynamic"
    name: str = ""
    class_restriction: str | None = None
    options: dict = Field(default_factory=dict)
    pd_prefix: str | None = None
    delegated_length: int | None = None
    excluded_prefix: str | None = None


class ImportedMACBlockOut(BaseModel):
    mac_address: str
    description: str = ""
    kept_off: bool = False


class ImportedClientClassOut(BaseModel):
    name: str
    match_expression: str = ""
    description: str = ""
    address_family: Literal["ipv4", "ipv6", "dual"] = "ipv4"
    options: dict = Field(default_factory=dict)
    supported: bool = True
    warning: str | None = None
    # The target group has a class of this name, which the commit keeps.
    existing: Literal["same", "different"] | None = None


class ImportedScopeOut(BaseModel):
    subnet_cidr: str
    address_family: str
    name: str = ""
    description: str = ""
    lease_time: int = 86400
    min_lease_time: int | None = None
    max_lease_time: int | None = None
    is_active: bool = True
    options: dict = Field(default_factory=dict)
    pools: list[ImportedPoolOut] = Field(default_factory=list)
    reservations: list[ImportedReservationOut] = Field(default_factory=list)
    # None when the source does not say (#6723).
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str = "client"
    v6_address_mode: str = "stateful"
    relay_addresses: list[str] = Field(default_factory=list)
    skipped_options: dict = Field(default_factory=dict)
    ha_info: str | None = None
    parse_warnings: list[str] = Field(default_factory=list)
    # The names in ``options`` that come from the source server's own options.
    server_options: list[str] = Field(default_factory=list)


class ScopeConflictOut(BaseModel):
    subnet_cidr: str
    existing_scope_id: str | None = None
    existing_subnet_id: str | None = None
    existing_subnet_name: str | None = None
    existing_pool_count: int = 0
    existing_reservation_count: int = 0
    soft_deleted: bool = False
    action: Literal["skip", "overwrite"] = "skip"
    overwrite_removes: list[str] = Field(default_factory=list)
    overwrite_keeps: list[str] = Field(default_factory=list)
    overwrite_frees: list[str] = Field(default_factory=list)
    overwrite_returns: list[str] = Field(default_factory=list)
    overwrite_changes: list[str] = Field(default_factory=list)
    overwrite_settings_kept: list[str] = Field(default_factory=list)


class PreviewOut(BaseModel):
    """Preview response shape — also the commit request payload's
    ``plan`` field, so the UI hands back the same shape it received."""

    source: Literal["kea", "windows_dhcp", "isc_dhcp"]
    scopes: list[ImportedScopeOut]
    client_classes: list[ImportedClientClassOut]
    conflicts: list[ScopeConflictOut]
    warnings: list[str]
    unsupported: list[str]
    total_pools: int
    total_reservations: int
    address_family_histogram: dict[str, int]
    # Clients the source refuses to answer; blocked group-wide on commit.
    mac_blocks: list[ImportedMACBlockOut] = Field(default_factory=list)
    # #6197 — what a commit does to the scopes' enabled state unless
    # ``enable_scopes`` says otherwise. Set for a live Windows pull.
    activation_note: str | None = None
    # The server a Windows pull read, handed back on commit.
    source_server_id: uuid.UUID | None = None
    # True when the target group holds that server: the scopes keep the state
    # Windows has, and ``enable_scopes`` is not used.
    keeps_source_state: bool = False


class ConflictDecision(BaseModel):
    action: Literal["skip", "overwrite"]


class CommitIn(BaseModel):
    target_group_id: uuid.UUID
    # IPAM linkage: required (both) to auto-create subnets that don't
    # already exist; omit to link-only (scopes with no matching subnet
    # fail with an actionable error).
    ipam_space_id: uuid.UUID | None = None
    ipam_block_id: uuid.UUID | None = None
    plan: PreviewOut
    # Keyed by canonical scope CIDR. Scopes the operator left untouched
    # default to skip-on-conflict / create-otherwise.
    conflict_actions: dict[str, ConflictDecision] = Field(default_factory=dict)
    # #6152 — answer 202 with the run at once, instead of the result when done.
    background: bool = False
    # #6197 — true enables each scope as the source has it; false creates it
    # disabled (an overwritten scope then keeps its current state). Unset:
    # false for windows_dhcp, true for kea and isc_dhcp. Not used when a Windows
    # server is imported into its own group (``plan.keeps_source_state``).
    enable_scopes: bool | None = None


class WindowsDHCPPreviewIn(BaseModel):
    server_id: uuid.UUID
    target_group_id: uuid.UUID
    ipam_space_id: uuid.UUID | None = None


class WindowsDHCPServerOption(BaseModel):
    id: uuid.UUID
    name: str
    host: str
    group_id: uuid.UUID | None = None
    group_name: str | None = None
    has_credentials: bool


class CommitScopeOut(BaseModel):
    subnet_cidr: str
    action_taken: Literal["created", "overwrote", "skipped", "failed"]
    scope_id: str | None = None
    subnet_id: str | None = None
    subnet_created: bool = False
    pools_created: int = 0
    reservations_created: int = 0
    error: str | None = None
    addresses_kept: list[str] = Field(default_factory=list)
    addresses_freed: list[str] = Field(default_factory=list)
    addresses_removed: list[str] = Field(default_factory=list)
    addresses_returned: list[str] = Field(default_factory=list)
    pools_removed: int = 0
    reservations_removed: int = 0
    is_active: bool | None = None


class CommitOut(BaseModel):
    target_group_id: uuid.UUID
    scopes: list[CommitScopeOut]
    client_classes_created: int
    mac_blocks_created: int = 0
    warnings: list[str]
    total_scopes_created: int
    total_scopes_overwrote: int
    total_scopes_skipped: int
    total_scopes_failed: int
    total_subnets_created: int
    total_pools_created: int
    total_reservations_created: int
    total_addresses_removed: int = 0


class ImportRunOut(BaseModel):
    """One commit, running or ended."""

    run_id: str
    status: Literal["running", "succeeded", "completed_with_errors", "failed"]
    source: Literal["kea", "windows_dhcp", "isc_dhcp"]
    target_group_id: uuid.UUID
    requested_by: str
    created_at: str
    finished_at: str | None = None
    scopes_total: int
    scopes_done: int
    current_scope: str | None = None
    reservations_total: int
    reservations_done: int
    error: str | None = None
    # Set once it has ended without failing outright; the list leaves it out.
    result: CommitOut | None = None


def _run_out(job: dict[str, Any], *, with_result: bool = True) -> ImportRunOut:
    return ImportRunOut(
        run_id=job["job_id"],
        status=job["status"],
        source=job["source"],
        target_group_id=job["group_id"],
        requested_by=job["requested_by"],
        created_at=job["created_at"],
        finished_at=job["finished_at"],
        scopes_total=job["scopes_total"],
        scopes_done=job["scopes_done"],
        current_scope=job["current_scope"],
        reservations_total=job["reservations_total"],
        reservations_done=job["reservations_done"],
        error=job["error"],
        result=job["result"] if with_result else None,
    )


# ── Conversion helpers (canonical IR ↔ Pydantic) ─────────────────────


def _scope_to_pydantic(s: ImportedScope) -> ImportedScopeOut:
    return ImportedScopeOut(
        subnet_cidr=s.subnet_cidr,
        address_family=s.address_family,
        name=s.name,
        description=s.description,
        lease_time=s.lease_time,
        min_lease_time=s.min_lease_time,
        max_lease_time=s.max_lease_time,
        is_active=s.is_active,
        # #2924 — the domain options in the DNS form commit stores, so the
        # preview shows what the scope will hold.
        options=canonical_domain_options(s.options),
        pools=[
            ImportedPoolOut(**{**p.__dict__, "options": canonical_domain_options(p.options)})
            for p in s.pools
        ],
        reservations=[
            ImportedReservationOut(**{**r.__dict__, "options": canonical_domain_options(r.options)})
            for r in s.reservations
        ],
        ddns_enabled=s.ddns_enabled,
        ddns_hostname_policy=s.ddns_hostname_policy,
        v6_address_mode=s.v6_address_mode,
        relay_addresses=list(s.relay_addresses),
        skipped_options=dict(s.skipped_options),
        ha_info=s.ha_info,
        parse_warnings=list(s.parse_warnings),
        server_options=list(s.server_options),
    )


def _preview_to_pydantic(p: ImportPreview) -> PreviewOut:
    return PreviewOut(
        source=p.source,
        scopes=[_scope_to_pydantic(s) for s in p.scopes],
        client_classes=[
            ImportedClientClassOut(**{**c.__dict__, "options": canonical_domain_options(c.options)})
            for c in p.client_classes
        ],
        conflicts=[ScopeConflictOut(**c.__dict__) for c in p.conflicts],
        warnings=list(p.warnings),
        unsupported=list(p.unsupported),
        total_pools=p.total_pools,
        total_reservations=p.total_reservations,
        address_family_histogram=dict(p.address_family_histogram),
        mac_blocks=[ImportedMACBlockOut(**b.__dict__) for b in p.mac_blocks],
        source_server_id=p.source_server_id,
    )


def _scope_from_pydantic(o: ImportedScopeOut) -> ImportedScope:
    return ImportedScope(
        subnet_cidr=o.subnet_cidr,
        address_family=o.address_family,
        name=o.name,
        description=o.description,
        lease_time=o.lease_time,
        min_lease_time=o.min_lease_time,
        max_lease_time=o.max_lease_time,
        is_active=o.is_active,
        options=dict(o.options),
        pools=[ImportedPool(**p.model_dump()) for p in o.pools],
        reservations=[ImportedReservation(**r.model_dump()) for r in o.reservations],
        ddns_enabled=o.ddns_enabled,
        ddns_hostname_policy=o.ddns_hostname_policy,
        v6_address_mode=o.v6_address_mode,
        relay_addresses=list(o.relay_addresses),
        skipped_options=dict(o.skipped_options),
        ha_info=o.ha_info,
        parse_warnings=list(o.parse_warnings),
        server_options=list(o.server_options),
    )


def _preview_from_pydantic(o: PreviewOut) -> ImportPreview:
    return ImportPreview(
        source=o.source,
        scopes=[_scope_from_pydantic(s) for s in o.scopes],
        client_classes=[ImportedClientClass(**c.model_dump()) for c in o.client_classes],
        conflicts=[ScopeConflict(**c.model_dump()) for c in o.conflicts],
        warnings=list(o.warnings),
        unsupported=list(o.unsupported),
        total_pools=o.total_pools,
        total_reservations=o.total_reservations,
        address_family_histogram=dict(o.address_family_histogram),
        mac_blocks=[ImportedMACBlock(**b.model_dump()) for b in o.mac_blocks],
        source_server_id=o.source_server_id,
    )


def _commit_result_to_pydantic(r: CommitResult) -> CommitOut:
    return CommitOut(
        target_group_id=r.target_group_id,
        scopes=[
            CommitScopeOut(
                subnet_cidr=s.subnet_cidr,
                action_taken=s.action_taken,  # type: ignore[arg-type]
                scope_id=s.scope_id,
                subnet_id=s.subnet_id,
                subnet_created=s.subnet_created,
                pools_created=s.pools_created,
                reservations_created=s.reservations_created,
                error=s.error,
                addresses_kept=list(s.addresses_kept),
                addresses_freed=list(s.addresses_freed),
                addresses_removed=list(s.addresses_removed),
                addresses_returned=list(s.addresses_returned),
                pools_removed=s.pools_removed,
                reservations_removed=s.reservations_removed,
                is_active=s.is_active,
            )
            for s in r.scopes
        ],
        client_classes_created=r.client_classes_created,
        mac_blocks_created=r.mac_blocks_created,
        warnings=list(r.warnings),
        total_scopes_created=r.total_scopes_created,
        total_scopes_overwrote=r.total_scopes_overwrote,
        total_scopes_skipped=r.total_scopes_skipped,
        total_scopes_failed=r.total_scopes_failed,
        total_subnets_created=r.total_subnets_created,
        total_pools_created=r.total_pools_created,
        total_reservations_created=r.total_reservations_created,
        total_addresses_removed=r.total_addresses_removed,
    )


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read()
    if len(data) > _MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds {_MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit",
        )
    if not data:
        raise HTTPException(status_code=400, detail="Empty upload")
    return data


def _actions(body: CommitIn) -> dict[str, ConflictAction]:
    return {cidr: decision.action for cidr, decision in body.conflict_actions.items()}


async def _commit(
    db: DB, current_user: User, body: CommitIn, *, source: str, run: runs.ImportRun | None
) -> CommitOut:
    started = time.monotonic()
    preview = _preview_from_pydantic(body.plan)
    result = await commit_import(
        db,
        preview=preview,
        target_group_id=body.target_group_id,
        ipam_space_id=body.ipam_space_id,
        ipam_block_id=body.ipam_block_id,
        conflict_actions=_actions(body),
        current_user=current_user,
        progress=run,
        enable_scopes=body.enable_scopes,
    )
    # A commit creates scopes (+ optional subnets) under the target
    # group — wake that group's parked agent long-polls so the new
    # config converges immediately (the open wake collector, the request's
    # or the background run's, flushes this after commit). All three sources
    # (kea / isc / windows) funnel through here, so this covers them all.
    collect_wake(dhcp_group_channel(body.target_group_id))

    async def _writing(cidr: str) -> None:
        if run is not None:
            await run.update(current_scope=cidr)

    # #7576 — a Windows DHCP server or a FortiGate serves only what is written.
    await write_imported_scopes(
        db.bind,  # type: ignore[arg-type]
        result,
        user=current_user,
        skip_windows=preview.source == "windows_dhcp"
        and await windows_group_keeps_state(db, body.target_group_id, preview.source_server_id),
        deadline=None if run is not None and body.background else started + FOREGROUND_SECONDS,
        on_scope=_writing,
    )
    logger.info(
        "dhcp_import_commit",
        source=source,
        target_group_id=str(body.target_group_id),
        scopes_created=result.total_scopes_created,
        scopes_overwrote=result.total_scopes_overwrote,
        scopes_skipped=result.total_scopes_skipped,
        scopes_failed=result.total_scopes_failed,
        subnets_created=result.total_subnets_created,
        classes_created=result.client_classes_created,
        user=current_user.display_name,
    )
    out = _commit_result_to_pydantic(result)
    out.warnings.extend(await zone_provision_warnings(db, current_user))
    return out


async def _start_run(current_user: User, body: CommitIn, *, source: str) -> runs.ImportRun:
    """Claim the import and open its record; 409 while the same one runs."""
    plan = body.plan
    try:
        return await runs.ImportRun.start(
            group_id=body.target_group_id,
            source=source,
            scope_keys=[s.subnet_cidr for s in plan.scopes]
            or [c.name for c in plan.client_classes],
            reservations_total=sum(len(s.reservations) for s in plan.scopes),
            requested_by=current_user.display_name,
        )
    except runs.ImportRunBusy as exc:
        running = exc.run or {}
        raise HTTPException(
            status_code=409,
            detail=(
                "This import is already running"
                + (
                    f" (started by {running['requested_by']} at {running['created_at']}; "
                    f"follow it at GET /dhcp/import/runs/{running['job_id']})"
                    if running
                    else ""
                )
                + ". It was not started a second time; wait for it to finish."
            ),
        )


def _safe_run_error(exc: BaseException) -> str:
    """Why a whole run failed. Only the commit's own refusals carry their text:
    anything else may hold SQL."""
    if isinstance(exc, ValueError):
        return str(exc)
    if isinstance(exc, asyncio.CancelledError):
        return runs.INTERRUPTED
    return (
        "the import stopped on an internal error. Scopes it had already written are "
        "kept; see the api log, then run the preview again."
    )


# The running background commits; asyncio keeps only weak references to tasks.
_background: set[asyncio.Task[None]] = set()


async def _commit_in_background(
    run: runs.ImportRun, user_id: uuid.UUID, body: CommitIn, *, source: str
) -> None:
    try:
        async with collecting_wakes(), runs.session_factory() as db:
            user = await load_user_with_grants(db, user_id)
            if user is None:
                raise ValueError("the user who started this import no longer exists")
            out = await _commit(db, user, body, source=source, run=run)
    except BaseException as exc:
        logger.warning("dhcp_import_run_failed", run_id=run.job["job_id"], exc_info=True)
        await run.fail(_safe_run_error(exc))
        if not isinstance(exc, Exception):
            raise
    else:
        await run.finish(out.model_dump(mode="json"))


async def _run_commit(
    db: DB, current_user: SuperAdmin, body: CommitIn, *, source: str
) -> CommitOut | JSONResponse:
    if body.plan.source != source:
        raise HTTPException(
            status_code=400,
            detail=f"Plan source mismatch: endpoint={source} plan={body.plan.source}",
        )
    run: runs.ImportRun | None = None
    try:
        run = await _start_run(current_user, body, source=source)
    except SyncJobStoreUnavailable as exc:
        if body.background:
            raise HTTPException(
                status_code=503,
                detail="Cannot follow a background import: Redis is not reachable.",
            )
        # The caller waits for the result, so it needs no record to follow.
        logger.warning("dhcp_import_run_store_unavailable", error=str(exc))

    if body.background and run is not None:
        task = asyncio.create_task(_commit_in_background(run, current_user.id, body, source=source))
        _background.add(task)
        task.add_done_callback(_background.discard)
        return JSONResponse(status_code=202, content=_run_out(run.job).model_dump(mode="json"))

    try:
        out = await _commit(db, current_user, body, source=source, run=run)
    except BaseException as exc:
        if run is not None:
            await run.fail(_safe_run_error(exc))
        if isinstance(exc, ValueError):
            raise HTTPException(status_code=422, detail=str(exc))
        raise
    if run is not None:
        await run.finish(out.model_dump(mode="json"))
    return out


async def _attach_conflicts(
    db: DB,
    preview: ImportPreview,
    *,
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
    keeps_state: bool = False,
) -> None:
    preview.conflicts = await detect_conflicts(
        db,
        scope_cidrs=[s.subnet_cidr for s in preview.scopes],
        target_group_id=target_group_id,
        ipam_space_id=ipam_space_id,
    )
    # #6987 — a Windows group's scopes take no copy of another server's options.
    preview.warnings.extend(
        await leave_out_server_options(db, preview, target_group_id=target_group_id)
    )
    # #3335 — a reservation outside its subnet is never stored; say so here.
    # First, so a dropped reservation is not also named for its hostname.
    preview.warnings.extend(drop_invalid_reservations(preview.scopes))
    # #6672 — nor is a second one of a MAC or an address.
    preview.warnings.extend(drop_duplicate_reservations(preview.scopes))
    # #2919 — the preview shows what the commit will store.
    preview.warnings.extend(drop_unservable_hostnames(preview.scopes))
    # #3037 — Kea / ISC drop a bad pool at parse; this covers Windows too.
    preview.warnings.extend(drop_invalid_pools(preview.scopes))
    # #6674 — a set of lease times Kea refuses is never stored.
    preview.warnings.extend(fix_lease_times(preview.scopes))
    preview.warnings.extend(drop_invalid_relays(preview.scopes))
    # #3730 — an option the scope API refuses is never stored; say so here.
    preview.warnings.extend(drop_invalid_options(preview.scopes, preview.client_classes))
    # #6000 — what Overwrite would delete and keep, after the drops above.
    await describe_overwrites(db, preview, keeps_state=keeps_state)
    preview.total_pools = sum(len(s.pools) for s in preview.scopes)
    preview.total_reservations = sum(len(s.reservations) for s in preview.scopes)
    # #6663 — a router IPAM will not hold.
    preview.warnings.extend(
        await describe_routers(
            db, preview, target_group_id=target_group_id, ipam_space_id=ipam_space_id
        )
    )
    # #6671 — options given by code that the group cannot be given.
    preview.warnings.extend(
        await describe_raw_options(db, preview, target_group_id=target_group_id)
    )
    # #6672 — classes the group already has.
    preview.warnings.extend(
        await describe_client_classes(db, preview, target_group_id=target_group_id)
    )
    # Blocks the group already has.
    preview.warnings.extend(await describe_mac_blocks(db, preview, target_group_id=target_group_id))
    # #6078 — how many IPAM addresses and DNS records the commit will make.
    preview.warnings.extend(
        await describe_mirrors(
            db, preview, target_group_id=target_group_id, ipam_space_id=ipam_space_id
        )
    )


_STARTED: dict[int | str, dict[str, Any]] = {202: {"model": ImportRunOut}}


# ── Runs ─────────────────────────────────────────────────────────────


@router.get("/runs", response_model=list[ImportRunOut])
async def list_runs(_: SuperAdmin) -> list[ImportRunOut]:
    """The recent commits, newest first, so a page that did not start one (or
    was reloaded) finds it. Without their results."""
    store = runs.ImportRunStore()
    try:
        jobs = await store.recent()
    except SyncJobStoreUnavailable:
        raise HTTPException(status_code=503, detail="Redis is not reachable.")
    finally:
        await store.aclose()
    return [_run_out(job, with_result=False) for job in jobs]


@router.get("/runs/{run_id}", response_model=ImportRunOut)
async def get_run(run_id: str, _: SuperAdmin) -> ImportRunOut:
    store = runs.ImportRunStore()
    try:
        job = await store.load_current(run_id)
    except SyncJobStoreUnavailable:
        raise HTTPException(status_code=503, detail="Redis is not reachable.")
    finally:
        await store.aclose()
    if job is None:
        raise HTTPException(status_code=404, detail="No such import run.")
    return _run_out(job)


# ── Kea endpoints ────────────────────────────────────────────────────


@router.post("/kea/preview", response_model=PreviewOut)
@read_only_post
async def kea_preview(
    current_user: SuperAdmin,
    db: DB,
    file: UploadFile = File(..., description="Kea kea-dhcp4.conf / kea-dhcp6.conf JSON"),
    target_group_id: uuid.UUID = Form(...),
    ipam_space_id: uuid.UUID | None = Form(default=None),
) -> PreviewOut:
    """Parse an uploaded Kea config and return the would-create plan +
    per-scope conflict status. Side-effect-free — no DB writes."""
    data = await _read_upload(file)
    try:
        # Off the event loop: a large file is seconds of parsing.
        preview = await asyncio.to_thread(parse_kea_config, data)
    except KeaImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await _attach_conflicts(
        db, preview, target_group_id=target_group_id, ipam_space_id=ipam_space_id
    )
    logger.info(
        "dhcp_import_kea_preview",
        scopes=len(preview.scopes),
        pools=preview.total_pools,
        reservations=preview.total_reservations,
        conflicts=len(preview.conflicts),
        user=current_user.display_name,
    )
    return _preview_to_pydantic(preview)


@router.post("/kea/commit", response_model=CommitOut, responses=_STARTED)
async def kea_commit(
    current_user: SuperAdmin, db: DB, body: CommitIn = Body(...)
) -> CommitOut | JSONResponse:
    return await _run_commit(db, current_user, body, source="kea")


# ── ISC dhcpd.conf endpoints ─────────────────────────────────────────


@router.post("/isc/preview", response_model=PreviewOut)
@read_only_post
async def isc_preview(
    current_user: SuperAdmin,
    db: DB,
    file: UploadFile = File(..., description="ISC dhcpd.conf"),
    target_group_id: uuid.UUID = Form(...),
    ipam_space_id: uuid.UUID | None = Form(default=None),
) -> PreviewOut:
    data = await _read_upload(file)
    try:
        # Off the event loop: a large file is seconds of parsing.
        preview = await asyncio.to_thread(parse_isc_config, data)
    except IscImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await _attach_conflicts(
        db, preview, target_group_id=target_group_id, ipam_space_id=ipam_space_id
    )
    logger.info(
        "dhcp_import_isc_preview",
        scopes=len(preview.scopes),
        pools=preview.total_pools,
        reservations=preview.total_reservations,
        conflicts=len(preview.conflicts),
        user=current_user.display_name,
    )
    return _preview_to_pydantic(preview)


@router.post("/isc/commit", response_model=CommitOut, responses=_STARTED)
async def isc_commit(
    current_user: SuperAdmin, db: DB, body: CommitIn = Body(...)
) -> CommitOut | JSONResponse:
    return await _run_commit(db, current_user, body, source="isc_dhcp")


# ── Windows DHCP endpoints ───────────────────────────────────────────


@router.get("/windows/servers", response_model=list[WindowsDHCPServerOption])
async def windows_servers(_: SuperAdmin, db: DB) -> list[WindowsDHCPServerOption]:
    """List every ``driver=windows_dhcp`` server for the UI's picker,
    with a ``has_credentials`` flag so the UI greys out servers that
    haven't had WinRM creds configured yet."""
    rows = (
        (
            await db.execute(
                select(DHCPServer)
                .where(DHCPServer.driver == "windows_dhcp")
                .order_by(DHCPServer.name)
            )
        )
        .scalars()
        .all()
    )
    out: list[WindowsDHCPServerOption] = []
    for srv in rows:
        out.append(
            WindowsDHCPServerOption(
                id=srv.id,
                name=srv.name,
                host=srv.host or "",
                group_id=srv.server_group_id,
                group_name=srv.group.name if srv.group else None,
                has_credentials=bool(srv.credentials_encrypted),
            )
        )
    return out


@router.post("/windows/preview", response_model=PreviewOut)
@token_write("Live WinRM pull from a Windows DHCP server with stored credentials (outbound)")
async def windows_preview(
    current_user: SuperAdmin, db: DB, body: WindowsDHCPPreviewIn = Body(...)
) -> PreviewOut:
    """Live-pull every IPv4 scope from a Windows DHCP server."""
    server = (
        await db.execute(select(DHCPServer).where(DHCPServer.id == body.server_id))
    ).scalar_one_or_none()
    if server is None:
        raise HTTPException(status_code=404, detail=f"DHCP server {body.server_id} not found")
    if server.driver != "windows_dhcp":
        raise HTTPException(
            status_code=400,
            detail=f"Server {server.name!r} is driver {server.driver!r}; expected windows_dhcp",
        )
    if not server.credentials_encrypted:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Server {server.name!r} has no Windows credentials configured. "
                "Add them via the DHCP server modal before importing."
            ),
        )
    try:
        preview = await parse_windows_dhcp_server(server)
    except WindowsDHCPImportError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    keeps_state = await windows_group_keeps_state(db, body.target_group_id, server.id)
    await _attach_conflicts(
        db,
        preview,
        target_group_id=body.target_group_id,
        ipam_space_id=body.ipam_space_id,
        keeps_state=keeps_state,
    )
    logger.info(
        "dhcp_import_windows_preview",
        server_id=str(body.server_id),
        scopes=len(preview.scopes),
        conflicts=len(preview.conflicts),
        user=current_user.display_name,
    )
    out = _preview_to_pydantic(preview)
    out.keeps_source_state = keeps_state
    if keeps_state:
        out.activation_note = (
            "The target group holds the Windows server, so each scope is imported enabled or "
            "disabled as Windows has it."
        )
        return out
    out.activation_note = (
        "Windows is still serving these scopes, so they are imported disabled. To enable "
        "them on commit, send enable_scopes=true; do that only if no client can reach "
        "both servers."
    )
    return out


@router.post("/windows/commit", response_model=CommitOut, responses=_STARTED)
async def windows_commit(
    current_user: SuperAdmin, db: DB, body: CommitIn = Body(...)
) -> CommitOut | JSONResponse:
    return await _run_commit(db, current_user, body, source="windows_dhcp")
