"""IPAM import / export endpoints — thin wrappers around ``app.services.ipam_io``."""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections.abc import Callable
from typing import Any, Literal

import structlog
from fastapi import (
    APIRouter,
    Body,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser
from app.api.pre_body_auth import PreBodyAuthRoute
from app.api.token_binding import checks_bound_rows
from app.core.content_disposition import content_disposition
from app.core.permissions import (
    has_any_grant_for,
    refuse_and_audit,
    require_type_level,
    token_scope_allows,
    token_scoped_resource_ids,
    type_level_allows,
    user_has_permission,
)
from app.core.responses import PdfResponse
from app.models.auth import User
from app.models.ipam import Subnet
from app.services.api_token_scopes import read_only_post, token_write
from app.services.dns.record_ops import zone_provision_warnings
from app.services.ipam.address_set_gate import (
    load_writable_set_ranges,
    user_can_write_ip,
)
from app.services.ipam_io import (
    commit_address_import,
    commit_import,
    export_subtree,
    parse_payload,
    preview_address_import,
    preview_import,
)

logger = structlog.get_logger(__name__)
# Every body route here checks the login from the request headers before
# the body is read, JSON routes included (app.api.pre_body_auth): these
# routes carry body allowances above the app-wide cap (app.core.body_limit).
router = APIRouter(route_class=PreBodyAuthRoute)


# Upload size guard: 25 MB is plenty for IPAM imports.
_MAX_UPLOAD_BYTES = 25 * 1024 * 1024


def _enforce_subnet_token_binding(user: Any, subnet_id: uuid.UUID) -> None:
    """403 when an API token bound to specific subnets (#374) is not bound to
    ``subnet_id``.

    The router-level gate (``app.api.token_path_scope``) reads ids from the
    path and the query string only. The address import names its subnet in a
    form field, so the check has to be made here. Sessions and tokens without
    resource grants pass.
    """
    if not token_scope_allows(user, "subnet", subnet_id, "write"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API token is not scoped to this subnet",
        )


def _refuse_bound_token(user: Any, what: str) -> None:
    """403 for an API token bound to specific subnets on a route whose answer
    covers a whole space or block.

    A whole-tree import diff, or an export of a block or space, describes every
    subnet in it. A token bound to subnets has no grant on the container
    (``ip_block`` / ``ip_space`` are not grantable), so it is refused rather
    than handed the other subnets' rows; it exports its own subnets by
    ``subnet_id``. Sessions, unbound tokens and wildcard ``subnet`` grants
    pass.
    """
    if token_scoped_resource_ids(user, "subnet") is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"API token is bound to specific subnets; {what} needs a " "credential that is not"
            ),
        )


async def _address_import_preview_writer(
    request: Request,
    current_user: CurrentUser,
    db: DB,
) -> User:
    """``write`` on ``subnet`` at type level, or any ``address_set`` write grant
    (#103): what the IPAM router gate asked of the address-import preview
    before ``@read_only_post`` relaxed it to ``read`` (#3302). The handler's
    ``_address_import_write_gate`` stays the per-subnet / per-IP boundary."""
    if type_level_allows(current_user, "write", "subnet") or has_any_grant_for(
        current_user, "write", "address_set"
    ):
        return current_user
    await refuse_and_audit(
        db,
        current_user,
        request,
        action="write",
        resource_type="subnet",
        resource_id="",
        resource_display="subnet:*",
        reason="permission denied (write on subnet)",
        detail="Permission denied: need 'write' on 'subnet'",
    )


_address_import_preview_writer.spatium_requires = (  # type: ignore[attr-defined]
    "exact",
    [("write", "subnet")],
)

# The previews are ``@read_only_post``, so the router gate asks only for
# ``read``; they still need the ``write`` the IPAM gate asked of them before
# (#3302). Declared as dependencies, not checked in the handler, so
# ``PreBodyAuthRoute`` refuses a reader before the upload is read (#2780).
_IMPORT_PREVIEW_WRITE = [Depends(require_type_level("write", "ip_block", "subnet"))]
_ADDRESS_IMPORT_PREVIEW_WRITE = [Depends(_address_import_preview_writer)]


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read()
    if len(data) > _MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds {_MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit",
        )
    return data


@router.post("/import/preview", dependencies=_IMPORT_PREVIEW_WRITE)
@read_only_post
async def import_preview(
    current_user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    space_id: uuid.UUID | None = Form(default=None),
    space_name: str | None = Form(default=None),
    strategy: Literal["skip", "overwrite", "fail"] = Form(default="fail"),
) -> dict:
    """Dry-run an import and return the would-create / would-update / conflict diff."""
    _refuse_bound_token(current_user, "a whole-space import")
    data = await _read_upload(file)
    payload = await asyncio.to_thread(parse_payload, data, file.filename or "", file.content_type)
    preview = await preview_import(
        db,
        payload,
        space_id=space_id,
        space_name=space_name,
        strategy=strategy,
    )
    logger.info(
        "ipam_import_preview",
        space_id=preview.space_id,
        creates=len(preview.creates),
        updates=len(preview.updates),
        conflicts=len(preview.conflicts),
        errors=len(preview.errors),
        user=current_user.display_name,
    )
    return preview.as_dict()


@router.post("/import/commit")
@checks_bound_rows
async def import_commit(
    current_user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    space_id: uuid.UUID | None = Form(default=None),
    space_name: str | None = Form(default=None),
    strategy: Literal["skip", "overwrite", "fail"] = Form(default="fail"),
) -> dict:
    """Commit the import in a single transaction. Writes audit entries per mutation."""
    _refuse_bound_token(current_user, "a whole-space import")
    # The import creates / updates blocks and subnets, so the coarse router
    # gate (which also admits any address_set grant) is not enough.
    for rtype in ("ip_block", "subnet"):
        if not user_has_permission(current_user, "write", rtype):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: need 'write' on '{rtype}'",
            )
    data = await _read_upload(file)
    payload = await asyncio.to_thread(parse_payload, data, file.filename or "", file.content_type)
    result = await commit_import(
        db,
        payload,
        current_user=current_user,
        space_id=space_id,
        space_name=space_name,
        strategy=strategy,
    )
    await db.commit()
    return {**result.as_dict(), "dns_warnings": await zone_provision_warnings(db, current_user)}


@router.post("/import/preview-json", dependencies=_IMPORT_PREVIEW_WRITE)
@read_only_post
async def import_preview_json(
    current_user: CurrentUser,
    db: DB,
    body: dict = Body(...),
) -> dict:
    """JSON-body variant of preview — useful for programmatic clients that do not
    want to send multipart/form-data.

    Body shape::

        {
          "space_id": "…" | null,
          "space_name": "…" | null,
          "strategy": "skip" | "overwrite" | "fail",
          "payload": { "subnets": [...] }   // or { "spaces": [...], ... }
        }
    """
    from app.services.ipam_io.parser import ParsedPayload

    _refuse_bound_token(current_user, "a whole-space import")
    raw = body.get("payload")
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="Missing 'payload' object")
    parsed = ParsedPayload(
        spaces=list(raw.get("spaces") or []),
        blocks=list(raw.get("blocks") or []),
        subnets=list(raw.get("subnets") or []),
        addresses=list(raw.get("addresses") or []),
    )
    raw_space_id = body.get("space_id")
    space_id: uuid.UUID | None = None
    if raw_space_id:
        try:
            space_id = uuid.UUID(raw_space_id)
        except (ValueError, TypeError, AttributeError):
            raise HTTPException(status_code=422, detail="'space_id' must be a UUID") from None
    preview = await preview_import(
        db,
        parsed,
        space_id=space_id,
        space_name=body.get("space_name"),
        strategy=body.get("strategy", "fail"),
    )
    return preview.as_dict()


async def _address_import_write_gate(
    db: AsyncSession, current_user: User, subnet_id: uuid.UUID
) -> Callable[[str], bool] | None:
    """Address-set write delegation (#103) for the address import.

    Refuses the whole import if the caller holds neither subnet-wide write nor
    any address set on this subnet. Returns ``None`` for a subnet-wide writer
    (no per-row test needed), otherwise a per-IP closure so rows outside the
    writable ranges are skipped and reported. The gate helpers are imported at
    module level from the shared module (#12).
    """
    subnet_writable = user_has_permission(current_user, "write", "subnet", subnet_id)
    set_ranges = await load_writable_set_ranges(db, current_user, subnet_id)
    if not subnet_writable and not set_ranges:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No write permission on subnet or any address set on it.",
        )
    if subnet_writable:
        return None

    def _can_write(addr: str) -> bool:
        try:
            ip_int = int(ipaddress.ip_address(addr))
        except ValueError:
            return False
        return user_can_write_ip(current_user, ip_int, subnet_writable, set_ranges)

    return _can_write


@router.post("/import/addresses/preview", dependencies=_ADDRESS_IMPORT_PREVIEW_WRITE)
@read_only_post
async def import_addresses_preview(
    current_user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    subnet_id: uuid.UUID = Form(...),
    strategy: Literal["skip", "overwrite", "fail"] = Form(default="fail"),
) -> dict:
    """Dry-run a subnet-scoped IP address import.

    Accepts CSV / JSON / XLSX with an ``address`` (or ``ip``) column plus
    any of ``hostname``, ``fqdn``, ``mac_address``, ``description``,
    ``status``, ``tags``, ``custom_fields``. On a new row ``fqdn`` picks the
    DNS zone (``<hostname>.<zone>``, a zone the subnet offers; #5671). Any
    unrecognised columns become
    ``custom_fields`` entries so migrations from other DDI tools don't
    need column renaming.
    """
    _enforce_subnet_token_binding(current_user, subnet_id)
    # The same write test as the commit (#103), so the preview neither runs
    # against a subnet the caller cannot write nor shows existing rows outside
    # the address sets it holds.
    can_write = await _address_import_write_gate(db, current_user, subnet_id)
    data = await _read_upload(file)
    payload = await asyncio.to_thread(parse_payload, data, file.filename or "", file.content_type)
    preview = await preview_address_import(
        db,
        payload,
        subnet_id=subnet_id,
        strategy=strategy,
        current_user=current_user,
        can_write_ip=can_write,
    )
    logger.info(
        "ipam_address_import_preview",
        subnet_id=str(subnet_id),
        creates=len(preview.creates),
        updates=len(preview.updates),
        conflicts=len(preview.conflicts),
        errors=len(preview.errors),
        user=current_user.display_name,
    )
    return preview.as_dict()


@router.post("/import/addresses/commit")
@checks_bound_rows
async def import_addresses_commit(
    current_user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    subnet_id: uuid.UUID = Form(...),
    strategy: Literal["skip", "overwrite", "fail"] = Form(default="fail"),
) -> dict:
    """Commit a subnet-scoped IP address import. Same transaction as the
    audit trail it writes — a DNS-sync failure on a single row surfaces
    as a non-fatal error in the response, not a rolled-back import.
    """
    _enforce_subnet_token_binding(current_user, subnet_id)
    can_write = await _address_import_write_gate(db, current_user, subnet_id)
    data = await _read_upload(file)
    payload = await asyncio.to_thread(parse_payload, data, file.filename or "", file.content_type)

    result = await commit_address_import(
        db,
        payload,
        current_user=current_user,
        subnet_id=subnet_id,
        strategy=strategy,
        can_write_ip=can_write,
    )
    await db.commit()
    return {**result.as_dict(), "dns_warnings": await zone_provision_warnings(db, current_user)}


class PopulateRecordOut(BaseModel):
    id: str
    zone_id: str
    zone_name: str
    name: str
    fqdn: str
    record_type: str
    dynamic: bool | None = None


class PopulateItemOut(BaseModel):
    address: str
    subnet_id: str
    subnet: str
    category: Literal["new", "link", "linked", "conflict", "dynamic", "skipped"]
    reason: str
    hostname: str
    existing_ip_id: str | None = None
    existing_hostname: str | None = None
    ptr: Literal["none", "match", "mismatch"]
    records: list[PopulateRecordOut]


class PopulateZoneOut(BaseModel):
    id: str
    name: str


class PopulateOutsideOut(BaseModel):
    network: str
    records: int
    sample: list[str]


class PopulateFromDnsPreviewOut(BaseModel):
    records_scanned: int
    subnets_in_scope: int
    zones: list[PopulateZoneOut]
    counts: dict[str, int]
    reasons: dict[str, int]
    dynamic_unknown: int
    outside: list[PopulateOutsideOut]
    outside_total: int
    total_items: int
    items: list[PopulateItemOut]


class PopulateFromDnsCommitOut(BaseModel):
    created: int
    linked: int
    updated: int
    skipped: int
    errors: list[str]


class PopulateFromDnsIn(BaseModel):
    """Body of the Populate-from-DNS preview and commit (#2251). Exactly one
    of the three scope ids; the plan is recomputed on both calls."""

    space_id: uuid.UUID | None = None
    block_id: uuid.UUID | None = None
    subnet_id: uuid.UUID | None = None
    zone_ids: list[uuid.UUID] | None = Field(
        default=None, description="Source zones; omitted = every forward zone you can read."
    )
    view_id: uuid.UUID | None = None
    status: Literal["allocated", "reserved", "deprecated"] = "allocated"
    dynamic_action: Literal["skip", "dhcp", "static"] = "skip"
    link_ptr: bool = True
    resolutions: dict[str, str] = Field(
        default_factory=dict,
        description="address -> the record id that wins a conflict, or 'keep'.",
    )
    exclude: list[str] = Field(default_factory=list, description="Addresses to leave out.")
    # preview paging
    category: str | None = None
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=200, ge=1, le=1000)


async def _populate_plan(db: AsyncSession, user: User, body: PopulateFromDnsIn) -> tuple[Any, Any]:
    from app.services.ipam.populate_from_dns import (  # noqa: PLC0415
        PopulateError,
        PopulateOptions,
        build_plan,
        resolve_subnets,
    )

    opts = PopulateOptions(
        zone_ids=body.zone_ids,
        view_id=body.view_id,
        status=body.status,
        dynamic_action=body.dynamic_action,
        link_ptr=body.link_ptr,
        resolutions=body.resolutions,
        exclude=set(body.exclude),
    )
    try:
        subnets = await resolve_subnets(
            db, space_id=body.space_id, block_id=body.block_id, subnet_id=body.subnet_id
        )
        return await build_plan(db, user, subnets, opts), opts
    except PopulateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post(
    "/import/dns/preview",
    response_model=PopulateFromDnsPreviewOut,
    dependencies=[Depends(require_type_level("write", "subnet"))],
)
@read_only_post
async def populate_from_dns_preview(
    current_user: CurrentUser, db: DB, body: PopulateFromDnsIn
) -> dict[str, Any]:
    """Dry-run "Populate IPAM from DNS" (#2251): what the A / AAAA records of
    the chosen zones would create, link, or skip in the chosen scope. Reads
    only; the commit writes no DNS either."""
    from app.api.v1.ipam.router import _enforce_zone_token_scope  # noqa: PLC0415

    if body.subnet_id is not None:
        _enforce_subnet_token_binding(current_user, body.subnet_id)
    else:
        _refuse_bound_token(current_user, "a block or space populate")
    await _enforce_zone_token_scope(db, current_user, None, body.zone_ids or [], action="read")
    plan, _opts = await _populate_plan(db, current_user, body)
    items = [e for e in plan.entries if body.category in (None, e.category)]
    return {
        "records_scanned": plan.records_scanned,
        "subnets_in_scope": plan.subnets_in_scope,
        "zones": plan.zones,
        "counts": plan.counts(),
        "reasons": plan.reasons(),
        "dynamic_unknown": plan.dynamic_unknown,
        "outside": plan.outside,
        "outside_total": plan.outside_total,
        "total_items": len(items),
        "items": [e.as_dict() for e in items[body.offset : body.offset + body.limit]],
    }


@router.post("/import/dns/commit", response_model=PopulateFromDnsCommitOut)
@token_write("Creates IPAM address rows linked to existing DNS records.")
@checks_bound_rows
async def populate_from_dns_commit(
    current_user: CurrentUser, db: DB, body: PopulateFromDnsIn
) -> dict[str, Any]:
    """Commit "Populate IPAM from DNS" (#2251). Creates / links IPAM rows only:
    no DNS record is written, queued or re-published."""
    from app.api.v1.ipam.router import _enforce_zone_token_scope  # noqa: PLC0415
    from app.services.ipam.populate_from_dns import (  # noqa: PLC0415
        PopulateError,
        commit_plan,
        zones_bound_by,
    )

    if body.subnet_id is not None:
        _enforce_subnet_token_binding(current_user, body.subnet_id)
    else:
        _refuse_bound_token(current_user, "a block or space populate")
    await _enforce_zone_token_scope(db, current_user, None, body.zone_ids or [], action="read")
    plan, opts = await _populate_plan(db, current_user, body)
    # Reading a zone is enough to plan from it. Linking a row to it lets later
    # edits of the row publish there, so a bound token needs ``write`` on every
    # zone outside the ones the subnet already publishes into.
    if body.subnet_id is not None:
        await _enforce_zone_token_scope(
            db,
            current_user,
            await db.get(Subnet, body.subnet_id),
            zones_bound_by(plan, opts),
        )
    scope_type, scope_id = (
        ("subnet", body.subnet_id)
        if body.subnet_id
        else ("ip_block", body.block_id) if body.block_id else ("ip_space", body.space_id)
    )
    assert scope_id is not None
    try:
        result = await commit_plan(
            db, current_user, plan, opts, scope_type=scope_type, scope_id=scope_id
        )
    except PopulateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    await db.commit()
    return {**result.as_dict(), "dns_warnings": await zone_provision_warnings(db, current_user)}


@router.get(
    "/export.pdf",
    # Declared media type, not just the wire header: FastAPI documents a bare
    # `-> Response` as application/json, so the (correctly sent)
    # application/pdf was undocumented and schema-conformance clients flagged
    # every response (schemathesis UndefinedContentType, 13/13 runs).
    # ``response_class`` rather than a ``responses={200: {"content": ...}}``
    # entry (#921): that entry MERGES with the inferred application/json, so
    # the route still declared a JSON body it never produces.
    response_class=PdfResponse,
    responses={200: {"description": "PDF IPAM report"}},
)
async def export_pdf_endpoint(
    current_user: CurrentUser,
    db: DB,
    space_id: uuid.UUID | None = Query(default=None),
    block_id: uuid.UUID | None = Query(default=None),
    subnet_id: uuid.UUID | None = Query(default=None),
    include_addresses: bool = Query(default=False),
) -> Response:
    """Print-ready PDF of an IPAM subtree (#82) — the handover / auditor
    deliverable, as opposed to ``/export``'s machine-readable formats.

    Same scope selector: exactly one of space_id / block_id / subnet_id.
    A subnet scope renders the detail report (facts + address table);
    a space or block scope renders the tree report. A subnet report
    always includes its addresses — it exists to show them — so
    ``include_addresses`` is only meaningful on the tree shape, where it
    appends a scope-wide address table. Read-gated by the IPAM
    router-level permission dependency, which asks read on spaces, blocks,
    subnets and addresses (``_IPAM_ROUTE_TYPES``, #3058).
    """
    from app.services.ipam_io.pdf import generate_ipam_pdf  # noqa: PLC0415

    if space_id is not None or block_id is not None:
        _refuse_bound_token(current_user, "a block or space report")
    data, filename = await generate_ipam_pdf(
        db,
        space_id=space_id,
        block_id=block_id,
        subnet_id=subnet_id,
        include_addresses=include_addresses,
    )
    logger.info(
        "ipam_export_pdf",
        space_id=str(space_id) if space_id else None,
        block_id=str(block_id) if block_id else None,
        subnet_id=str(subnet_id) if subnet_id else None,
        bytes=len(data),
        user=current_user.display_name,
    )
    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": content_disposition(filename)},
    )


@router.get("/export")
async def export_endpoint(
    current_user: CurrentUser,
    db: DB,
    space_id: uuid.UUID | None = Query(default=None),
    block_id: uuid.UUID | None = Query(default=None),
    subnet_id: uuid.UUID | None = Query(default=None),
    format: Literal["csv", "json", "xlsx"] = Query(default="csv"),
    include_addresses: bool = Query(default=False),
) -> Response:
    """Export a subtree. Exactly one of space_id/block_id/subnet_id must be set.

    A token bound to specific subnets exports by ``subnet_id`` only: a block
    or space export carries every subnet (and address) in it.
    """
    if space_id is not None or block_id is not None:
        _refuse_bound_token(current_user, "a block or space export")
    data, content_type, filename = await export_subtree(
        db,
        space_id=space_id,
        block_id=block_id,
        subnet_id=subnet_id,
        format=format,
        include_addresses=include_addresses,
    )
    logger.info(
        "ipam_export",
        space_id=str(space_id) if space_id else None,
        block_id=str(block_id) if block_id else None,
        subnet_id=str(subnet_id) if subnet_id else None,
        format=format,
        bytes=len(data),
        user=current_user.display_name,
    )
    return Response(
        content=data,
        media_type=content_type,
        headers={"Content-Disposition": content_disposition(filename)},
    )
