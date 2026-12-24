"""Nmap on-demand scan API.

Mounted at ``/api/v1/nmap``. Phase 1 surface only — no scheduled
scans, no triggers (those are tracked separately as roadmap
follow-ups). Endpoints:

* ``POST /scans`` — kick a new scan, returns the row in ``queued``
  state and dispatches a Celery task. 202 Accepted.
* ``GET /scans`` — paginated list, filterable by ``ip_address_id`` /
  ``target_ip`` / ``status``.
* ``GET /scans/{id}`` — full record (incl. raw XML on completion).
* ``GET /scans/{id}/stream`` — Server-Sent Events relaying the live
  ``raw_stdout`` buffer. Auth preferred via the ``Authorization:
  Bearer <jwt-or-api-token>`` header (the frontend consumes this
  stream with ``fetch()`` + ``ReadableStream``, which — unlike
  ``EventSource`` — can set request headers). A ``?token=`` query
  arg is still accepted as a back-compat fallback, but is
  discouraged: SECURITY (#400, M8) tokens in the URL leak via proxy
  access logs, browser history, and the ``Referer`` header.
* ``DELETE /scans/{id}`` — operator cancel; flips status to
  ``cancelled`` so the runner self-terminates on its next poll.

All endpoints gate on the ``manage_nmap_scans`` permission. The
seeded "Network Editor" builtin role gets it (see
``app.main._BUILTIN_ROLES``).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser, authenticate_bearer
from app.api.pagination import MAX_PAGE
from app.api.stream_auth import StreamAuthGuard
from app.api.token_path_scope import owner_may_know_address
from app.api.v1.probe_guard import enforce_probe_target
from app.core.celery_dispatch import dispatch
from app.core.permissions import require_permission, user_has_permission
from app.core.responses import EventStreamResponse
from app.db import get_db
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.ipam import (
    IP_STATUSES_INTEGRATION_OWNED,
    IP_STATUSES_OPERATOR_SETTABLE,
    IPAddress,
    IPSpace,
    Subnet,
)
from app.models.nmap import NmapScan
from app.services.ipam.live_address import get_live_address
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.nmap import NmapArgError, build_argv, resolve_target

from .schemas import (
    NmapScanCreate,
    NmapScanListResponse,
    NmapScanRead,
    NmapSummary,
)

logger = structlog.get_logger(__name__)

PERMISSION = "manage_nmap_scans"

router = APIRouter(tags=["nmap"])
# Each endpoint declares its own permission dep (which transitively
# requires auth). No router-level ``Depends(get_current_user)`` —
# that would 401 the SSE stream before its query-token resolver runs,
# since EventSource can't send Authorization headers.


# ── Helpers ─────────────────────────────────────────────────────────


async def _scan_ip_row_space(db: AsyncSession, scan: NmapScan) -> tuple[uuid.UUID, str] | None:
    """The (id, name) of the IP space of the IPAM row a scan was launched
    from, or None for a scan not pinned to a row (#2577). It is the space
    ``stamp-discovered`` writes into when the caller names none."""
    if scan.ip_address_id is None:
        return None
    row = (
        await db.execute(
            select(IPSpace.id, IPSpace.name)
            .join(Subnet, Subnet.space_id == IPSpace.id)
            .join(IPAddress, IPAddress.subnet_id == Subnet.id)
            .where(IPAddress.id == scan.ip_address_id)
        )
    ).first()
    return (row[0], row[1]) if row is not None else None


async def _scan_ip_row_spaces(
    db: AsyncSession, scans: list[NmapScan]
) -> dict[uuid.UUID, tuple[uuid.UUID, str]]:
    """``_scan_ip_row_space`` for a page of scans in one query, keyed by the
    pinned IP row's id (#2577). The list must carry the space: the History
    panel opens a scan with the list's copy as its initial data."""
    ids = {s.ip_address_id for s in scans if s.ip_address_id is not None}
    if not ids:
        return {}
    rows = (
        await db.execute(
            select(IPAddress.id, IPSpace.id, IPSpace.name)
            .join(Subnet, IPAddress.subnet_id == Subnet.id)
            .join(IPSpace, Subnet.space_id == IPSpace.id)
            .where(IPAddress.id.in_(ids))
        )
    ).all()
    return {r[0]: (r[1], r[2]) for r in rows}


def _to_read(row: NmapScan, *, include_raw: bool = False) -> NmapScanRead:
    summary = None
    if row.summary_json:
        try:
            summary = NmapSummary.model_validate(row.summary_json)
        except Exception:  # noqa: BLE001 — best-effort
            summary = None
    return NmapScanRead(
        id=row.id,
        target_ip=str(row.target_ip),
        ip_address_id=row.ip_address_id,
        preset=row.preset,
        port_spec=row.port_spec,
        extra_args=row.extra_args,
        status=row.status,
        started_at=row.started_at,
        finished_at=row.finished_at,
        duration_seconds=row.duration_seconds,
        exit_code=row.exit_code,
        command_line=row.command_line,
        error_message=row.error_message,
        summary=summary,
        raw_xml=row.raw_xml if include_raw else None,
        raw_stdout=row.raw_stdout if include_raw else None,
        created_by_user_id=row.created_by_user_id,
        created_at=row.created_at,
        modified_at=row.modified_at,
    )


async def _audit(
    db: AsyncSession,
    *,
    user: Any,
    action: str,
    scan_id: uuid.UUID,
    target: str,
    new_value: dict | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id if user else None,
            user_display_name=user.display_name if user else "system",
            auth_source=getattr(user, "auth_source", "local") or "local",
            action=action,
            resource_type="nmap_scan",
            resource_id=str(scan_id),
            resource_display=f"nmap:{target}",
            new_value=new_value,
        )
    )


# ── CRUD ────────────────────────────────────────────────────────────


@router.post(
    "/scans",
    response_model=NmapScanRead,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_permission("write", PERMISSION))],
)
async def create_scan(body: NmapScanCreate, db: DB, current_user: CurrentUser) -> NmapScanRead:
    # Resolve / validate target_ip + ip_address_id consistency.
    target_ip = body.target_ip.strip()
    ip_address_id = body.ip_address_id
    if ip_address_id is not None:
        ip_row = await get_live_address(db, ip_address_id)
        # An address the caller cannot read answers as an unknown id.
        if ip_row is None or not owner_may_know_address(current_user, ip_row):
            raise HTTPException(status_code=422, detail="ip_address_id not found")
        # If only ip_address_id was provided (target_ip is the IPAM
        # row's address), prefer the canonical INET form from the row.
        if not target_ip:
            target_ip = str(ip_row.address)

    if not target_ip:
        raise HTTPException(status_code=422, detail="target_ip is required")

    # Fragile-device suppression (#722) — refuse a target inside a
    # do-not-probe scope before anything is persisted or dispatched.
    # nmap targets can be a CIDR, so the check covers overlap in both
    # directions (see services/ipam/probe_policy).
    # A blocked verdict that comes back is an override that was accepted.
    probe = await enforce_probe_target(
        db,
        target=target_ip,
        tool="nmap",
        user=current_user,
        override=body.override_do_not_probe,
        action_label="Port scanning",
    )

    # Pre-validate by building the argv now — surfaces NmapArgError
    # before we persist a doomed row.
    try:
        build_argv(target_ip, body.preset, body.port_spec, body.extra_args)
        await resolve_target(target_ip)
    except NmapArgError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan = NmapScan(
        target_ip=target_ip,
        ip_address_id=ip_address_id,
        preset=body.preset,
        port_spec=body.port_spec,
        extra_args=body.extra_args,
        status="queued",
        created_by_user_id=current_user.id,
    )
    db.add(scan)
    await db.flush()
    await _audit(
        db,
        user=current_user,
        action="create",
        scan_id=scan.id,
        target=target_ip,
        new_value={
            "preset": body.preset,
            "port_spec": body.port_spec,
            "extra_args": body.extra_args,
            "target_ip": target_ip,
            # The runner reads this back: without it, a mark on the target
            # stops the scan (#6363).
            **({"override_do_not_probe": True} if probe.blocked else {}),
        },
    )
    await db.commit()
    await db.refresh(scan)

    # Dispatch celery task. Broker outage shouldn't 500 the request —
    # mirror snmp_poll_now's tolerance: log + leave row in queued so
    # the operator can re-trigger.
    try:
        from app.tasks.nmap import run_scan_task  # noqa: PLC0415

        await dispatch(run_scan_task, str(scan.id))
    except Exception as exc:  # noqa: BLE001 — broker down
        logger.warning("nmap_scan_dispatch_failed", scan_id=str(scan.id), error=str(exc))

    return _to_read(scan)


@router.get(
    "/scans",
    response_model=NmapScanListResponse,
    dependencies=[Depends(require_permission("read", PERMISSION))],
)
async def list_scans(
    db: DB,
    current_user: CurrentUser,  # noqa: ARG001 — gate handled by dep
    ip_address_id: uuid.UUID | None = Query(None),
    target_ip: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=500),
) -> NmapScanListResponse:
    base = select(NmapScan)
    if ip_address_id is not None:
        base = base.where(NmapScan.ip_address_id == ip_address_id)
    if target_ip:
        base = base.where(NmapScan.target_ip == target_ip)
    if status_filter:
        base = base.where(NmapScan.status == status_filter)

    count_stmt = select(func.count()).select_from(base.subquery())
    total = int((await db.execute(count_stmt)).scalar_one())

    stmt = (
        base.order_by(NmapScan.created_at.desc(), NmapScan.id)
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = list((await db.execute(stmt)).scalars().all())
    spaces = await _scan_ip_row_spaces(db, rows)
    items = []
    for r in rows:
        item = _to_read(r)
        pinned = spaces.get(r.ip_address_id) if r.ip_address_id is not None else None
        if pinned is not None:
            item.ip_space_id, item.ip_space_name = pinned
        items.append(item)
    return NmapScanListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get(
    "/scans/{scan_id}",
    response_model=NmapScanRead,
    dependencies=[Depends(require_permission("read", PERMISSION))],
)
async def get_scan(
    scan_id: uuid.UUID, db: DB, current_user: CurrentUser  # noqa: ARG001
) -> NmapScanRead:
    row = await db.get(NmapScan, scan_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    out = _to_read(row, include_raw=True)
    pinned = await _scan_ip_row_space(db, row)
    if pinned is not None:
        out.ip_space_id, out.ip_space_name = pinned
    return out


@router.delete(
    "/scans/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("delete", PERMISSION))],
)
async def cancel_scan(scan_id: uuid.UUID, db: DB, current_user: CurrentUser) -> None:
    """Cancel an in-flight scan or hard-delete a finished one.

    A queued / running scan is marked ``cancelled`` so the runner sees
    the state change on its next DB read and self-terminates. A scan
    in any terminal state (completed / failed / cancelled / timeout)
    is removed entirely — that's the "delete old scan" path.
    """
    # Locked, as the runner locks it to write the result: whichever comes
    # second sees what the first did.
    row = await db.get(NmapScan, scan_id, with_for_update=True)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    target = str(row.target_ip)

    if row.status in ("queued", "running"):
        row.status = "cancelled"
        if row.finished_at is None:
            row.finished_at = datetime.now(UTC)
        await _audit(
            db,
            user=current_user,
            action="cancel",
            scan_id=row.id,
            target=target,
        )
        await db.commit()
        return

    await _audit(
        db,
        user=current_user,
        action="delete",
        scan_id=row.id,
        target=target,
    )
    await db.delete(row)
    await db.commit()


@router.post(
    "/scans/bulk-delete",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_permission("delete", PERMISSION))],
)
async def bulk_delete_scans(
    body: dict[str, list[uuid.UUID]],
    db: DB,
    current_user: CurrentUser,
) -> dict[str, int]:
    """Bulk-cancel + delete N scans in a single transaction.

    Same per-row policy as the single ``DELETE`` endpoint:
    queued/running scans get marked ``cancelled`` (the runner self-
    terminates on its next DB read); terminal scans are removed.
    Returns a counter so the UI can render "deleted X / cancelled Y".
    Missing ids are silently skipped — the operator may have just
    deleted them in another tab.
    """
    scan_ids = body.get("scan_ids") or []
    if not scan_ids:
        raise HTTPException(status_code=422, detail="scan_ids must be a non-empty list")
    if len(scan_ids) > 500:
        raise HTTPException(status_code=422, detail="bulk-delete is capped at 500 scans per call")

    cancelled = 0
    deleted = 0
    now = datetime.now(UTC)
    # In one order, so two bulk calls cannot lock each other out.
    for sid in sorted(set(scan_ids)):
        row = await db.get(NmapScan, sid, with_for_update=True)
        if row is None:
            continue
        target = str(row.target_ip)
        if row.status in ("queued", "running"):
            row.status = "cancelled"
            if row.finished_at is None:
                row.finished_at = now
            await _audit(db, user=current_user, action="cancel", scan_id=row.id, target=target)
            cancelled += 1
        else:
            await _audit(db, user=current_user, action="delete", scan_id=row.id, target=target)
            await db.delete(row)
            deleted += 1
    await db.commit()
    return {"deleted": deleted, "cancelled": cancelled}


# ── Stamp alive hosts → IPAM ────────────────────────────────────────


@router.post(
    "/scans/{scan_id}/stamp-discovered",
    status_code=status.HTTP_200_OK,
)
async def stamp_discovered(
    scan_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    space_id: uuid.UUID | None = Query(
        None,
        description=(
            "IP space to stamp into. Overlapping spaces are independent "
            "(#2577), so an address that falls inside subnets of more "
            "than one space is ambiguous: without this (and without a "
            "scan pinned to an IPAM row) such hosts are skipped and "
            "listed in ``skipped_ambiguous`` rather than written into "
            "whichever space's subnet happened to match first."
        ),
    ),
) -> dict[str, Any]:
    """Stamp every alive host from a multi-host scan into IPAM.

    Mirrors the DHCP-lease IPAM mirror policy: an existing row in
    ``available`` or ``discovered`` status gets bumped to
    ``discovered`` with ``last_seen_at`` + ``last_seen_method='nmap'``;
    rows owned by an integration or carrying an operator-set status
    only get the ``last_seen`` stamp (status is left alone). New rows
    land as ``discovered``. IPs that don't fall inside any known
    subnet are skipped — there's no obvious place to put them.

    Space context (#2577): the target space is ``space_id`` when
    given, else the space of the IPAM row the scan was launched from
    (``scan.ip_address_id``). With neither, a host whose address sits
    in subnets of two or more spaces is skipped as ambiguous — the
    scan alone cannot say which network it swept.

    Permission gate: the user must be able to write IPAM
    (``ip_address`` write). This is intentionally a different gate
    from ``manage_nmap_scans`` because the action mutates IPAM, not
    nmap state.
    """
    from sqlalchemy import func as sa_func

    # The action mutates IPAM rows, so gate on ip_address write
    # rather than the manage_nmap_scans permission. Operators with
    # only nmap-read shouldn't be able to seed IPAM by side-effect.
    if not user_has_permission(current_user, "write", "ip_address"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: need 'write' on 'ip_address'",
        )

    scan = await db.get(NmapScan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    summary = scan.summary_json or {}
    hosts: list[dict[str, Any]] = summary.get("hosts") or []
    # ``[]`` is a sweep that found nothing: stamps nothing, not an error.
    if summary.get("hosts") is None:
        raise HTTPException(
            status_code=422,
            detail=(
                "Scan has no multi-host result to stamp — "
                "this action only applies to CIDR / subnet sweeps."
            ),
        )

    space_used: dict[str, Any] | None = None
    if space_id is not None:
        chosen = await db.get(IPSpace, space_id)
        if chosen is None:
            raise HTTPException(status_code=422, detail="space_id not found")
        space_used = {"id": str(chosen.id), "name": chosen.name, "source": "requested"}
    else:
        pinned = await _scan_ip_row_space(db, scan)
        if pinned is not None:
            space_used = {"id": str(pinned[0]), "name": pinned[1], "source": "scan_ip_row"}
    context_space_id: uuid.UUID | None = (
        uuid.UUID(space_used["id"]) if space_used is not None else None
    )

    now = datetime.now(UTC)
    created = 0
    bumped = 0  # status flipped to discovered
    refreshed = 0  # last_seen stamped, status preserved
    skipped_no_subnet = 0
    skipped_no_reply = 0
    skipped_address: list[str] = []
    skipped_ambiguous: list[str] = []
    counted_subnets: list[uuid.UUID] = []  # rows that now count toward utilization

    for host in hosts:
        if host.get("host_state") != "up":
            continue
        addr = host.get("address")
        if not addr:
            continue
        # A -Pn scan lists silent addresses as up; they were not seen.
        if host.get("replied") is False:
            skipped_no_reply += 1
            continue
        try:
            # Validate the address parses as IP — nmap can in theory
            # emit hostnames here for resolved targets, which the INET
            # cast would reject. Skip with a record so the UI can show.
            import ipaddress

            ipaddress.ip_address(addr)
        except (ValueError, TypeError):
            skipped_address.append(str(addr))
            continue

        # Never take the first containing subnet across spaces (#2577):
        # overlapping spaces are independent, so that would write the
        # host into an arbitrary network's IPAM.
        subnet_q = select(Subnet).where(Subnet.network.op(">>=")(sa_func.inet(addr)))
        if context_space_id is not None:
            subnet_q = subnet_q.where(Subnet.space_id == context_space_id)
        candidates = list(
            (await db.execute(subnet_q.order_by(sa_func.masklen(Subnet.network).desc()))).scalars()
        )
        if not candidates:
            skipped_no_subnet += 1
            continue
        if len({c.space_id for c in candidates}) > 1:
            skipped_ambiguous.append(str(addr))
            continue
        subnet = candidates[0]

        ipam_res = await db.execute(
            select(IPAddress).where(
                IPAddress.subnet_id == subnet.id,
                IPAddress.address == addr,
            )
        )
        row = ipam_res.scalar_one_or_none()
        if row is None:
            db.add(
                IPAddress(
                    subnet_id=subnet.id,
                    address=addr,
                    status="discovered",
                    last_seen_at=now,
                    last_seen_method="nmap",
                    created_by_user_id=current_user.id,
                )
            )
            created += 1
            counted_subnets.append(subnet.id)
            continue

        # Existing row policy:
        #   - available / discovered → bump to discovered + stamp
        #   - integration-owned (dhcp / k8s / proxmox / …) → stamp only
        #   - operator-set (allocated / reserved / …) → stamp only
        #   - placeholder rows (network / broadcast) → skip entirely
        if row.status in ("network", "broadcast"):
            continue
        row.last_seen_at = now
        row.last_seen_method = "nmap"
        if row.status in ("available", "discovered"):
            if row.status != "discovered":
                row.status = "discovered"
                bumped += 1
                counted_subnets.append(subnet.id)
            else:
                refreshed += 1
        elif (
            row.status in IP_STATUSES_INTEGRATION_OWNED
            or row.status in IP_STATUSES_OPERATOR_SETTABLE
        ):
            refreshed += 1
        else:
            refreshed += 1

    # A ``discovered`` row counts toward utilization (an ``available`` one
    # does not), so the touched subnets' and blocks' figures follow (#3320).
    await recount_subnets_and_blocks(db, counted_subnets)

    await _audit(
        db,
        user=current_user,
        action="stamp_discovered",
        scan_id=scan.id,
        target=str(scan.target_ip),
        new_value={
            "created": created,
            "bumped": bumped,
            "refreshed": refreshed,
            "skipped_no_subnet": skipped_no_subnet,
            "skipped_no_reply": skipped_no_reply,
            "skipped_addresses": skipped_address[:50],
            "skipped_ambiguous": skipped_ambiguous[:50],
            "space_id": str(context_space_id) if context_space_id else None,
            "space_source": space_used["source"] if space_used else None,
        },
    )
    await db.commit()
    return {
        "created": created,
        "bumped": bumped,
        "refreshed": refreshed,
        "skipped_no_subnet": skipped_no_subnet,
        "skipped_no_reply": skipped_no_reply,
        "skipped_addresses": skipped_address,
        "skipped_ambiguous": skipped_ambiguous,
        # Which space the hosts were stamped into, and why: ``requested``
        # (``space_id``), ``scan_ip_row`` (the space of the IPAM row the scan
        # was launched from), or ``None`` — no single space, so a host found
        # in subnets of more than one space was skipped (#2577).
        "space_used": space_used,
    }


# ── SSE stream ──────────────────────────────────────────────────────


def _extract_stream_token(request: Request, query_token: str | None) -> str:
    """Resolve the SSE auth token, preferring the Authorization header.

    SECURITY (#400, M8): the live nmap stream is consumed by the
    frontend with ``fetch()`` + ``ReadableStream`` (not
    ``EventSource``), so the access token now rides the standard
    ``Authorization: Bearer <token>`` header where it never lands in
    a URL — keeping it out of nginx/proxy access logs, browser
    history, and the ``Referer`` header. The legacy ``?token=`` query
    arg is still honoured as a fallback so older clients / bookmarked
    URLs keep working, but the header takes precedence.
    """
    auth = request.headers.get("Authorization") or request.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        header_token = auth[len("bearer ") :].strip()
        if header_token:
            return header_token
    if query_token:
        return query_token
    raise HTTPException(status_code=401, detail="Missing authentication token")


async def _resolve_user_from_query_token(db: AsyncSession, token: str, request: Request) -> User:
    """Validate a JWT or API token presented to the SSE endpoint.

    The token is sourced by :func:`_extract_stream_token` (header
    preferred, ``?token=`` query arg as a back-compat fallback), so the
    ``get_current_user`` dependency — wired to the Bearer extractor — can't
    be used directly; the same checks run through
    :func:`app.api.deps.authenticate_bearer` instead (session, account
    state, password-change gate, API-token scopes against this path).
    """
    return await authenticate_bearer(db, token, request)


@router.get(
    "/scans/{scan_id}/stream",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # leaving the route declaring a JSON body it never produces.
    response_class=EventStreamResponse,
    responses={200: {"description": "Server-sent event stream of scan progress"}},
)
async def stream_scan(
    scan_id: uuid.UUID,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    token: Annotated[str | None, Query()] = None,
) -> StreamingResponse:
    """Server-Sent Events relay for a running scan.

    SECURITY (#400, M8): auth is preferred via the ``Authorization:
    Bearer`` header (the frontend uses ``fetch()`` + ``ReadableStream``
    so the token stays out of the URL). The ``?token=`` query arg is
    accepted only as a back-compat fallback. Each ``data:`` frame
    carries one line of nmap stdout. On terminal status we emit one
    final ``event: done`` frame and close.
    """
    resolved_token = _extract_stream_token(request, token)
    user = await _resolve_user_from_query_token(db, resolved_token, request)
    if not user_has_permission(user, "read", PERMISSION):
        raise HTTPException(status_code=403, detail="Permission denied")

    row = await db.get(NmapScan, scan_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Re-validated on a bounded cadence while the scan streams; the stream
    # ends once the caller is signed out, disabled or loses the permission.
    guard = StreamAuthGuard(request, permission=("read", PERMISSION), credential=resolved_token)

    async def _event_stream() -> Any:
        # Re-import inside the coroutine so the streaming generator
        # owns its own engine — the request session is closed as soon
        # as FastAPI returns the StreamingResponse.
        from app.services.nmap.runner import (  # noqa: PLC0415
            STREAM_CAP_SECONDS,
            stream_scan_lines,
        )

        # Initial heartbeat so the browser knows the connection is open.
        yield ": connected\n\n"
        deadline = time.monotonic() + STREAM_CAP_SECONDS
        try:
            async for line in stream_scan_lines(scan_id, poll_interval=0.5):
                if not await guard.still_authorized():
                    return
                if time.monotonic() > deadline:
                    yield "event: done\ndata: timeout\n\n"
                    return
                if line.startswith("__DONE__:"):
                    final_status = line[len("__DONE__:") :].strip()
                    yield f"event: done\ndata: {final_status}\n\n"
                    return
                # SSE ``data:`` frames must not contain raw newlines.
                payload = line.rstrip("\n").rstrip("\r")
                # Skip empty heartbeat lines from nmap (rare but
                # possible mid-stats); send a comment so the connection
                # stays warm without polluting the visible stream.
                if not payload:
                    yield ": tick\n\n"
                    continue
                yield f"data: {payload}\n\n"
        except asyncio.CancelledError:
            # Client disconnected — exit quietly.
            return

    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
        # SECURITY (#400, M8): defence-in-depth for any back-compat
        # ``?token=`` callers — never leak the request URL (which may
        # still carry the token) onward via the Referer header.
        "Referrer-Policy": "no-referrer",
    }
    return StreamingResponse(_event_stream(), media_type="text/event-stream", headers=headers)


__all__ = ["router"]
