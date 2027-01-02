"""Decommission host — preview a host's whole footprint, then remove it (#4493).

* ``GET  /ipam/host-footprint`` — read-only. Everything IPAM, DNS and DHCP hold
  for the host an address id / IP / MAC / name names, as far as the caller can
  read it (``app.services.ipam.host_footprint``).
* ``POST /ipam/host-footprint/decommission`` — removes the rows the operator
  kept ticked.

How the commit behaves, because the choices are the contract:

* **Every removal goes through the existing delete route handler** for its
  type (``delete_address``, DNS ``delete_record``, ``delete_static``,
  ``delete_mac_block``), called in-process with the caller's own user. So the
  DDNS / agent record ops, the Windows / Kea reservation push, ``collect_wake``,
  each route's audit rows and the per-route refusals (a lease mirror, an
  integration-owned record) are the ones a single delete gets. Nothing here
  deletes a row itself.
* **What can be brought back** is therefore what a single delete leaves: the
  address becomes an orphan; its own A / AAAA / PTR records are deleted (not
  trashed) and re-created by the address's Restore, its aliases wait in the
  Trash for that Restore; a DNS record removed on its own goes to the Trash;
  reservations and MAC blocks are removed outright.
* **Refuse before touching anything.** The whole request is checked first: a
  selected row the caller cannot delete (403), a row that is locked or listed
  only as removed-with-an-address (422), or one that changed or left the
  footprint since the preview (409, compared on ``modified_at``). If any is
  found, nothing runs.
* **Then per row, not all-or-nothing.** The existing handlers each commit
  their own transaction (a reservation removal has already left the process
  for the DHCP server by then), so one transaction around the lot is not
  available. A row that fails is rolled back alone and reported; the rest are
  applied. The response lists every row's outcome.
* **One correlation id.** Every audit row the request writes carries the
  request's ``request_id``; a summary row (``decommission_host``) lists what
  was removed. A caller with no request id (the Copilot apply) gets one bound.
* **Approvals.** The single-row delete routes used here are not approval-gated
  (#62), but deleting several addresses at once is (#717,
  ``bulk_delete:ip_address``). A decommission that names two or more addresses
  such a policy covers is refused whole (409) for a caller the policy binds, so
  it is no way round it; it files no change request of its own. Removing a
  *subnet* is not part of it.
* **Order.** Rows that point at the host (records, MAC blocks, loose
  reservations) go first and the address rows last, so the address delete,
  which takes its own records and reservations with it, does so last.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser
from app.api.v1.dhcp._audit import write_audit
from app.core.permissions import (
    is_effective_superadmin,
    token_scoped_resource_ids,
    user_has_permission,
)
from app.models.dhcp import DHCPStaticAssignment
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress
from app.services.api_token_scopes import token_write
from app.services.approvals.policy import match_policy
from app.services.feature_modules import is_module_enabled
from app.services.ipam.host_footprint import (
    KIND_ADDRESS,
    KIND_MAC_BLOCK,
    KIND_RECORD,
    KIND_STATIC,
    Footprint,
    FootprintItem,
    gather_footprint,
)

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["ipam"])

MAX_COMMIT_ITEMS = 500

# Permission each kind's own delete route needs, type-level (the route's gate).
_DELETE_PERMISSION = {
    KIND_RECORD: "dns_record",
    KIND_STATIC: "dhcp_static",
    KIND_MAC_BLOCK: "dhcp_mac_block",
}


class FootprintItemOut(BaseModel):
    kind: str
    id: str
    label: str
    detail: str
    relation: str
    version: str
    implicit_with: str | None
    selectable: bool
    refusal: str | None
    refusal_kind: str | None
    recoverable: bool
    context: dict[str, str]
    default_selected: bool
    warning: str | None


class FootprintResponse(BaseModel):
    items: list[FootprintItemOut]
    truncated: bool
    note: str | None


class DecommissionItemIn(BaseModel):
    kind: str
    id: uuid.UUID
    version: str = Field(description="The item's ``version`` from the preview.")


class DecommissionRequest(BaseModel):
    """The same anchor the preview took, plus what to remove."""

    address_id: uuid.UUID | None = None
    ip: str | None = None
    mac: str | None = None
    hostname: str | None = None
    items: list[DecommissionItemIn] = Field(min_length=1, max_length=MAX_COMMIT_ITEMS)


class DecommissionResult(BaseModel):
    kind: str
    id: str
    label: str
    # ``deleted`` | ``removed_with_address`` | ``remains`` | ``failed``
    status: str
    detail: str = ""


class DecommissionResponse(BaseModel):
    correlation_id: str | None
    deleted: int
    failed: int
    results: list[DecommissionResult]


def _out(item: FootprintItem) -> FootprintItemOut:
    return FootprintItemOut(
        kind=item.kind,
        id=item.id,
        label=item.label,
        detail=item.detail,
        relation=item.relation,
        version=item.version,
        implicit_with=item.implicit_with,
        selectable=item.selectable and item.implicit_with is None,
        refusal=item.refusal,
        refusal_kind=item.refusal_kind,
        recoverable=item.recoverable,
        context=item.context,
        default_selected=item.default_selected and item.selectable,
        warning=item.warning,
    )


def _refuse_bound_token(user: Any) -> None:
    """403 for an API token bound to specific subnets or zones.

    A footprint is found by MAC / name / IP across every subnet and zone, and
    its rows (and the ids a decommission names) are not scoped to one
    instance, so a bound token is refused rather than handed rows outside its
    grant. Sessions, unbound tokens and wildcard grants pass.
    """
    if any(token_scoped_resource_ids(user, rt) is not None for rt in ("subnet", "dns_zone")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "API token is bound to specific subnets or zones; a host footprint "
                "spans them all and needs a credential that is not"
            ),
        )


def _refuse(item: FootprintItem, kind: str, reason: str) -> None:
    item.selectable = False
    item.refusal = reason
    item.refusal_kind = kind


async def _annotate_permissions(db: AsyncSession, user: Any, fp: Footprint) -> None:
    """Mark every row the caller may not delete, with the route's own check."""
    # Imported here: the IPAM router includes this module at import time.
    from app.api.v1.dns.router import _enforce_zone_token_scope
    from app.api.v1.ipam.router import (
        _linked_statics_by_ip,
        _require_ip_deletable,
        _require_ip_writable,
        _static_delete_refusal,
    )

    ids = [uuid.UUID(i.id) for i in fp.items if i.kind == KIND_ADDRESS]
    rows = {
        r.id: r
        for r in (await db.execute(select(IPAddress).where(IPAddress.id.in_(ids)))).scalars()
    }

    for item in fp.items:
        if item.refusal_kind == "locked":
            continue
        if item.kind == KIND_ADDRESS:
            ip = rows.get(uuid.UUID(item.id))
            if ip is None:
                _refuse(item, "locked", "The address no longer exists.")
                continue
            try:
                await _require_ip_writable(db, user, ip)
                await _require_ip_deletable(db, user, ip)
            except HTTPException as exc:
                _refuse(item, "permission", str(exc.detail))
                continue
            # The address delete takes its reservations with it.
            linked = (await _linked_statics_by_ip(db, [ip])).get(ip.id, [])
            reason = _static_delete_refusal(user, linked, f"Address {item.label}")
            if reason:
                _refuse(item, "permission", reason)
        elif item.kind in _DELETE_PERMISSION:
            if not user_has_permission(user, "delete", _DELETE_PERMISSION[item.kind]):
                _refuse(
                    item,
                    "permission",
                    f"No delete permission on {_DELETE_PERMISSION[item.kind]}.",
                )
            elif item.kind == KIND_RECORD:
                try:
                    _enforce_zone_token_scope(user, uuid.UUID(item.context["zone_id"]), "delete")
                except HTTPException as exc:
                    _refuse(item, "permission", str(exc.detail))


async def build_footprint(
    db: AsyncSession,
    user: Any,
    *,
    address_id: uuid.UUID | None = None,
    ip: str | None = None,
    mac: str | None = None,
    hostname: str | None = None,
) -> Footprint:
    """The footprint with each row's selectability for ``user`` filled in."""
    _refuse_bound_token(user)
    fp = await gather_footprint(db, user, address_id=address_id, ip=ip, mac=mac, hostname=hostname)
    await _annotate_permissions(db, user, fp)
    return fp


@router.get("/host-footprint", response_model=FootprintResponse)
async def get_host_footprint(
    current_user: CurrentUser,
    db: DB,
    address_id: uuid.UUID | None = None,
    ip: str | None = None,
    mac: str | None = None,
    hostname: str | None = None,
) -> FootprintResponse:
    """Preview what decommissioning a host would remove. Read-only."""
    try:
        fp = await build_footprint(
            db, current_user, address_id=address_id, ip=ip, mac=mac, hostname=hostname
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    return FootprintResponse(
        items=[_out(i) for i in fp.items], truncated=fp.truncated, note=fp.note
    )


def _preflight(fp: Footprint, body: DecommissionRequest) -> list[FootprintItem]:
    """The selected rows in execution order, or the 4xx that refuses the lot."""
    by_key = {(i.kind, i.id): i for i in fp.items}
    selected: list[FootprintItem] = []
    stale: list[str] = []
    seen: set[tuple[str, str]] = set()
    for sel in body.items:
        key = (sel.kind, str(sel.id))
        if key in seen:
            continue
        seen.add(key)
        item = by_key.get(key)
        if item is None:
            stale.append(f"{sel.kind} {sel.id} (no longer part of this host)")
        elif item.version != sel.version:
            stale.append(f"{item.label} (changed since the preview)")
        else:
            selected.append(item)
    if stale:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Preview is out of date, nothing was removed: " + "; ".join(stale),
        )
    chosen = {(i.kind, i.id) for i in selected}
    denied = [i for i in selected if i.refusal_kind == "permission"]
    if denied:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Nothing was removed. " + "; ".join(f"{i.label}: {i.refusal}" for i in denied),
        )
    locked = [i for i in selected if i.refusal_kind == "locked"]
    if locked:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Nothing was removed. " + "; ".join(f"{i.label}: {i.refusal}" for i in locked),
        )
    dangling = [
        i for i in selected if i.implicit_with and (KIND_ADDRESS, i.implicit_with) not in chosen
    ]
    if dangling:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Nothing was removed. These are removed only together with their address, "
                "which is not selected: " + "; ".join(i.label for i in dangling)
            ),
        )
    order = {KIND_RECORD: 0, KIND_MAC_BLOCK: 1, KIND_STATIC: 2, KIND_ADDRESS: 3}
    return sorted(selected, key=lambda i: order.get(i.kind, 9))


async def _refuse_if_approval_required(
    db: AsyncSession, user: Any, selected: list[FootprintItem]
) -> None:
    """409 when the addresses named need two-person approval to delete together.

    The same test ``gate_or_execute`` applies to the bulk address delete (#717).
    """
    count = sum(1 for i in selected if i.kind == KIND_ADDRESS)
    if count < 2 or not await is_module_enabled(db, "governance.approvals"):
        return
    policy = await match_policy(db, "ip_address", "bulk_delete", count)
    if policy is None or (is_effective_superadmin(user) and not policy.applies_to_superadmin):
        return
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            f"Nothing was removed. An approval policy covers deleting {count} addresses at "
            "once. Delete them with bulk delete in the address list, which files the approval "
            "request, then decommission what is left of the host."
        ),
    )


async def _delete_one(db: AsyncSession, user: Any, item: FootprintItem) -> None:
    """Run the existing delete route handler for one row (raises on refusal)."""
    from app.api.v1.dhcp.mac_blocks import delete_mac_block
    from app.api.v1.dhcp.statics import delete_static
    from app.api.v1.dns.router import delete_record
    from app.api.v1.ipam.router import delete_address

    rid = uuid.UUID(item.id)
    if item.kind == KIND_ADDRESS:
        await delete_address(rid, user, db, permanent=False)
    elif item.kind == KIND_RECORD:
        await delete_record(
            uuid.UUID(item.context["group_id"]),
            uuid.UUID(item.context["zone_id"]),
            rid,
            db,
            user,
            permanent=False,
        )
    elif item.kind == KIND_STATIC:
        await delete_static(rid, db, user)
    elif item.kind == KIND_MAC_BLOCK:
        await delete_mac_block(rid, db, user)
    else:  # pragma: no cover — gather_footprint only emits the four kinds
        raise HTTPException(status_code=422, detail=f"Unknown kind {item.kind!r}")


async def decommission_host(
    db: AsyncSession,
    user: Any,
    *,
    items: list[DecommissionItemIn],
    address_id: uuid.UUID | None = None,
    ip: str | None = None,
    mac: str | None = None,
    hostname: str | None = None,
) -> DecommissionResponse:
    """Remove the selected footprint rows. Shared by the REST route and the
    Copilot ``decommission_host`` operation, so both enforce the same checks."""
    body = DecommissionRequest(
        address_id=address_id, ip=ip, mac=mac, hostname=hostname, items=items
    )
    try:
        fp = await build_footprint(
            db, user, address_id=address_id, ip=ip, mac=mac, hostname=hostname
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    selected = _preflight(fp, body)
    await _refuse_if_approval_required(db, user, selected)

    bound_here = False
    correlation_id = structlog.contextvars.get_contextvars().get("request_id")
    if not correlation_id:
        correlation_id = uuid.uuid4().hex
        structlog.contextvars.bind_contextvars(request_id=correlation_id)
        bound_here = True
    try:
        results = await _apply(db, user, fp, selected)
        deleted = sum(1 for r in results if r.status == "deleted")
        failed = sum(1 for r in results if r.status == "failed")
        anchor = next((i for i in selected if i.kind == KIND_ADDRESS), None) or selected[0]
        write_audit(
            db,
            user=user,
            action="decommission_host",
            resource_type="ip_address" if anchor.kind == KIND_ADDRESS else anchor.kind,
            resource_id=anchor.id,
            resource_display=f"Decommission host {anchor.label}",
            new_value={
                "correlation_id": str(correlation_id),
                "deleted": deleted,
                "failed": failed,
                "results": [r.model_dump() for r in results],
            },
        )
        await db.commit()
    finally:
        if bound_here:
            structlog.contextvars.unbind_contextvars("request_id")
    return DecommissionResponse(
        correlation_id=str(correlation_id), deleted=deleted, failed=failed, results=results
    )


async def _rollback(db: AsyncSession, user: Any) -> None:
    """Roll one failed row back, then reload the caller: a rollback expires every
    loaded object, and the next row's handler reads ``user.groups`` (its
    permission checks) and ``user.id`` (its audit rows) without a greenlet."""
    await db.rollback()
    await db.refresh(user)


async def _apply(
    db: AsyncSession, user: Any, fp: Footprint, selected: list[FootprintItem]
) -> list[DecommissionResult]:
    results: list[DecommissionResult] = []
    for item in selected:
        if item.implicit_with:
            continue  # taken with its address; verified below
        try:
            await _delete_one(db, user, item)
            results.append(
                DecommissionResult(kind=item.kind, id=item.id, label=item.label, status="deleted")
            )
        except HTTPException as exc:
            await _rollback(db, user)
            results.append(
                DecommissionResult(
                    kind=item.kind,
                    id=item.id,
                    label=item.label,
                    status="failed",
                    detail=str(exc.detail),
                )
            )
        except Exception as exc:  # noqa: BLE001 — one row's failure must not stop the rest
            await _rollback(db, user)
            logger.exception("decommission_host_item_failed", kind=item.kind, id=item.id)
            results.append(
                DecommissionResult(
                    kind=item.kind,
                    id=item.id,
                    label=item.label,
                    status="failed",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            )
    ok_addresses = {r.id for r in results if r.kind == KIND_ADDRESS and r.status == "deleted"}
    implicit = [i for i in selected if i.implicit_with in ok_addresses]
    if implicit:
        live_records = set(
            str(r)
            for r in (
                await db.execute(
                    select(DNSRecord.id).where(
                        DNSRecord.id.in_(
                            [uuid.UUID(i.id) for i in implicit if i.kind == KIND_RECORD]
                        )
                    )
                )
            ).scalars()
        )
        live_statics = set(
            str(r)
            for r in (
                await db.execute(
                    select(DHCPStaticAssignment.id).where(
                        DHCPStaticAssignment.id.in_(
                            [uuid.UUID(i.id) for i in implicit if i.kind == KIND_STATIC]
                        )
                    )
                )
            ).scalars()
        )
        for i in implicit:
            still = i.id in (live_records if i.kind == KIND_RECORD else live_statics)
            results.append(
                DecommissionResult(
                    kind=i.kind,
                    id=i.id,
                    label=i.label,
                    status="remains" if still else "removed_with_address",
                    detail="The address delete left this row in place." if still else "",
                )
            )
    # An address whose delete failed leaves its own rows alone.
    failed_addr = {r.id for r in results if r.kind == KIND_ADDRESS and r.status == "failed"}
    for i in selected:
        if i.implicit_with in failed_addr:
            results.append(
                DecommissionResult(
                    kind=i.kind,
                    id=i.id,
                    label=i.label,
                    status="failed",
                    detail="Its address was not removed.",
                )
            )
    return results


@router.post("/host-footprint/decommission", response_model=DecommissionResponse)
@token_write("deletes the selected host's IP, DNS record and DHCP rows")
async def decommission_host_route(
    body: DecommissionRequest, current_user: CurrentUser, db: DB
) -> DecommissionResponse:
    """Remove the ticked rows of a host's footprint through the normal delete
    paths. See the module docstring for the refuse-first, per-row semantics."""
    _refuse_bound_token(current_user)
    return await decommission_host(
        db,
        current_user,
        items=body.items,
        address_id=body.address_id,
        ip=body.ip,
        mac=body.mac,
        hostname=body.hostname,
    )


__all__ = [
    "DecommissionItemIn",
    "DecommissionResponse",
    "build_footprint",
    "decommission_host",
    "router",
]
