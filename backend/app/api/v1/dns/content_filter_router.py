"""Per-service content filtering (#3298).

Mounted under ``/dns`` behind the ``dns.content_filtering`` module. Gated on
the ``dns_blocklist`` permission like the blocklist routes (read for GETs);
every write is additionally SuperAdmin. The enforcement is the
existing RPZ blocklist machinery: a selected service becomes
``source = "service"`` entries on a manual blocklist, scoped by that list's
own view / server-group assignments.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import DB, CurrentUser, SuperAdmin
from app.core.agent_wake import collect_wake, dns_group_channel
from app.core.permissions import require_resource_permission
from app.models.audit import AuditLog
from app.models.dns import DNSBlockList, DNSContentFilterSelection
from app.services.api_token_scopes import token_write
from app.services.dns.content_filter import (
    catalog_services,
    get_catalog_row,
    refresh_catalog,
    sync_list_services,
)

router = APIRouter(dependencies=[Depends(require_resource_permission("dns_blocklist"))])


class FeedState(BaseModel):
    enabled: bool
    service_count: int
    fetched_at: datetime | None
    last_attempt_at: datetime | None
    last_status: str | None
    last_error: str | None


class ServiceItem(BaseModel):
    id: str
    name: str
    group: str
    domain_count: int
    #: Rules the feed carried for this service that DNS cannot express.
    skipped_rules: int


class ServiceCatalog(BaseModel):
    feed: FeedState
    services: list[ServiceItem]


class FeedUpdate(BaseModel):
    enabled: bool


class ServiceSelection(BaseModel):
    service_ids: list[str] = Field(default_factory=list, max_length=1000)


class SelectionResult(BaseModel):
    list_id: uuid.UUID
    service_ids: list[str]
    added: int
    removed: int
    updated: int
    conflicts: int


def _feed_state(row: Any) -> FeedState:
    return FeedState(
        enabled=row.enabled,
        service_count=len(row.services or []),
        fetched_at=row.fetched_at,
        last_attempt_at=row.last_attempt_at,
        last_status=row.last_status,
        last_error=row.last_error,
    )


def _audit(
    user: Any, action: str, rtype: str, rid: str, display: str, new: dict[str, Any]
) -> AuditLog:
    return AuditLog(
        user_id=user.id,
        user_display_name=user.display_name,
        auth_source=user.auth_source,
        action=action,
        resource_type=rtype,
        resource_id=rid,
        resource_display=display,
        new_value=new,
        result="success",
    )


@router.get("/content-filter/services", response_model=ServiceCatalog)
async def list_services(db: DB, _: CurrentUser) -> ServiceCatalog:
    row = await get_catalog_row(db)
    items = [
        ServiceItem(
            id=s["id"],
            name=s["name"],
            group=s["group"],
            domain_count=len(s["domains"]) + len(s["literals"]),
            skipped_rules=sum(v for k, v in s["skipped"].items() if k not in ("malformed",)),
        )
        for s in (row.services or [])
    ]
    items.sort(key=lambda i: (i.group, i.name.lower()))
    return ServiceCatalog(feed=_feed_state(row), services=items)


@router.put("/content-filter/feed", response_model=FeedState)
async def set_feed(body: FeedUpdate, db: DB, current_user: SuperAdmin) -> FeedState:
    """Turn the optional runtime download of the services feed on or off."""
    row = await get_catalog_row(db)
    changed = row.enabled != body.enabled
    row.enabled = body.enabled
    if changed:
        db.add(
            _audit(
                current_user,
                "update",
                "dns_content_filter",
                "feed",
                "Content-filter services feed",
                {"enabled": body.enabled},
            )
        )
    await db.commit()
    if body.enabled and changed and not row.services:
        # First enable: fetch now so the grid is not empty until tomorrow.
        outcome = await refresh_catalog(db)
        for gid in outcome.group_ids:
            collect_wake(dns_group_channel(gid))
    await db.refresh(row)
    return _feed_state(row)


@router.post("/content-filter/refresh", response_model=FeedState)
@token_write("Downloads the services feed from the vendor (outbound) and rewrites the catalog")
async def refresh_feed(db: DB, current_user: SuperAdmin) -> FeedState:
    row = await get_catalog_row(db)
    if not row.enabled:
        raise HTTPException(status_code=409, detail="The services feed is turned off.")
    outcome = await refresh_catalog(db)
    for gid in outcome.group_ids:
        collect_wake(dns_group_channel(gid))
    db.add(
        _audit(
            current_user,
            "refresh",
            "dns_content_filter",
            "feed",
            "Content-filter services feed",
            {"status": outcome.status, "lists_changed": outcome.lists_changed},
        )
    )
    await db.commit()
    await db.refresh(row)
    return _feed_state(row)


async def _require_manual_list(db: DB, list_id: uuid.UUID) -> DNSBlockList:
    bl = (
        await db.execute(
            select(DNSBlockList)
            .where(DNSBlockList.id == list_id)
            .options(selectinload(DNSBlockList.server_groups), selectinload(DNSBlockList.views))
        )
    ).scalar_one_or_none()
    if bl is None:
        raise HTTPException(status_code=404, detail="Blocklist not found")
    return bl


@router.get("/content-filter/blocklists/{list_id}", response_model=ServiceSelection)
async def get_selection(list_id: uuid.UUID, db: DB, _: CurrentUser) -> ServiceSelection:
    await _require_manual_list(db, list_id)
    ids = (
        (
            await db.execute(
                select(DNSContentFilterSelection.service_id)
                .where(DNSContentFilterSelection.list_id == list_id)
                .order_by(DNSContentFilterSelection.service_id)
            )
        )
        .scalars()
        .all()
    )
    return ServiceSelection(service_ids=list(ids))


@router.put("/content-filter/blocklists/{list_id}", response_model=SelectionResult)
async def set_selection(
    list_id: uuid.UUID, body: ServiceSelection, db: DB, current_user: SuperAdmin
) -> SelectionResult:
    """Replace the services selected for a blocklist and sync its entries."""
    bl = await _require_manual_list(db, list_id)
    if bl.source_type != "manual":
        raise HTTPException(
            status_code=422,
            detail="Services can only be selected on a manual blocklist, not a feed-backed one.",
        )
    row = await get_catalog_row(db)
    catalog = catalog_services(row)
    wanted = sorted(set(body.service_ids))
    existing = set(
        (
            await db.execute(
                select(DNSContentFilterSelection.service_id).where(
                    DNSContentFilterSelection.list_id == list_id
                )
            )
        )
        .scalars()
        .all()
    )
    # A service the cache no longer knows may stay selected (its last known
    # entries are kept) but a new one must exist in the catalog.
    unknown = [s for s in wanted if s not in catalog and s not in existing]
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown service id(s): {', '.join(unknown)}")
    for sid in existing - set(wanted):
        sel = (
            await db.execute(
                select(DNSContentFilterSelection).where(
                    DNSContentFilterSelection.list_id == list_id,
                    DNSContentFilterSelection.service_id == sid,
                )
            )
        ).scalar_one()
        await db.delete(sel)
    for sid in set(wanted) - existing:
        db.add(DNSContentFilterSelection(list_id=list_id, service_id=sid))
    await db.flush()
    # Deselecting a service that upstream dropped must remove its entries too,
    # so the sync sees it as no longer selected-and-gone.
    res = await sync_list_services(db, bl, catalog)
    db.add(
        _audit(
            current_user,
            "update",
            "dns_blocklist",
            str(bl.id),
            bl.name,
            {
                "content_filter_services": wanted,
                "added": res.added,
                "removed": res.removed,
            },
        )
    )
    await db.commit()
    for gid in res.group_ids:
        collect_wake(dns_group_channel(gid))
    return SelectionResult(
        list_id=bl.id,
        service_ids=wanted,
        added=res.added,
        removed=res.removed,
        updated=res.updated,
        conflicts=res.conflicts,
    )
