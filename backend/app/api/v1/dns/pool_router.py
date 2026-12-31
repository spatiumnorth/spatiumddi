"""DNS Pool (GSLB-lite) CRUD.

Pools live under a zone; members live under a pool. The actual
``DNSRecord`` rows that make the pool live are owned by the pool
apply-state service and flagged with ``pool_member_id`` — this router
only manages the pool config + member roster + manual triggers.

Permission gate: ``manage_dns_pools`` on the router, and every write is
superadmin-only on top: creating a pool arms control-plane health checks
that probe its members, so pools are infrastructure rather than everyday
DNS data (#1861). The built-in "DNS Editor" role holds ``read`` on it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.deps import DB, CurrentUser, SuperAdmin
from app.core.address_text import parse_address, parse_network
from app.core.agent_wake import collect_wake, dns_group_channel
from app.core.dns_names import validate_record_owner
from app.core.permissions import require_resource_permission
from app.core.update_nulls import resolve_update_changes
from app.models.audit import AuditLog
from app.models.dns import DNSPool, DNSPoolMember, DNSZone
from app.models.ownership import Site
from app.services.api_token_scopes import token_write
from app.services.dns import technitium_api_scope
from app.services.dns.pool_apply import (
    apply_pool_state,
    member_family_refusal,
    pool_name_refusal,
    withdraw_member_records,
)
from app.services.dns.pool_health_staleness import (
    is_member_check_stale,
    member_check_age_seconds,
)
from app.services.dns.pool_publish import (
    default_pool_ttl,
    group_drivers,
    member_publish_errors,
    pool_ttl_refusal,
    pool_ttl_warning,
)
from app.services.dns.zone_synthesis import unauthored_zone_error

logger = structlog.get_logger(__name__)


async def _refuse_on_technitium_api(db: DB, group_id: uuid.UUID) -> None:
    """422 pool create / membership on an experimental technitium_api group (#1784).

    The driver writes an A/AAAA rrset one record per call; a pool's members
    collapse to one of them. Existing pools on such a group keep serving and
    show a warning on the group; only NEW pools and members are refused.
    """
    if await technitium_api_scope.group_is_technitium_api(db, group_id):
        raise technitium_api_scope.refusal(
            "DNS pools are not supported; the members of a pool collapse to a "
            "single record on the Technitium server (#1769)."
        )


router = APIRouter(
    tags=["dns-pools"],
    dependencies=[Depends(require_resource_permission("manage_dns_pools"))],
)


VALID_HC_TYPES = {"none", "tcp", "http", "https", "icmp"}
VALID_RECORD_TYPES = {"A", "AAAA"}


# ── Schemas ───────────────────────────────────────────────────────────────


def _normalise_cidrs(raw: list[str] | None) -> list[str]:
    """Canonicalise + validate a serving-scope CIDR list (issue #530)."""
    out: list[str] = []
    for c in raw or []:
        c = str(c).strip()
        if not c:
            continue
        try:
            out.append(str(parse_network(c)))
        except ValueError as exc:
            raise ValueError(f"invalid CIDR: {c}") from exc
    return out


class PoolMemberWrite(BaseModel):
    address: str
    weight: int = 1
    enabled: bool = True
    # Geo / topology-aware steering scope (issue #530). Empty CIDRs + no
    # site ⇒ default target (served to everyone, current behaviour).
    serving_cidrs: list[str] = Field(default_factory=list)
    site_id: uuid.UUID | None = None

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        v = v.strip()
        try:
            parse_address(v)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {v}") from exc
        return v

    @field_validator("serving_cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        return _normalise_cidrs(v)


class PoolMemberResponse(BaseModel):
    id: uuid.UUID
    pool_id: uuid.UUID
    address: str
    weight: int
    enabled: bool
    serving_cidrs: list[str]
    site_id: uuid.UUID | None
    # The address family does not match the pool's record type (#5333): a row
    # saved before the check existed. It is never served; fix or delete it.
    family_mismatch: bool = False
    last_check_state: str
    last_check_at: datetime | None
    last_check_error: str | None
    # The verdict is older than 3 x the pool's check interval: the health-check
    # dispatcher has stopped refreshing it, but a ``healthy`` member is still
    # served (fail-open). ``check_age_seconds`` is None when never checked (#2312).
    check_stale: bool = False
    check_age_seconds: int | None = None
    # The DNS provider did not take this member's address: it is not served,
    # whatever its check says (#7074). ``<server>: <the provider's words>``.
    publish_error: str | None = None
    consecutive_failures: int
    consecutive_successes: int
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


TCP_PORT_REQUIRED = "A TCP health check needs a target port (hc_target_port)."


class PoolWrite(BaseModel):
    name: str
    description: str = ""
    record_name: str
    record_type: str = "A"
    ttl: int = Field(default=30, ge=1, le=86400)
    enabled: bool = True
    hc_type: str = "tcp"
    # #5429 — 1-65535 as the dialog's input; the checker cannot connect to 0
    # and a port over 65535 raised out of the TCP check.
    hc_target_port: int | None = Field(default=None, ge=1, le=65535)
    hc_path: str = "/"
    hc_method: str = "GET"
    hc_verify_tls: bool = False
    hc_expected_status_codes: list[int] = Field(
        default_factory=lambda: [200, 201, 202, 204, 301, 302, 304]
    )
    hc_interval_seconds: int = Field(default=30, ge=10, le=3600)
    hc_timeout_seconds: int = Field(default=5, ge=1, le=60)
    hc_unhealthy_threshold: int = Field(default=2, ge=1, le=20)
    hc_healthy_threshold: int = Field(default=2, ge=1, le=20)
    members: list[PoolMemberWrite] | None = None

    @model_validator(mode="after")
    def _members_match_type(self) -> PoolWrite:
        for m in self.members or []:
            why = member_family_refusal(self.record_type, m.address)
            if why is not None:
                raise ValueError(why)
        return self

    @field_validator("record_type")
    @classmethod
    def _rtype(cls, v: str) -> str:
        v = v.upper()
        if v not in VALID_RECORD_TYPES:
            raise ValueError(f"record_type must be one of {sorted(VALID_RECORD_TYPES)}")
        return v

    @field_validator("record_name")
    @classmethod
    def _record_name(cls, v: str) -> str:
        # A GSLB pool renders A/AAAA rows, so its record name is a DNS owner
        # within the zone — RFC 2181 rule, permitting ``_`` / apex (issue #597).
        return validate_record_owner(v, field="record name")

    @field_validator("hc_type")
    @classmethod
    def _hctype(cls, v: str) -> str:
        v = v.lower()
        if v not in VALID_HC_TYPES:
            raise ValueError(f"hc_type must be one of {sorted(VALID_HC_TYPES)}")
        return v

    @model_validator(mode="after")
    def _tcp_needs_port(self) -> PoolWrite:
        # #5429 — the pool dialog refuses this; a check with no port can never
        # pass, so the pool would never serve its name.
        if self.hc_type == "tcp" and self.hc_target_port is None:
            raise ValueError(TCP_PORT_REQUIRED)
        return self


class PoolUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    # Renaming moves the rendered records to the new owner name (#5332).
    record_name: str | None = None
    # Accepted only to refuse a change (422) rather than drop it silently: the
    # members are addresses of one family (#5333), so a pool keeps its type.
    record_type: str | None = None
    ttl: int | None = Field(default=None, ge=1, le=86400)
    enabled: bool | None = None
    hc_type: str | None = None
    hc_target_port: int | None = Field(default=None, ge=1, le=65535)
    hc_path: str | None = None
    hc_method: str | None = None
    hc_verify_tls: bool | None = None
    hc_expected_status_codes: list[int] | None = None
    hc_interval_seconds: int | None = Field(default=None, ge=10, le=3600)
    hc_timeout_seconds: int | None = Field(default=None, ge=1, le=60)
    hc_unhealthy_threshold: int | None = Field(default=None, ge=1, le=20)
    hc_healthy_threshold: int | None = Field(default=None, ge=1, le=20)

    @field_validator("record_name")
    @classmethod
    def _record_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return validate_record_owner(v, field="record name")

    @field_validator("hc_type")
    @classmethod
    def _hctype(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.lower()
        if v not in VALID_HC_TYPES:
            raise ValueError(f"hc_type must be one of {sorted(VALID_HC_TYPES)}")
        return v


class PoolResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    zone_id: uuid.UUID
    name: str
    description: str
    record_name: str
    record_type: str
    ttl: int
    enabled: bool
    hc_type: str
    hc_target_port: int | None
    hc_path: str
    hc_method: str
    hc_verify_tls: bool
    hc_expected_status_codes: list[int]
    hc_interval_seconds: int
    hc_timeout_seconds: int
    hc_unhealthy_threshold: int
    hc_healthy_threshold: int
    next_check_at: datetime | None
    last_checked_at: datetime | None
    members: list[PoolMemberResponse]
    # Set when a server of the group refuses, or may refuse, ``ttl`` (#7074).
    ttl_warning: str | None = None
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


async def _assert_site_exists(db: DB, site_id: uuid.UUID | None) -> None:
    """404 if a member's serving-scope ``site_id`` points at no Site."""
    if site_id is None:
        return
    if await db.get(Site, site_id) is None:
        raise HTTPException(status_code=404, detail=f"Site {site_id} not found")


def _member_response(
    m: DNSPoolMember, pool: DNSPool, errors: dict[uuid.UUID, str]
) -> PoolMemberResponse:
    out = PoolMemberResponse.model_validate(m, from_attributes=True)
    out.publish_error = errors.get(m.id)
    out.check_stale = is_member_check_stale(pool, m)
    out.check_age_seconds = member_check_age_seconds(m)
    out.family_mismatch = member_family_refusal(pool.record_type, m.address) is not None
    return out


async def _pool_response(db: DB, p: DNSPool) -> PoolResponse:
    errors = await member_publish_errors(db, [p])
    drivers = await group_drivers(db, p.group_id)
    return PoolResponse(
        id=p.id,
        group_id=p.group_id,
        zone_id=p.zone_id,
        name=p.name,
        description=p.description,
        record_name=p.record_name,
        record_type=p.record_type,
        ttl=p.ttl,
        enabled=p.enabled,
        hc_type=p.hc_type,
        hc_target_port=p.hc_target_port,
        hc_path=p.hc_path,
        hc_method=p.hc_method,
        hc_verify_tls=p.hc_verify_tls,
        hc_expected_status_codes=list(p.hc_expected_status_codes or []),
        hc_interval_seconds=p.hc_interval_seconds,
        hc_timeout_seconds=p.hc_timeout_seconds,
        hc_unhealthy_threshold=p.hc_unhealthy_threshold,
        hc_healthy_threshold=p.hc_healthy_threshold,
        next_check_at=p.next_check_at,
        last_checked_at=p.last_checked_at,
        members=[_member_response(m, p, errors) for m in (p.members or [])],
        ttl_warning=pool_ttl_warning(drivers, p.ttl),
        created_at=p.created_at,
        modified_at=p.modified_at,
    )


# ── Pool CRUD ─────────────────────────────────────────────────────────────


class PoolListEntry(BaseModel):
    """Cross-zone listing row — pool metadata + zone/group context.

    Used by the top-level "DNS Pools" admin page where the operator
    isn't already in a zone's context. Members are summarised
    (counts + live count) rather than fully embedded so the
    page-of-many-pools response stays small.
    """

    id: uuid.UUID
    group_id: uuid.UUID
    group_name: str
    zone_id: uuid.UUID
    zone_name: str
    name: str
    description: str
    record_name: str
    record_type: str
    ttl: int
    enabled: bool
    hc_type: str
    hc_target_port: int | None
    hc_interval_seconds: int
    next_check_at: datetime | None
    last_checked_at: datetime | None
    member_count: int
    healthy_count: int
    enabled_count: int
    live_count: int
    ttl_warning: str | None = None
    created_at: datetime
    modified_at: datetime


@router.get("/pools", response_model=list[PoolListEntry])
async def list_all_pools(
    db: DB,
    _: CurrentUser,
    group_id: uuid.UUID | None = None,
) -> list[PoolListEntry]:
    """Cross-zone listing — every pool the user can see.

    Optional ``group_id`` filter scopes to one server group. Powers
    the top-level Pools admin page. Embeds zone + group names so the
    UI doesn't need to fetch them separately.
    """
    from app.models.dns import DNSServerGroup  # noqa: PLC0415

    stmt = select(DNSPool).order_by(DNSPool.name)
    if group_id is not None:
        stmt = stmt.where(DNSPool.group_id == group_id)
    pools = list((await db.execute(stmt)).scalars().all())
    if not pools:
        return []

    zone_ids = {p.zone_id for p in pools}
    group_ids = {p.group_id for p in pools}

    zones = (await db.execute(select(DNSZone).where(DNSZone.id.in_(zone_ids)))).scalars().all()
    zone_name_by_id = {z.id: z.name for z in zones}
    groups = (
        (await db.execute(select(DNSServerGroup).where(DNSServerGroup.id.in_(group_ids))))
        .scalars()
        .all()
    )
    group_name_by_id = {g.id: g.name for g in groups}
    errors = await member_publish_errors(db, pools)
    drivers_by_group = {gid: await group_drivers(db, gid) for gid in group_ids}

    entries: list[PoolListEntry] = []
    for p in pools:
        members = list(p.members or [])
        healthy = sum(1 for m in members if m.last_check_state == "healthy")
        enabled_n = sum(1 for m in members if m.enabled)
        # A wrong-family member is never rendered (#5333), whatever its state,
        # and one the provider refused is not in the DNS (#7074).
        live = sum(
            1
            for m in members
            if m.enabled
            and m.last_check_state == "healthy"
            and member_family_refusal(p.record_type, m.address) is None
            and m.id not in errors
        )
        entries.append(
            PoolListEntry(
                id=p.id,
                group_id=p.group_id,
                group_name=group_name_by_id.get(p.group_id, str(p.group_id)),
                zone_id=p.zone_id,
                zone_name=zone_name_by_id.get(p.zone_id, str(p.zone_id)),
                name=p.name,
                description=p.description,
                record_name=p.record_name,
                record_type=p.record_type,
                ttl=p.ttl,
                enabled=p.enabled,
                hc_type=p.hc_type,
                hc_target_port=p.hc_target_port,
                hc_interval_seconds=p.hc_interval_seconds,
                next_check_at=p.next_check_at,
                last_checked_at=p.last_checked_at,
                member_count=len(members),
                healthy_count=healthy,
                enabled_count=enabled_n,
                live_count=live,
                ttl_warning=pool_ttl_warning(drivers_by_group[p.group_id], p.ttl),
                created_at=p.created_at,
                modified_at=p.modified_at,
            )
        )
    return entries


@router.get(
    "/groups/{group_id}/zones/{zone_id}/pools",
    response_model=list[PoolResponse],
)
async def list_pools_in_zone(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, _: CurrentUser
) -> list[PoolResponse]:
    res = await db.execute(
        select(DNSPool)
        .where(DNSPool.group_id == group_id, DNSPool.zone_id == zone_id)
        .order_by(DNSPool.name)
    )
    return [await _pool_response(db, p) for p in res.scalars().all()]


@router.post(
    "/groups/{group_id}/zones/{zone_id}/pools",
    response_model=PoolResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_pool(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: PoolWrite,
    db: DB,
    user: SuperAdmin,
) -> PoolResponse:
    zone = await db.get(DNSZone, zone_id)
    if zone is None or zone.group_id != group_id:
        raise HTTPException(status_code=404, detail="Zone not found")
    await _refuse_on_technitium_api(db, group_id)
    if zone.zone_type == "forward":
        raise HTTPException(status_code=400, detail="Pools are not supported on forward zones")
    # #3838 — a pool's A/AAAA rows would be served by nobody in a secondary / stub.
    unauthored = unauthored_zone_error(zone, "pool")
    if unauthored is not None:
        raise HTTPException(status_code=422, detail=unauthored)
    # Pools render A/AAAA records, which only belong in a forward zone.
    # Reverse (in-addr.arpa / ip6.arpa) zones hold PTR records, so a pool
    # there could never render a valid record — reject it defensively
    # rather than relying on the UI picker filter alone (issue #571).
    if zone.kind == "reverse":
        raise HTTPException(status_code=400, detail="Pools are not supported on reverse zones")
    clash = await db.execute(
        select(DNSPool).where(DNSPool.zone_id == zone_id, DNSPool.record_name == body.record_name)
    )
    if clash.scalar_one_or_none():
        raise HTTPException(
            status_code=409,
            detail=f"A pool already owns the record name {body.record_name!r} in this zone",
        )

    # #4260 — the record API's rules for an A / AAAA owner, not just the general
    # one: a refused name would make BIND hold the whole zone (underscore, 422;
    # a CNAME at the name, 409).
    refusal = await pool_name_refusal(db, zone, body.record_name, body.record_type)
    if refusal is not None:
        raise HTTPException(status_code=refusal[0], detail=refusal[1])

    for m in body.members or []:
        await _assert_site_exists(db, m.site_id)

    # #7074 — the same question a record's TTL is asked, here because nobody
    # hears the refusal when the health check writes the records later.
    drivers = await group_drivers(db, group_id)
    payload = body.model_dump(exclude={"members"})
    if "ttl" not in body.model_fields_set:
        payload["ttl"] = default_pool_ttl(drivers)
    if (why := pool_ttl_refusal(drivers, payload["ttl"])) is not None:
        raise HTTPException(status_code=422, detail=why)
    pool = DNSPool(group_id=group_id, zone_id=zone_id, **payload)
    db.add(pool)
    await db.flush()

    for m in body.members or []:
        db.add(DNSPoolMember(pool_id=pool.id, **m.model_dump()))

    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.create",
            resource_type="dns_pool",
            resource_id=str(pool.id),
            resource_display=f"{pool.record_name}.{zone.name}",
            result="success",
        )
    )
    await db.commit()
    await db.refresh(pool)
    return await _pool_response(db, pool)


@router.get("/pools/{pool_id}", response_model=PoolResponse)
async def get_pool(pool_id: uuid.UUID, db: DB, _: CurrentUser) -> PoolResponse:
    pool = await db.get(DNSPool, pool_id)
    if pool is None:
        raise HTTPException(status_code=404, detail="Pool not found")
    return await _pool_response(db, pool)


async def _apply_pool_update(db: DB, pool: DNSPool, body: PoolUpdate) -> bool:
    """Set the changed fields on ``pool``; True when the rendered rrset changes.

    No commit and no reconcile: shared by ``update_pool`` and the
    all-or-nothing pool edit (#5262).
    """
    # #1563 — explicit null clears hc_target_port; null for a NOT NULL
    # column is a 422.
    payload = resolve_update_changes(
        body,
        clearable={"hc_target_port"},
        non_nullable={
            "name",
            "description",
            "record_name",
            "record_type",
            "ttl",
            "enabled",
            "hc_type",
            "hc_path",
            "hc_method",
            "hc_verify_tls",
            "hc_expected_status_codes",
            "hc_interval_seconds",
            "hc_timeout_seconds",
            "hc_unhealthy_threshold",
            "hc_healthy_threshold",
        },
    )
    new_type = payload.pop("record_type", None)
    if new_type is not None and str(new_type).upper() != pool.record_type:
        raise HTTPException(
            status_code=422,
            detail=(
                f"A pool's record type cannot be changed (it is {pool.record_type}): "
                "its members are addresses of that family. Create a new pool instead."
            ),
        )
    new_name = payload.get("record_name")
    if new_name is not None and new_name != pool.record_name:
        zone = await db.get(DNSZone, pool.zone_id)
        clash = await db.execute(
            select(DNSPool.id).where(
                DNSPool.zone_id == pool.zone_id,
                DNSPool.record_name == new_name,
                DNSPool.id != pool.id,
            )
        )
        if clash.first() is not None:
            raise HTTPException(
                status_code=409,
                detail=f"A pool already owns the record name {new_name!r} in this zone",
            )
        if zone is not None:
            refusal = await pool_name_refusal(db, zone, new_name, pool.record_type)
            if refusal is not None:
                raise HTTPException(status_code=refusal[0], detail=refusal[1])
    # #5429 — refuse a TCP check left without a port, but only when this edit
    # touches the check: a pool stored that way can still be disabled / renamed.
    if "hc_type" in payload or "hc_target_port" in payload:
        if (payload.get("hc_type", pool.hc_type) or "").lower() == "tcp" and payload.get(
            "hc_target_port", pool.hc_target_port
        ) is None:
            raise HTTPException(status_code=422, detail=TCP_PORT_REQUIRED)
    # #7074 — only a changed TTL is judged: a pool stored before the check
    # can still be renamed, disabled or have its members edited.
    if "ttl" in payload and payload["ttl"] != pool.ttl:
        why = pool_ttl_refusal(await group_drivers(db, pool.group_id), payload["ttl"])
        if why is not None:
            raise HTTPException(status_code=422, detail=why)
    # Fields the renderer reads: enabled gates every record, ttl stamps them,
    # the record name is the owner of every one.
    rrset_changed = any(
        k in payload and getattr(pool, k) != payload[k] for k in ("enabled", "ttl", "record_name")
    )
    for k, v in payload.items():
        setattr(pool, k, v)
    return rrset_changed


@router.put("/pools/{pool_id}", response_model=PoolResponse)
async def update_pool(
    pool_id: uuid.UUID, body: PoolUpdate, db: DB, user: SuperAdmin
) -> PoolResponse:
    pool = await db.get(DNSPool, pool_id)
    if pool is None:
        raise HTTPException(status_code=404, detail="Pool not found")
    old_name = pool.record_name
    rrset_changed = await _apply_pool_update(db, pool, body)
    if rrset_changed:
        # Don't wait for the next health-check tick (which skips disabled
        # pools entirely). Record ops collect_wake the group channel.
        await db.refresh(pool, ["members"])
        await apply_pool_state(db, pool)
    # #3503: audited after the reconcile, whose serial bumps must take the zone
    # row before the audit row's flush takes the audit-chain lock.
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.update",
            resource_type="dns_pool",
            resource_id=str(pool.id),
            resource_display=pool.name,
            old_value={"record_name": old_name} if pool.record_name != old_name else None,
            new_value={"record_name": pool.record_name} if pool.record_name != old_name else None,
            result="success",
        )
    )
    await db.commit()
    await db.refresh(pool)
    return await _pool_response(db, pool)


@router.delete("/pools/{pool_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_pool(pool_id: uuid.UUID, db: DB, user: SuperAdmin) -> None:
    pool = await db.get(DNSPool, pool_id)
    if pool is None:
        raise HTTPException(status_code=404, detail="Pool not found")
    # #1966 — withdraw every member's rendered record (row + delete op)
    # before the pool goes. Members and records would otherwise vanish via
    # the FK ``ON DELETE CASCADE`` with no op, and the agent would keep
    # serving every address until something else reconciled the zone.
    await withdraw_member_records(db, pool, list(pool.members))
    # #3503: audited after the reconcile, whose serial bumps must take the zone
    # row before the audit row's flush takes the audit-chain lock.
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.delete",
            resource_type="dns_pool",
            resource_id=str(pool.id),
            resource_display=pool.name,
            result="success",
        )
    )
    await db.delete(pool)
    await db.commit()


@router.post("/pools/{pool_id}/check-now", response_model=PoolResponse)
@token_write("Writes the pool's next_check_at to queue a health check, and an audit row")
async def check_pool_now(pool_id: uuid.UUID, db: DB, user: SuperAdmin) -> PoolResponse:
    """Force ``next_check_at`` to ``now`` so the next dispatcher tick fires.

    Returns the updated pool — operators see ``next_check_at`` shift
    to the past, which is a clear visual cue that the check is queued.
    """
    pool = await db.get(DNSPool, pool_id)
    if pool is None:
        raise HTTPException(status_code=404, detail="Pool not found")
    # Issue #213 — DB column is ``DateTime(timezone=True)``; using a
    # naive ``utcnow()`` here writes an implicit-UTC value that asyncpg
    # was tolerating but Postgres treats as ambiguous. Use a tz-aware
    # value to match the column type.
    pool.next_check_at = datetime.now(UTC)
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.check_now",
            resource_type="dns_pool",
            resource_id=str(pool.id),
            resource_display=pool.name,
            result="success",
        )
    )
    await db.commit()
    await db.refresh(pool)
    return await _pool_response(db, pool)


# ── Member CRUD ───────────────────────────────────────────────────────────


@router.post(
    "/pools/{pool_id}/members",
    response_model=PoolMemberResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_member(
    pool_id: uuid.UUID, body: PoolMemberWrite, db: DB, user: SuperAdmin
) -> PoolMemberResponse:
    pool = await db.get(DNSPool, pool_id)
    if pool is None:
        raise HTTPException(status_code=404, detail="Pool not found")
    await _refuse_on_technitium_api(db, pool.group_id)
    why = member_family_refusal(pool.record_type, body.address)
    if why is not None:
        raise HTTPException(status_code=422, detail=why)
    clash = await db.execute(
        select(DNSPoolMember).where(
            DNSPoolMember.pool_id == pool_id,
            DNSPoolMember.address == body.address,
        )
    )
    if clash.scalar_one_or_none():
        raise HTTPException(
            status_code=409,
            detail=f"Member with address {body.address!r} already exists",
        )
    await _assert_site_exists(db, body.site_id)
    member = DNSPoolMember(pool_id=pool_id, **body.model_dump())
    db.add(member)
    await db.flush()
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.member.add",
            resource_type="dns_pool_member",
            resource_id=str(member.id),
            resource_display=f"{member.address} → {pool.name}",
            result="success",
        )
    )
    await db.commit()
    await db.refresh(member)
    return _member_response(member, pool, {})


class PoolMemberUpdate(BaseModel):
    address: str | None = None
    weight: int | None = None
    enabled: bool | None = None
    # Geo steering scope (issue #530). ``serving_cidrs=[]`` clears the
    # CIDR list; ``site_id=null`` (explicitly present) clears the Site
    # link. Both are applied only when present in the request body
    # (tracked via ``model_fields_set``).
    serving_cidrs: list[str] | None = None
    site_id: uuid.UUID | None = None

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        try:
            parse_address(v)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {v}") from exc
        return v

    @field_validator("serving_cidrs")
    @classmethod
    def _cidrs(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return _normalise_cidrs(v)


async def _apply_member_update(
    db: DB, member: DNSPoolMember, body: PoolMemberUpdate
) -> tuple[bool, bool]:
    """Apply ``body`` to ``member`` without committing or reconciling.

    Returns ``(member_changed, geo_scope_changed)`` so the caller reconciles
    the pool and wakes the agents once. Shared by ``update_member`` and the
    all-or-nothing pool edit (#5262).
    """
    # Only a NEW address is checked: a row saved before #5333 can still be
    # disabled or re-weighted, and a re-send of its own address is no change.
    if body.address is not None and body.address != member.address:
        owner = await db.get(DNSPool, member.pool_id)
        why = member_family_refusal(owner.record_type, body.address) if owner else None
        if why is not None:
            raise HTTPException(status_code=422, detail=why)
    # ``serving_cidrs`` / ``site_id`` handled separately below (they need
    # explicit-clear semantics), so keep them out of the generic loop.
    payload: dict[str, Any] = body.model_dump(
        exclude_none=True, exclude={"serving_cidrs", "site_id"}
    )
    # Geo steering scope (issue #530) is applied separately so an
    # explicit ``serving_cidrs=[]`` / ``site_id=null`` can CLEAR the
    # scope (``exclude_none`` would drop those). Tracked via
    # ``model_fields_set``. Scope changes don't touch the rendered
    # ``DNSRecord`` rows (only their per-view placement at bundle-build
    # time), so they don't need an ``apply_pool_state`` reconcile — but
    # they DO change the rendered ConfigBundle (which geo view a member's
    # record lands in), so the agent long-poll must be woken (see the
    # ``collect_wake`` below); otherwise convergence waits up to one
    # ``WAKE_TICK_SECONDS`` safety tick (cross-cutting pattern #2).
    fields_set = body.model_fields_set
    geo_scope_changed = False
    if "site_id" in fields_set:
        await _assert_site_exists(db, body.site_id)
        if body.site_id != member.site_id:
            geo_scope_changed = True
        member.site_id = body.site_id
    if "serving_cidrs" in fields_set:
        new_cidrs = body.serving_cidrs or []
        # Compare as sets — the validator already canonicalised the input,
        # so an operator re-submitting the same list in a different order
        # (or with dupes) doesn't spuriously wake every agent in the group.
        if set(new_cidrs) != set(member.serving_cidrs or []):
            geo_scope_changed = True
        member.serving_cidrs = new_cidrs
    # Snapshot the fields the reconciler diffs on so we can decide
    # below whether to re-render the rrset. Address edits in particular
    # used to fall through silently — the DB row updated but BIND9 kept
    # serving the old IP because nothing pushed a DDNS update.
    member_changed = any(
        k in payload and getattr(member, k) != payload[k] for k in ("address", "enabled", "weight")
    )

    # Uniqueness guard on address change. The DB has
    # ``UniqueConstraint("pool_id", "address")``, so without this we'd
    # blow up with an IntegrityError on commit; nicer to surface 409.
    new_address = payload.get("address")
    address_changed = new_address is not None and new_address != member.address
    if address_changed:
        clash = await db.execute(
            select(DNSPoolMember).where(
                DNSPoolMember.pool_id == member.pool_id,
                DNSPoolMember.address == new_address,
                DNSPoolMember.id != member.id,
            )
        )
        if clash.scalar_one_or_none():
            raise HTTPException(
                status_code=409,
                detail=f"Member with address {new_address!r} already exists in this pool",
            )

    for k, v in payload.items():
        setattr(member, k, v)

    # Reset health stats when the IP itself changed — the new endpoint
    # has to earn its way back into the rrset rather than inheriting
    # the old IP's "healthy" state. ``unknown`` is the default starting
    # point already used by ``add_member``; the next health-check tick
    # will update it.
    if address_changed:
        member.last_check_state = "unknown"
        member.last_check_at = None
        member.last_check_error = None
        member.consecutive_successes = 0
        member.consecutive_failures = 0
    return member_changed, geo_scope_changed


@router.put("/pool-members/{member_id}", response_model=PoolMemberResponse)
async def update_member(
    member_id: uuid.UUID, body: PoolMemberUpdate, db: DB, user: SuperAdmin
) -> PoolMemberResponse:
    member = await db.get(DNSPoolMember, member_id)
    if member is None:
        raise HTTPException(status_code=404, detail="Pool member not found")

    member_changed, geo_scope_changed = await _apply_member_update(db, member, body)
    # Reconcile on any rrset-affecting change (address or enabled);
    # weight is advisory today but cheap to include if/when weighted
    # rendering lands. Don't make the operator wait for the next
    # health-check tick. A geo-scope-only change doesn't touch the
    # rendered ``DNSRecord`` rows (no reconcile), but it DOES shift which
    # view each record lands in at bundle-build time, so it still needs a
    # wake so the agent re-polls promptly (#358 / cross-cutting #2).
    if member_changed or geo_scope_changed:
        pool = await db.get(DNSPool, member.pool_id)
        if pool is not None:
            if member_changed:
                # ``apply_pool_state`` enqueues record ops which
                # ``collect_wake`` the group channel themselves.
                await apply_pool_state(db, pool)
            if geo_scope_changed:
                # No rrset change, so nothing above published a wake —
                # do it here. ``collect_wake`` stashes the channel; the
                # router's ``wake_publishing`` dependency publishes it
                # after this handler's ``db.commit()``.
                collect_wake(dns_group_channel(pool.group_id))

    # #3503: audited after the reconcile, whose serial bumps must take the zone
    # row before the audit row's flush takes the audit-chain lock.
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.member.update",
            resource_type="dns_pool_member",
            resource_id=str(member.id),
            resource_display=member.address,
            result="success",
        )
    )

    await db.commit()
    await db.refresh(member)
    owner = await db.get(DNSPool, member.pool_id)
    if owner is None:
        return PoolMemberResponse.model_validate(member, from_attributes=True)
    return _member_response(member, owner, await member_publish_errors(db, [owner]))


@router.delete("/pool-members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_member(member_id: uuid.UUID, db: DB, user: SuperAdmin) -> None:
    member = await db.get(DNSPoolMember, member_id)
    if member is None:
        raise HTTPException(status_code=404, detail="Pool member not found")
    # #1966 — withdraw the member's rendered record (row + delete op) while
    # the member still exists. Deleting the member first lets the
    # ``dns_record.pool_member_id`` FK cascade remove the record row without
    # any op, and the agent keeps serving the address.
    pool = await db.get(DNSPool, member.pool_id)
    if pool is not None:
        await withdraw_member_records(db, pool, [member])
    # #3503: audited after the reconcile, whose serial bumps must take the zone
    # row before the audit row's flush takes the audit-chain lock.
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.member.delete",
            resource_type="dns_pool_member",
            resource_id=str(member.id),
            resource_display=member.address,
            result="success",
        )
    )
    await db.delete(member)
    await db.commit()


class PoolMemberEdit(PoolMemberUpdate):
    id: uuid.UUID


class PoolEditWrite(BaseModel):
    """One edit of a pool and its members, applied all or nothing (#5262).

    ``pool`` carries only the changed pool fields; each ``update_members``
    entry names a member and carries only its changed fields.
    """

    pool: PoolUpdate = Field(default_factory=PoolUpdate)
    remove_member_ids: list[uuid.UUID] = Field(default_factory=list)
    update_members: list[PoolMemberEdit] = Field(default_factory=list)
    add_members: list[PoolMemberWrite] = Field(default_factory=list)


@router.put("/pools/{pool_id}/edit", response_model=PoolResponse)
async def edit_pool(
    pool_id: uuid.UUID, body: PoolEditWrite, db: DB, user: SuperAdmin
) -> PoolResponse:
    """Update a pool and its member roster in ONE transaction (#5262).

    The dialog used to send a request per change; a refused one (duplicate
    member address, vanished member) left the earlier ones saved. Any
    refusal here rolls the whole edit back.
    """
    pool = await db.get(DNSPool, pool_id)
    if pool is None:
        raise HTTPException(status_code=404, detail="Pool not found")
    await db.refresh(pool, ["members"])
    by_id = {m.id: m for m in pool.members}
    touched = [*body.remove_member_ids, *(u.id for u in body.update_members)]
    if len(set(touched)) != len(touched):
        raise HTTPException(status_code=422, detail="A member appears more than once")
    for mid in touched:
        if mid not in by_id:
            raise HTTPException(status_code=404, detail="Pool member not found")
    if body.add_members:
        await _refuse_on_technitium_api(db, pool.group_id)
    for a in body.add_members:
        why = member_family_refusal(pool.record_type, a.address)
        if why is not None:
            raise HTTPException(status_code=422, detail=why)
    # The roster this edit would leave: refuse a duplicate address up front.
    final = {m.id: m.address for m in pool.members if m.id not in set(body.remove_member_ids)}
    for u in body.update_members:
        if u.address is not None:
            final[u.id] = u.address
    addresses = [*final.values(), *(a.address for a in body.add_members)]
    for addr in addresses:
        if addresses.count(addr) > 1:
            raise HTTPException(
                status_code=409,
                detail=f"Member with address {addr!r} already exists in this pool",
            )

    old_name = pool.record_name
    rrset_changed = await _apply_pool_update(db, pool, body.pool)
    removed = [by_id[i] for i in body.remove_member_ids]
    removed_addresses = [m.address for m in removed]
    if removed:
        await withdraw_member_records(db, pool, removed)
        for m in removed:
            await db.delete(m)
        await db.flush()
        await db.refresh(pool, ["members"])
    geo_changed = False
    for u in body.update_members:
        member_changed, geo = await _apply_member_update(db, by_id[u.id], u)
        rrset_changed = rrset_changed or member_changed
        geo_changed = geo_changed or geo
    for a in body.add_members:
        await _assert_site_exists(db, a.site_id)
        db.add(DNSPoolMember(pool_id=pool.id, **a.model_dump()))
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409, detail="Member addresses clash; nothing was saved"
        ) from exc
    if rrset_changed or removed:
        await db.refresh(pool, ["members"])
        await apply_pool_state(db, pool)
    if geo_changed:
        # Not ``elif``: the reconcile above wakes the group only when it
        # queues a record op, and a weight-only change queues none (see
        # update_member, which wakes for a geo change on its own).
        collect_wake(dns_group_channel(pool.group_id))
    # #3503: audited after the reconcile (see update_pool).
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="dns.pool.update",
            resource_type="dns_pool",
            resource_id=str(pool.id),
            resource_display=pool.name,
            result="success",
            # One row stands for what used to be a row per member, so it
            # names the members by address.
            new_value={
                "members_added": [a.address for a in body.add_members],
                "members_removed": removed_addresses,
                "members_updated": [by_id[u.id].address for u in body.update_members],
                **({"record_name": pool.record_name} if pool.record_name != old_name else {}),
            },
            old_value={"record_name": old_name} if pool.record_name != old_name else None,
        )
    )
    await db.commit()
    await db.refresh(pool)
    return await _pool_response(db, pool)
