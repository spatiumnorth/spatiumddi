"""Certificate Transparency watch — domains, allow-list, certificates (#4735).

Permissions: the router gates on the ``tls_cert`` resource type (it is the
scheduled sibling of the TLS certificate monitor, #118) — read to list, write
to change. The whole router is feature-gated behind ``security.ct_watch`` at
the include site (404 when off). Every mutation writes an ``audit_log`` row
before commit (non-negotiable #4).

OFF-PREM: once a domain is added and the module is on, the scheduled task
sends that domain name to crt.sh. Nothing here sends a zone automatically;
``from-zones`` creates watches only for the zones the operator ticked.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select

from app.api.deps import DB, CurrentUser
from app.api.v1.ownership._audit import write_audit
from app.core.dns_names import validate_fqdn
from app.core.permissions import require_resource_permission, user_has_permission
from app.models.alerts import AlertRule
from app.models.ct_watch import CTWatchAllowedIssuer, CTWatchCertificate, CTWatchDomain
from app.models.dns import DNSZone
from app.services.alerts import RULE_TYPE_CT_UNEXPECTED_CERT
from app.services.api_token_scopes import token_write
from app.services.ct_watch.engine import issuer_allowed

router = APIRouter(
    tags=["ct-watch"],
    dependencies=[Depends(require_resource_permission("tls_cert"))],
)

_RESOURCE = "ct_watch"
_MAX_ZONES_PER_REQUEST = 200


def _norm_domain(value: str) -> str:
    domain = validate_fqdn(value, field="domain").lower()
    if domain.endswith((".arpa", ".local", ".internal")) or domain.endswith(".in-addr.arpa"):
        raise ValueError("reverse and local-only names are not in public CT logs")
    if "." not in domain:
        # A bare TLD would ask the CT service for every certificate under it.
        raise ValueError("watch a registrable domain such as example.com, not a bare TLD")
    return domain


# ── Schemas ─────────────────────────────────────────────────────────


class WatchDomainCreate(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    interval_hours: int = Field(default=24, ge=1, le=168)
    enabled: bool = True

    @field_validator("domain")
    @classmethod
    def _v_domain(cls, v: str) -> str:
        return _norm_domain(v)


class WatchDomainUpdate(BaseModel):
    interval_hours: int | None = Field(default=None, ge=1, le=168)
    enabled: bool | None = None


class WatchFromZones(BaseModel):
    zone_ids: list[uuid.UUID] = Field(..., min_length=1, max_length=_MAX_ZONES_PER_REQUEST)
    interval_hours: int = Field(default=24, ge=1, le=168)


class WatchDomainRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    domain: str
    enabled: bool
    interval_hours: int
    dns_zone_id: uuid.UUID | None
    next_check_at: datetime | None
    last_checked_at: datetime | None
    last_success_at: datetime | None
    baselined_at: datetime | None
    last_error: str | None
    consecutive_failures: int
    created_at: datetime
    modified_at: datetime


class WatchDomainList(BaseModel):
    items: list[WatchDomainRead]
    total: int
    limit: int
    offset: int


class AllowedIssuerCreate(BaseModel):
    pattern: str = Field(..., min_length=2, max_length=255)
    note: str | None = Field(default=None, max_length=255)

    @field_validator("pattern")
    @classmethod
    def _v_pattern(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 2:
            raise ValueError("pattern must be at least 2 characters")
        return v


class AllowedIssuerRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    pattern: str
    note: str | None
    created_at: datetime


class AllowedIssuerList(BaseModel):
    items: list[AllowedIssuerRead]
    total: int


class CertificateRead(BaseModel):
    id: uuid.UUID
    watch_domain_id: uuid.UUID
    domain: str
    ct_entry_id: int | None
    serial_number: str
    issuer_name: str
    common_name: str | None
    sans: list[str]
    not_before: datetime | None
    not_after: datetime | None
    logged_at: datetime | None
    first_seen_at: datetime
    baseline: bool
    alerted_at: datetime | None
    issuer_allowed: bool


class CertificateList(BaseModel):
    items: list[CertificateRead]
    total: int
    limit: int
    offset: int


class Summary(BaseModel):
    domains: int
    allowed_issuers: int
    certificates: int
    unexpected_certificates: int
    alert_rule_enabled: bool | None


# ── Helpers ─────────────────────────────────────────────────────────


def _audit(db: DB, user: Any, action: str, row: Any, display: str, **kw: Any) -> None:
    write_audit(
        db,
        user=user,
        action=action,
        resource_type=_RESOURCE,
        resource_id=str(row.id),
        resource_display=display,
        **kw,
    )


async def _patterns(db: DB) -> list[str]:
    return [p for (p,) in (await db.execute(select(CTWatchAllowedIssuer.pattern))).all()]


# ── Watched domains ─────────────────────────────────────────────────


@router.get("/domains", response_model=WatchDomainList)
async def list_domains(
    db: DB,
    _: CurrentUser,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str | None = Query(default=None, max_length=255),
) -> WatchDomainList:
    stmt = select(CTWatchDomain)
    if search:
        stmt = stmt.where(CTWatchDomain.domain.ilike(f"%{search.strip().lower()}%"))
    total = await db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = (
        (
            await db.execute(
                stmt.order_by(CTWatchDomain.domain.asc(), CTWatchDomain.id)
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return WatchDomainList(
        items=[WatchDomainRead.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/domains", response_model=WatchDomainRead, status_code=status.HTTP_201_CREATED)
@token_write("Adds a domain whose name is then sent to crt.sh on a schedule")
async def create_domain(body: WatchDomainCreate, db: DB, user: CurrentUser) -> WatchDomainRead:
    if await db.scalar(select(CTWatchDomain).where(CTWatchDomain.domain == body.domain)):
        raise HTTPException(status.HTTP_409_CONFLICT, f"{body.domain} is already watched")
    row = CTWatchDomain(
        domain=body.domain, interval_hours=body.interval_hours, enabled=body.enabled
    )
    db.add(row)
    await db.flush()
    _audit(
        db,
        user,
        "create",
        row,
        row.domain,
        new_value={"domain": row.domain, "interval_hours": row.interval_hours},
    )
    await db.commit()
    await db.refresh(row)
    return WatchDomainRead.model_validate(row)


@router.post("/domains/from-zones", response_model=WatchDomainList, status_code=201)
@token_write("Adds the ticked zones as domains whose names are then sent to crt.sh")
async def create_domains_from_zones(
    body: WatchFromZones, db: DB, user: CurrentUser
) -> WatchDomainList:
    """Watch the zones the operator ticked. A zone already watched, or one
    that is not a public-looking domain, is skipped; the rest are created."""
    if not user_has_permission(user, "read", "dns_zone"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "reading DNS zones is required")
    zones = (
        (
            await db.execute(
                select(DNSZone).where(DNSZone.id.in_(body.zone_ids), DNSZone.deleted_at.is_(None))
            )
        )
        .scalars()
        .all()
    )
    existing = set((await db.execute(select(CTWatchDomain.domain))).scalars().all())
    created: list[CTWatchDomain] = []
    for zone in zones:
        try:
            domain = _norm_domain(zone.name)
        except ValueError:
            continue
        if domain in existing:
            continue
        existing.add(domain)
        row = CTWatchDomain(domain=domain, interval_hours=body.interval_hours, dns_zone_id=zone.id)
        db.add(row)
        created.append(row)
    await db.flush()
    for row in created:
        _audit(
            db,
            user,
            "create",
            row,
            row.domain,
            new_value={"domain": row.domain, "dns_zone_id": str(row.dns_zone_id)},
        )
    await db.commit()
    for row in created:
        await db.refresh(row)
    return WatchDomainList(
        items=[WatchDomainRead.model_validate(r) for r in created],
        total=len(created),
        limit=len(created),
        offset=0,
    )


@router.put("/domains/{domain_id}", response_model=WatchDomainRead)
async def update_domain(
    domain_id: uuid.UUID, body: WatchDomainUpdate, db: DB, user: CurrentUser
) -> WatchDomainRead:
    row = await db.get(CTWatchDomain, domain_id)
    if row is None:
        raise HTTPException(404, "watched domain not found")
    data = body.model_dump(exclude_unset=True, exclude_none=True)
    changed = [f for f, v in data.items() if getattr(row, f) != v]
    for f in changed:
        setattr(row, f, data[f])
    if changed:
        _audit(db, user, "update", row, row.domain, changed_fields=changed, new_value=data)
        await db.commit()
        await db.refresh(row)
    return WatchDomainRead.model_validate(row)


@router.post("/domains/{domain_id}/check-now", response_model=WatchDomainRead)
@token_write("Makes a watched domain due so the next task tick queries crt.sh")
async def check_domain_now(domain_id: uuid.UUID, db: DB, user: CurrentUser) -> WatchDomainRead:
    """Make the domain due: the next 5-minute task tick looks it up (the
    lookup stays on the scheduled path, rate-limited with the others)."""
    row = await db.get(CTWatchDomain, domain_id)
    if row is None:
        raise HTTPException(404, "watched domain not found")
    row.next_check_at = datetime.now(UTC)
    _audit(db, user, "check-now", row, row.domain)
    await db.commit()
    await db.refresh(row)
    return WatchDomainRead.model_validate(row)


@router.delete("/domains/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_domain(domain_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    row = await db.get(CTWatchDomain, domain_id)
    if row is None:
        raise HTTPException(404, "watched domain not found")
    _audit(db, user, "delete", row, row.domain, old_value={"domain": row.domain})
    await db.delete(row)
    await db.commit()


# ── Allow-list ──────────────────────────────────────────────────────


@router.get("/allowed-issuers", response_model=AllowedIssuerList)
async def list_allowed_issuers(db: DB, _: CurrentUser) -> AllowedIssuerList:
    rows = (
        (
            await db.execute(
                select(CTWatchAllowedIssuer).order_by(
                    func.lower(CTWatchAllowedIssuer.pattern), CTWatchAllowedIssuer.id
                )
            )
        )
        .scalars()
        .all()
    )
    return AllowedIssuerList(
        items=[AllowedIssuerRead.model_validate(r) for r in rows], total=len(rows)
    )


@router.post("/allowed-issuers", response_model=AllowedIssuerRead, status_code=201)
@token_write("Adds an expected issuer to the CT watch allow-list")
async def create_allowed_issuer(
    body: AllowedIssuerCreate, db: DB, user: CurrentUser
) -> AllowedIssuerRead:
    if await db.scalar(
        select(CTWatchAllowedIssuer).where(
            func.lower(CTWatchAllowedIssuer.pattern) == body.pattern.lower()
        )
    ):
        raise HTTPException(status.HTTP_409_CONFLICT, "that issuer is already on the allow-list")
    row = CTWatchAllowedIssuer(pattern=body.pattern, note=body.note)
    db.add(row)
    await db.flush()
    _audit(db, user, "create", row, row.pattern, new_value={"pattern": row.pattern})
    await db.commit()
    await db.refresh(row)
    return AllowedIssuerRead.model_validate(row)


@router.delete("/allowed-issuers/{issuer_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_allowed_issuer(issuer_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    row = await db.get(CTWatchAllowedIssuer, issuer_id)
    if row is None:
        raise HTTPException(404, "allowed issuer not found")
    _audit(db, user, "delete", row, row.pattern, old_value={"pattern": row.pattern})
    await db.delete(row)
    await db.commit()


# ── Certificates ────────────────────────────────────────────────────


def _cert_read(c: CTWatchCertificate, domain: str, patterns: list[str]) -> CertificateRead:
    return CertificateRead(
        id=c.id,
        watch_domain_id=c.watch_domain_id,
        domain=domain,
        ct_entry_id=c.ct_entry_id,
        serial_number=c.serial_number,
        issuer_name=c.issuer_name,
        common_name=c.common_name,
        sans=list(c.sans_json or []),
        not_before=c.not_before,
        not_after=c.not_after,
        logged_at=c.logged_at,
        first_seen_at=c.first_seen_at,
        baseline=c.baseline,
        alerted_at=c.alerted_at,
        issuer_allowed=issuer_allowed(c.issuer_name, patterns),
    )


@router.get("/certificates", response_model=CertificateList)
async def list_certificates(
    db: DB,
    _: CurrentUser,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    watch_domain_id: uuid.UUID | None = Query(default=None),
    alerted: bool | None = Query(
        default=None, description="Only certificates that raised an alert."
    ),
) -> CertificateList:
    stmt = select(CTWatchCertificate, CTWatchDomain.domain).join(
        CTWatchDomain, CTWatchDomain.id == CTWatchCertificate.watch_domain_id
    )
    if watch_domain_id is not None:
        stmt = stmt.where(CTWatchCertificate.watch_domain_id == watch_domain_id)
    if alerted is not None:
        stmt = stmt.where(CTWatchCertificate.alerted_at.is_not(None) == alerted)
    total = await db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = (
        await db.execute(
            stmt.order_by(
                CTWatchCertificate.first_seen_at.desc(),
                CTWatchCertificate.logged_at.desc().nulls_last(),
                CTWatchCertificate.id,
            )
            .limit(limit)
            .offset(offset)
        )
    ).all()
    patterns = await _patterns(db)
    return CertificateList(
        items=[_cert_read(c, d, patterns) for c, d in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=Summary)
async def summary(db: DB, _: CurrentUser) -> Summary:
    patterns = await _patterns(db)
    issuers = (await db.execute(select(CTWatchCertificate.issuer_name))).scalars().all()
    rule = (
        await db.execute(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_CT_UNEXPECTED_CERT).limit(1)
        )
    ).scalar_one_or_none()
    return Summary(
        domains=await db.scalar(select(func.count()).select_from(CTWatchDomain)) or 0,
        allowed_issuers=len(patterns),
        certificates=len(issuers),
        unexpected_certificates=sum(1 for i in issuers if not issuer_allowed(i, patterns)),
        alert_rule_enabled=None if rule is None else rule.enabled,
    )
