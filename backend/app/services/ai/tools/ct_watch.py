"""Operator Copilot read tools for the Certificate Transparency watch (#4735).

Both tools only read what the scheduled task already stored; neither makes an
outbound call, so they default to enabled. ``module="security.ct_watch"``
strips them when the feature module is off (NN #14). There is deliberately no
write tool: adding a domain starts sending that domain name to a third party,
which an operator should do in the console, not through a chat proposal.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ct_watch import CTWatchAllowedIssuer, CTWatchCertificate, CTWatchDomain
from app.services.ai.tools.base import register_tool
from app.services.ct_watch.engine import issuer_allowed

_MODULE = "security.ct_watch"


class FindCTWatchDomainsArgs(BaseModel):
    search: str | None = Field(default=None, description="Substring match on the domain.")
    limit: int = Field(default=50, ge=1, le=200)


@register_tool(
    name="find_ct_watch_domains",
    permission=("read", "tls_cert"),
    description=(
        "List the domains under the scheduled Certificate Transparency watch, "
        "with each one's interval, last lookup time, last error and whether "
        "its first (baseline) lookup has completed, plus the issuer allow-list. "
        "Read-only; reads stored state and does not query any CT log."
    ),
    args_model=FindCTWatchDomainsArgs,
    rows_key="domains",
    category="security",
    default_enabled=True,
    module=_MODULE,
)
async def find_ct_watch_domains(
    db: AsyncSession, user: User, args: FindCTWatchDomainsArgs
) -> dict[str, Any]:
    stmt = select(CTWatchDomain)
    if args.search:
        stmt = stmt.where(CTWatchDomain.domain.ilike(f"%{args.search.strip().lower()}%"))
    rows = (await db.execute(stmt.order_by(CTWatchDomain.domain).limit(args.limit))).scalars().all()
    patterns = [p for (p,) in (await db.execute(select(CTWatchAllowedIssuer.pattern))).all()]
    return {
        "domains": [
            {
                "id": str(r.id),
                "domain": r.domain,
                "enabled": r.enabled,
                "interval_hours": r.interval_hours,
                "baselined": r.baselined_at is not None,
                "last_checked_at": r.last_checked_at.isoformat() if r.last_checked_at else None,
                "last_success_at": r.last_success_at.isoformat() if r.last_success_at else None,
                "last_error": r.last_error,
            }
            for r in rows
        ],
        "count": len(rows),
        "allowed_issuers": sorted(patterns),
    }


class FindCTCertificatesArgs(BaseModel):
    domain_id: str | None = Field(default=None, description="Filter to one watched domain (UUID).")
    unexpected_only: bool = Field(
        default=False, description="Only certificates whose issuer is not on the allow-list."
    )
    limit: int = Field(default=50, ge=1, le=200)


@register_tool(
    name="find_ct_certificates",
    permission=("read", "tls_cert"),
    description=(
        "List certificates the Certificate Transparency watch has recorded for "
        "the watched domains: issuer, SANs, validity, when SpatiumDDI first saw "
        "it, whether it raised an alert, and whether its issuer is on the "
        "allow-list. Newest first. Read-only; does not query any CT log."
    ),
    args_model=FindCTCertificatesArgs,
    category="security",
    default_enabled=True,
    module=_MODULE,
)
async def find_ct_certificates(
    db: AsyncSession, user: User, args: FindCTCertificatesArgs
) -> dict[str, Any]:
    stmt = select(CTWatchCertificate, CTWatchDomain.domain).join(
        CTWatchDomain, CTWatchDomain.id == CTWatchCertificate.watch_domain_id
    )
    if args.domain_id:
        try:
            stmt = stmt.where(CTWatchCertificate.watch_domain_id == uuid.UUID(args.domain_id))
        except ValueError:
            return {"error": f"invalid domain_id {args.domain_id!r}"}
    patterns = [p for (p,) in (await db.execute(select(CTWatchAllowedIssuer.pattern))).all()]
    rows = (
        await db.execute(
            stmt.order_by(CTWatchCertificate.first_seen_at.desc(), CTWatchCertificate.id)
        )
    ).all()
    out = []
    for cert, domain in rows:
        allowed = issuer_allowed(cert.issuer_name, patterns)
        if args.unexpected_only and allowed:
            continue
        out.append(
            {
                "domain": domain,
                "issuer": cert.issuer_name,
                "common_name": cert.common_name,
                "sans": list(cert.sans_json or [])[:20],
                "not_before": cert.not_before.isoformat() if cert.not_before else None,
                "not_after": cert.not_after.isoformat() if cert.not_after else None,
                "first_seen_at": cert.first_seen_at.isoformat(),
                "baseline": cert.baseline,
                "alerted": cert.alerted_at is not None,
                "issuer_allowed": allowed,
            }
        )
        if len(out) >= args.limit:
            break
    return {"certificates": out, "count": len(out), "total_recorded": len(rows)}
