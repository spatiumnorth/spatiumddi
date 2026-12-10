"""Subnets served by two independent DHCP systems (#4724).

Read-only. The data is ``services.dhcp.dual_served``: SpatiumDDI DHCP groups,
Windows scopes and firewall-mirrored leases compared per subnet, a failover
pair counting as one system. Permissioned on ``subnet`` read, not on the DHCP
types: the finding is about a subnet, the IPAM subnet view shows it as a badge,
and every row is narrowed to the subnets the caller may read.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.api.deps import DB, CurrentUser
from app.core.permissions import require_permission_or_scoped, user_has_permission
from app.services.dhcp.dual_served import dual_served_findings

router = APIRouter(
    tags=["dhcp"],
    dependencies=[Depends(require_permission_or_scoped("read", "subnet"))],
)


class DualServedSide(BaseModel):
    kind: str
    system: str
    name: str
    id: uuid.UUID
    group_id: uuid.UUID | None
    ranges: list[dict[str, str]] | None
    ranges_inferred: bool
    failover_pair_with: list[str]


class DualServedConflict(BaseModel):
    kind: str
    a: str
    b: str


class DualServedSubnet(BaseModel):
    subnet_id: uuid.UUID
    network: str
    severity: Literal["range_overlap", "prefix_overlap"]
    sides: list[DualServedSide]
    conflicts: list[DualServedConflict]


class DualServedPage(BaseModel):
    total: int
    items: list[DualServedSubnet]


@router.get("/dual-served-subnets", response_model=DualServedPage)
async def list_dual_served_subnets(
    db: DB,
    user: CurrentUser,
    severity: Literal["range_overlap", "prefix_overlap"] | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Subnets two uncoordinated DHCP systems both answer for.

    ``range_overlap`` — the systems can hand out the same address;
    ``prefix_overlap`` — they share the prefix but hold disjoint or unknown
    ranges. A failover pair is one system and is never listed.
    """
    findings = [
        f
        for f in await dual_served_findings(db)
        if user_has_permission(user, "read", "subnet", f.subnet_id)
        and (severity is None or f.severity == severity)
    ]
    return {
        "total": len(findings),
        "items": [f.public() for f in findings[offset : offset + limit]],
    }


@router.get("/subnets/{subnet_id}/dual-served", response_model=DualServedSubnet | None)
async def get_subnet_dual_served(
    subnet_id: uuid.UUID, db: DB, user: CurrentUser
) -> dict[str, Any] | None:
    """The subnet's finding, or ``null`` when one system serves it."""
    if not user_has_permission(user, "read", "subnet", subnet_id):
        raise HTTPException(status_code=403, detail="Permission denied: need 'read' on 'subnet'")
    findings = await dual_served_findings(db, subnet_ids=[subnet_id])
    return findings[0].public() if findings else None
