"""Which active scopes of a DHCP server group hold addresses of a prefix (#844).

IPAM allows the same addresses in two IP spaces; one Kea server can serve them
once. The configuration bundle ships the older of two overlapping active scopes
and leaves the other out, so whatever switches a scope on, or widens the subnet
of one, asks here first.

Raw SQL for the ``&&`` cidr operator. It bypasses both the ORM soft-delete
filter, hence the explicit ``deleted_at IS NULL``, and the tenant filter: the
server serves every tenant's scopes, so the question covers them all, and
:func:`resize_overlap_refusals` decides what the caller is told.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import user_has_permission
from app.models.dhcp import DHCPScope
from app.services.tenancy import session_scope


@dataclass(frozen=True)
class OverlappingScope:
    scope_name: str
    group_name: str
    subnet_id: uuid.UUID
    network: str
    space_name: str
    tenant_id: uuid.UUID | None


async def find_overlapping_active_scopes(
    db: AsyncSession,
    group_id: uuid.UUID,
    network: str,
    *,
    exclude_subnet_ids: Collection[uuid.UUID],
    exclude_scope_id: uuid.UUID | None = None,
) -> list[OverlappingScope]:
    """The active scopes of ``group_id``, in any IP space, whose subnet overlaps
    ``network``. Inactive scopes and scopes in the Trash render nothing, so they
    do not count."""
    res = await db.execute(
        text("""
            SELECT sc.name, g.name, s.id, s.network, COALESCE(sp.name, ''), sp.tenant_id
            FROM subnet s
            JOIN dhcp_scope sc ON sc.subnet_id = s.id
            JOIN dhcp_server_group g ON g.id = sc.group_id
            LEFT JOIN ip_space sp ON sp.id = s.space_id
            WHERE sc.group_id = CAST(:gid AS uuid)
              AND NOT (sc.subnet_id = ANY(CAST(:sids AS uuid[])))
              AND sc.is_active
              AND sc.deleted_at IS NULL
              AND s.network && CAST(:net AS cidr)
              AND (CAST(:excl AS uuid) IS NULL OR sc.id != CAST(:excl AS uuid))
            ORDER BY s.network, sc.id
            """),
        {
            "gid": str(group_id),
            "sids": [str(i) for i in exclude_subnet_ids],
            "net": network,
            "excl": str(exclude_scope_id) if exclude_scope_id else None,
        },
    )
    return [
        OverlappingScope(
            scope_name=row[0] or "",
            group_name=row[1],
            subnet_id=row[2],
            network=str(row[3]),
            space_name=row[4],
            tenant_id=row[5],
        )
        for row in res.all()
    ]


async def resize_overlap_refusals(
    db: AsyncSession,
    subnet_ids: Collection[uuid.UUID],
    new_cidr: str,
    *,
    user: Any | None = None,
) -> list[str]:
    """Why the subnets ``subnet_ids`` may not become ``new_cidr`` (Resize,
    Merge): one sentence group per active scope of theirs and active scope of
    another subnet, in the same server group, that the new range overlaps.
    Either of the two would drop out of the configuration. The subnets' own
    scopes are not held against each other.

    A caller who may not read the other subnet (a tenant user and another
    tenant's IP space) is told the server group only.
    """
    group_ids = sorted(
        set(
            await db.scalars(
                select(DHCPScope.group_id).where(
                    DHCPScope.subnet_id.in_(list(subnet_ids)),
                    DHCPScope.is_active.is_(True),
                )
            )
        ),
        key=str,
    )
    tenants = session_scope(db)
    refusals: list[str] = []
    for group_id in group_ids:
        for other in await find_overlapping_active_scopes(
            db, group_id, new_cidr, exclude_subnet_ids=subnet_ids
        ):
            readable = (tenants is None or other.tenant_id in tenants) and (
                user is None or user_has_permission(user, "read", "subnet", other.subnet_id)
            )
            if readable:
                name = f" '{other.scope_name}'" if other.scope_name else ""
                space = f" (IP space '{other.space_name}')" if other.space_name else ""
                who = f"The active DHCP scope{name} of subnet {other.network}{space}"
            else:
                who = "An active DHCP scope that you cannot see"
            refusals.append(
                f"{who} is in DHCP server group '{other.group_name}', and {new_cidr} "
                "would overlap it. A Kea server serves an address once, so one of the "
                "two scopes would drop out of its configuration. Deactivate or delete "
                "one of the two scopes first; to serve both, give each IP space a DHCP "
                "server group of its own."
            )
    return list(dict.fromkeys(refusals))
