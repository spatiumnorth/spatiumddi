"""What a CNAME alias of an IP address should point at (#6028).

A CNAME alias stores its target as text, written when the alias was added. When
the address is renamed or moves to another zone the text has to follow, or the
alias answers NXDOMAIN, and later the address of whatever takes the old name.
The write path (``_sync_dns_record``), the orphan restore and the drift check
share these rules.

An alias follows its address unless an operator changed its value through the
DNS record API, which the audit log records: then it points where they put it.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog


def fqdn_key(value: str) -> str:
    """A record target as DNS compares it: lower case, one trailing dot."""
    return value.strip().rstrip(".").lower() + "."


def host_names(owner: str, host_zones: Sequence[str]) -> set[str]:
    """Every name the address has: ``owner`` in each of its forward zones."""
    return {fqdn_key(f"{owner}.{z.rstrip('.')}") for z in host_zones}


def cname_alias_target(owner: str, alias_zone: str, host_zones: Sequence[str]) -> str:
    """The value a CNAME alias in ``alias_zone`` should carry: the address's
    name in that zone when it has one there, else its name in ``host_zones``'
    first (primary) zone."""
    zones = [z.rstrip(".").lower() for z in host_zones]
    zone = alias_zone.rstrip(".").lower()
    if zones and zone not in zones:
        zone = zones[0]
    return fqdn_key(f"{owner}.{zone}")


async def hand_edited_values(db: AsyncSession, record_ids: Collection[uuid.UUID]) -> set[uuid.UUID]:
    """The records among ``record_ids`` whose value an operator has edited.

    IPAM's own writes of an alias's value are not audited as a ``dns_record``
    update; only the record API's edit is.
    """
    if not record_ids:
        return set()
    res = await db.execute(
        select(AuditLog.resource_id).where(
            AuditLog.resource_type == "dns_record",
            AuditLog.resource_id.in_([str(i) for i in record_ids]),
            AuditLog.action == "update",
            AuditLog.changed_fields.contains(["value"]),
        )
    )
    return {uuid.UUID(r) for r in res.scalars().all()}
