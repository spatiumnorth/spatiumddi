"""Which of two zones, subnets, blocks or scopes of one name is meant (#6493).

One zone name in two DNS server groups, or one range in two IP spaces, reads
the same in the request picker and in a request's text. These labels say which:
the server group and view of a zone, the IP space of the rest.

A name is given only to a viewer who may read it, as the zone pickers of IPAM
and DNS do (``frontend/src/lib/zoneLabels.ts``): anyone else gets a short id,
and only where another row they can read would look the same.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import user_has_permission
from app.models.auth import User
from app.models.dhcp import DHCPScope
from app.models.dns import DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet

#: ``x-resource`` type → the request argument that names it.
TARGET_ARGS: dict[str, str] = {
    "dns_zone": "zone_id",
    "subnet": "subnet_id",
    "ip_block": "block_id",
    "dhcp_scope": "scope_id",
}

Ref = tuple[str, uuid.UUID]


def request_target(args: dict[str, Any] | None) -> Ref | None:
    """The zone / subnet / block / scope a request's arguments name."""
    for rtype, field in TARGET_ARGS.items():
        try:
            return rtype, uuid.UUID(str((args or {})[field]))
        except (KeyError, ValueError):
            continue
    return None


def _short(value: uuid.UUID) -> str:
    return str(value)[:8]


def _tell_apart(
    wanted: set[uuid.UUID],
    drafted: list[tuple[uuid.UUID, str, list[str]]],
    noun: str,
) -> dict[uuid.UUID, str]:
    """``drafted`` is ``(id, what reads the same, the parts that tell apart)``;
    rows still alike end with their own short id."""
    alike = Counter((same, " / ".join(parts)) for _, same, parts in drafted)
    out: dict[uuid.UUID, str] = {}
    for row_id, same, parts in drafted:
        if row_id not in wanted:
            continue
        if alike[(same, " / ".join(parts))] > 1:
            parts = [*parts, f"{noun} {_short(row_id)}"]
        if parts:
            out[row_id] = " / ".join(parts)
    return out


async def _zone_labels(
    db: AsyncSession, viewer: User, wanted: set[uuid.UUID]
) -> dict[uuid.UUID, str]:
    names = select(DNSZone.name).where(DNSZone.id.in_(wanted))
    zones = [
        z
        for z in (
            await db.execute(
                select(DNSZone).where(DNSZone.name.in_(names), DNSZone.zone_type == "primary")
            )
        ).scalars()
        if z.id in wanted or user_has_permission(viewer, "read", "dns_zone", z.id)
    ]
    # Group and view names are served by the ``dns_group`` routes.
    shows = user_has_permission(viewer, "read", "dns_group")
    groups: dict[uuid.UUID, str] = {}
    views: dict[uuid.UUID, str] = {}
    if shows:
        for gid, name in (await db.execute(select(DNSServerGroup.id, DNSServerGroup.name))).all():
            groups[gid] = name
        for vid, name in (await db.execute(select(DNSView.id, DNSView.name))).all():
            views[vid] = name

    by_name: dict[str, list[DNSZone]] = {}
    for zone in zones:
        by_name.setdefault(zone.name, []).append(zone)
    drafted = []
    for name, twins in by_name.items():
        several_groups = len({z.group_id for z in twins}) > 1
        any_view = any(z.view_id for z in twins)
        for zone in twins:
            parts = []
            if shows:
                parts.append(f"server group {groups.get(zone.group_id, _short(zone.group_id))}")
            elif several_groups:
                parts.append(f"server group {_short(zone.group_id)}")
            if zone.view_id:
                if shows:
                    parts.append(f"view {views.get(zone.view_id, _short(zone.view_id))}")
                elif len(twins) > 1:
                    parts.append(f"view {_short(zone.view_id)}")
            elif len(twins) > 1 and any_view:
                parts.append("no view")
            drafted.append((zone.id, name, parts))
    return _tell_apart(wanted, drafted, "zone")


async def _network_labels(
    db: AsyncSession, viewer: User, rtype: str, wanted: set[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """Subnets, blocks and DHCP scopes: told apart by their IP space."""
    model: Any = IPBlock if rtype == "ip_block" else Subnet
    # (id, what the row is listed as, its IP space)
    rows: list[tuple[uuid.UUID, str, uuid.UUID]] = []
    if rtype == "dhcp_scope":
        query = (
            select(DHCPScope.id, DHCPScope.name, Subnet.id, Subnet.network, Subnet.space_id)
            .join(Subnet, Subnet.id == DHCPScope.subnet_id)
            .where(DHCPScope.is_active.is_(True))
        )
        for scope_id, name, subnet_id, network, space_id in (await db.execute(query)).all():
            # The network is the subnet's own data (#4384).
            readable = user_has_permission(viewer, "read", "subnet", subnet_id)
            listed = name or (str(network) if readable else f"scope {_short(scope_id)}")
            listed = f"{listed} {network}" if readable else listed
            rows.append((scope_id, listed, space_id))
    else:
        networks = select(model.network).where(model.id.in_(wanted))
        query = select(model.id, model.network, model.space_id).where(model.network.in_(networks))
        rows = [(i, str(n), s) for i, n, s in (await db.execute(query)).all()]
    rows = [r for r in rows if r[0] in wanted or user_has_permission(viewer, "read", rtype, r[0])]

    spaces = dict(
        (
            await db.execute(
                select(IPSpace.id, IPSpace.name).where(IPSpace.id.in_({r[2] for r in rows}))
            )
        )
        .tuples()
        .all()
    )
    spaces_of: dict[str, set[uuid.UUID]] = {}
    for _, listed, space_id in rows:
        spaces_of.setdefault(listed, set()).add(space_id)
    drafted = []
    for row_id, listed, space_id in rows:
        parts = []
        if space_id in spaces and user_has_permission(viewer, "read", "ip_space", space_id):
            parts.append(f"IP space {spaces[space_id]}")
        elif len(spaces_of[listed]) > 1:
            parts.append(f"IP space {_short(space_id)}")
        drafted.append((row_id, listed, parts))
    noun = {"subnet": "subnet", "ip_block": "block", "dhcp_scope": "scope"}[rtype]
    return _tell_apart(wanted, drafted, noun)


async def target_labels(db: AsyncSession, viewer: User, refs: Iterable[Ref]) -> dict[Ref, str]:
    """``viewer``'s label for each target; a target with nothing to say is left out."""
    by_type: dict[str, set[uuid.UUID]] = {}
    for rtype, row_id in refs:
        by_type.setdefault(rtype, set()).add(row_id)
    out: dict[Ref, str] = {}
    for rtype, wanted in by_type.items():
        if rtype == "dns_zone":
            labels = await _zone_labels(db, viewer, wanted)
        else:
            labels = await _network_labels(db, viewer, rtype, wanted)
        out.update({(rtype, row_id): label for row_id, label in labels.items()})
    return out
