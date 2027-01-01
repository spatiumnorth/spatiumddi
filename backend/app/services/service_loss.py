"""A change that takes a server group's last working server asks first (#7379).

Moving, disabling or un-assigning the only server of a DNS or DHCP server group
stops the service of that group, and nothing else says so. The paths that do it
(the server PUTs, the Fleet roles PUT, the Copilot's role assignment) refuse
with a 409 unless the request carries ``acknowledge_service_loss``.

Only an agent-managed server counts: a Windows, FortiGate or cloud server keeps
what it was sent when it leaves a group. A server works when its agent has
registered and is let in, it is not being removed and, for DNS, it is enabled.
Nothing is asked for a group with no zones or active scopes.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import is_agentless
from app.models.appliance import Appliance
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.appliance.ownership import own_server_condition

#: ``detail.code`` of the 409. The UI keys its question on it.
REFUSAL_CODE = "group_left_without_server"
ACKNOWLEDGE_HINT = "Resend with acknowledge_service_loss=true to go on anyway."

_DNS_ROLES = frozenset({"dns-bind9", "dns-powerdns", "dns-technitium"})


@dataclass(frozen=True)
class ServiceLoss:
    """One group left without a working server."""

    kind: str  # "DNS" | "DHCP"
    group: str
    servers: tuple[str, ...]
    count: int  # zones, or active scopes

    def sentence(self, *, disabled: bool = False) -> str:
        names = ", ".join(repr(n) for n in self.servers)
        what = "zone" if self.kind == "DNS" else "active scope"
        counted = f"{self.count} {what}{'' if self.count == 1 else 's'}"
        if disabled:
            return (
                f"{names} is the only working server of {self.kind} server group "
                f"{self.group!r}: while it is disabled, no record change to the group's "
                f"{counted} reaches any server."
            )
        effect = (
            "stop being answered" if self.kind == "DNS" else "stop handing out and renewing leases"
        )
        return (
            f"{self.kind} server group {self.group!r} is left with no server: {names} is "
            f"the only working one there, and its {counted} {effect} until another "
            "server is in the group."
        )


def refusal(losses: Collection[ServiceLoss], *, disabled: bool = False) -> HTTPException:
    return HTTPException(
        status.HTTP_409_CONFLICT,
        detail={
            "code": REFUSAL_CODE,
            "message": " ".join(loss.sentence(disabled=disabled) for loss in losses),
            "hint": ACKNOWLEDGE_HINT,
        },
    )


async def dns_losses(db: AsyncSession, departing: Collection[DNSServer]) -> list[ServiceLoss]:
    """The groups that ``departing`` servers, as they are now, leave without one."""
    going = [
        s
        for s in departing
        if not is_agentless(s.driver)
        and s.agent_id is not None
        and not s.pending_approval
        and s.removing_at is None
    ]
    ids = {s.id for s in departing}
    losses = []
    for group_id in sorted({s.group_id for s in going}):
        others = (
            await db.scalars(
                select(DNSServer.driver).where(
                    DNSServer.group_id == group_id,
                    DNSServer.id.not_in(ids),
                    DNSServer.agent_id.is_not(None),
                    DNSServer.is_enabled.is_(True),
                    DNSServer.pending_approval.is_(False),
                    DNSServer.removing_at.is_(None),
                )
            )
        ).all()
        if any(not is_agentless(driver) for driver in others):
            continue
        zones = await db.scalar(
            select(func.count()).select_from(DNSZone).where(DNSZone.group_id == group_id)
        )
        if not zones:
            continue
        group = await db.get(DNSServerGroup, group_id)
        losses.append(
            ServiceLoss(
                "DNS",
                group.name if group else str(group_id),
                tuple(sorted(s.name for s in going if s.group_id == group_id)),
                zones,
            )
        )
    return losses


async def dhcp_losses(db: AsyncSession, departing: Collection[DHCPServer]) -> list[ServiceLoss]:
    """The DHCP twin of :func:`dns_losses`: Kea is the one agent engine."""
    going = [
        s
        for s in departing
        if s.driver == "kea"
        and s.server_group_id is not None
        and s.agent_id is not None
        and s.agent_approved
        and s.removing_at is None
    ]
    ids = {s.id for s in departing}
    losses = []
    for group_id in sorted({s.server_group_id for s in going if s.server_group_id}):
        other = await db.scalar(
            select(DHCPServer.id)
            .where(
                DHCPServer.server_group_id == group_id,
                DHCPServer.id.not_in(ids),
                DHCPServer.driver == "kea",
                DHCPServer.agent_id.is_not(None),
                DHCPServer.agent_approved.is_(True),
                DHCPServer.removing_at.is_(None),
            )
            .limit(1)
        )
        if other is not None:
            continue
        scopes = await db.scalar(
            select(func.count())
            .select_from(DHCPScope)
            .where(
                DHCPScope.group_id == group_id,
                DHCPScope.is_active.is_(True),
                DHCPScope.deleted_at.is_(None),
            )
        )
        if not scopes:
            continue
        group = await db.get(DHCPServerGroup, group_id)
        losses.append(
            ServiceLoss(
                "DHCP",
                group.name if group else str(group_id),
                tuple(sorted(s.name for s in going if s.server_group_id == group_id)),
                scopes,
            )
        )
    return losses


async def appliance_losses(
    db: AsyncSession,
    appliance: Appliance,
    *,
    roles: Collection[str],
    dns_group_id: uuid.UUID | None,
    dhcp_group_id: uuid.UUID | None,
) -> list[ServiceLoss]:
    """What saving ``roles`` and these groups on ``appliance`` takes away.

    Call before the row changes: its current roles say which services run on
    it now. A group id of None (omitted, or "(unassigned)") moves no server
    row; only dropping the role stops one then.
    """
    current = set(appliance.assigned_roles or [])
    losses: list[ServiceLoss] = []

    if current & _DNS_ROLES:
        own: Any = await own_server_condition(db, appliance, DNSServer)
        keeps_dns = bool(set(roles) & _DNS_ROLES)
        rows = (await db.scalars(select(DNSServer).where(own))).all()
        losses += await dns_losses(
            db,
            [
                s
                for s in rows
                if not keeps_dns or (dns_group_id is not None and s.group_id != dns_group_id)
            ],
        )

    if "dhcp" in current:
        own = await own_server_condition(db, appliance, DHCPServer)
        dhcp_rows = (await db.scalars(select(DHCPServer).where(own))).all()
        losses += await dhcp_losses(
            db,
            [
                s
                for s in dhcp_rows
                if "dhcp" not in roles
                or (dhcp_group_id is not None and s.server_group_id != dhcp_group_id)
            ],
        )
    return losses


__all__ = [
    "ACKNOWLEDGE_HINT",
    "REFUSAL_CODE",
    "ServiceLoss",
    "appliance_losses",
    "dhcp_losses",
    "dns_losses",
    "refusal",
]
