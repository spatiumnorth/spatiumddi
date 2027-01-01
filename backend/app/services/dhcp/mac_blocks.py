"""Blocking one MAC in several DHCP server groups (New Devices and the Copilot)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.models.auth import User
from app.models.dhcp import DHCPMACBlock

_DEFAULT_DESCRIPTION = "Blocked from new-device review (#459)"


def block_in_force(block: DHCPMACBlock, now: datetime | None = None) -> bool:
    """Whether the servers are told of this block: switched on and not ended
    (the question ``config_bundle`` and the Windows sync ask)."""
    return block.enabled and (
        block.expires_at is None or block.expires_at > (now or datetime.now(UTC))
    )


async def blocks_by_group(
    db: AsyncSession, mac_address: str, group_ids: list[uuid.UUID]
) -> dict[uuid.UUID, DHCPMACBlock]:
    rows = await db.execute(
        select(DHCPMACBlock).where(
            DHCPMACBlock.mac_address == mac_address,
            DHCPMACBlock.group_id.in_(group_ids),
        )
    )
    return {row.group_id: row for row in rows.scalars().all()}


@dataclass
class BlockOutcome:
    created: list[uuid.UUID] = field(default_factory=list)
    reactivated: list[uuid.UUID] = field(default_factory=list)
    already: list[uuid.UUID] = field(default_factory=list)

    @property
    def changed(self) -> list[uuid.UUID]:
        return self.created + self.reactivated


async def put_blocks_in_force(
    db: AsyncSession,
    user: User,
    *,
    mac_address: str,
    group_ids: list[uuid.UUID],
    reason: str,
    description: str = "",
    via: str | None = None,
) -> BlockOutcome:
    """Leave the MAC blocked, with no end, in every one of ``group_ids``.

    A group with no row gets one. A row that is switched off or has ended is
    switched on again with the new reason (#7281); its note is kept unless a
    new one is given. A block in force is left as it is. The caller checks
    permission, commits, and kicks the Windows sync when anything changed.
    """
    # Deferred: the DHCP routers import this module.
    from app.api.v1.dhcp._audit import write_audit  # noqa: PLC0415

    existing = await blocks_by_group(db, mac_address, group_ids)
    now = datetime.now(UTC)
    origin = {"via": via} if via else {}
    outcome = BlockOutcome()
    for gid in group_ids:
        row = existing.get(gid)
        if row is None:
            db.add(
                DHCPMACBlock(
                    group_id=gid,
                    mac_address=mac_address,
                    reason=reason,
                    description=description or _DEFAULT_DESCRIPTION,
                    enabled=True,
                    created_by_user_id=user.id,
                    updated_by_user_id=user.id,
                )
            )
            outcome.created.append(gid)
        elif block_in_force(row, now):
            outcome.already.append(gid)
            continue
        else:
            new: dict[str, Any] = {"enabled": True, "expires_at": None, "reason": reason}
            if description:
                new["description"] = description
            old = {k: getattr(row, k) for k in new}
            changed = [k for k, v in new.items() if old[k] != v]
            if old["expires_at"] is not None:
                old["expires_at"] = old["expires_at"].isoformat()
            for k, v in new.items():
                setattr(row, k, v)
            row.updated_by_user_id = user.id
            write_audit(
                db,
                user=user,
                action="update",
                resource_type="dhcp_mac_block",
                resource_id=str(row.id),
                resource_display=mac_address,
                changed_fields=changed,
                old_value=old,
                new_value={**new, **origin},
            )
            outcome.reactivated.append(gid)
        collect_wake(dhcp_group_channel(gid))
    if outcome.created:
        write_audit(
            db,
            user=user,
            action="create",
            resource_type="dhcp_mac_block",
            resource_id=mac_address,
            resource_display=mac_address,
            new_value={
                "mac_address": mac_address,
                "blocked_groups": len(outcome.created),
                **origin,
            },
        )
    return outcome
