"""Say when a server will not apply its group's blocklists (#6052).

Assigning a list to a group with no server that renders one is refused. A
server that renders none can still be moved or added into a group that has
lists (a mixed group is allowed), where it answers for the listed names, so
every such door says so before and after the save.
"""

from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import type_level_allows
from app.drivers.dns import blocklist_capable
from app.models.auth import User
from app.models.dns import DNSBlockList, DNSServerGroup, DNSView

_NAMES_SHOWN = 5


async def unapplied_blocklist_warning(
    db: AsyncSession, user: User, group: DNSServerGroup, driver: str
) -> str | None:
    """What a ``driver`` server in ``group`` would not block, or None.

    Counts the enabled lists assigned to the group or to one of its views.
    None for a user who may not read blocklists: neither the names nor the
    existence of a list is told to them.
    """
    if blocklist_capable(driver) or not type_level_allows(user, "read", "dns_blocklist"):
        return None
    names = list(
        (
            await db.execute(
                select(DNSBlockList.name)
                .where(
                    DNSBlockList.enabled.is_(True),
                    or_(
                        DNSBlockList.server_groups.any(DNSServerGroup.id == group.id),
                        DNSBlockList.views.any(DNSView.group_id == group.id),
                    ),
                )
                .order_by(DNSBlockList.name)
            )
        )
        .scalars()
        .all()
    )
    if not names:
        return None
    shown = ", ".join(names[:_NAMES_SHOWN]) + (", and more" if len(names) > _NAMES_SHOWN else "")
    return (
        f"Group {group.name!r} has blocklists ({shown}). A {driver} server does not "
        "apply blocklists, so it will answer for the listed names."
    )
