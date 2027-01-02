"""Time-bound grant helpers — issue #65.

Shared by the auth dependency (which stashes the caller's live grants on
``User._active_time_bound_grants``), the permission helper (which unions
those grants over the static role grants), and the expiry sweep.

:func:`load_user_with_grants` is the one way to load a user whose rights are
to be checked anywhere else: a task, a replayed change, a second principal
inside a request. A user loaded with a plain ``select`` carries no grants,
so every check answers as if they had none (#6875).

The two predicates here reuse the exact matching semantics from
``app.core.permissions`` so a temporary grant evaluates identically to a
static role permission with the same triple.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.permissions import (
    _action_matches,
    _resource_id_matches,
    _resource_type_matches,
)
from app.models.auth import Group, User
from app.models.time_bound_grant import TimeBoundGrant


async def load_active_grants_for_groups(
    db: AsyncSession, group_ids: Sequence[uuid.UUID]
) -> list[TimeBoundGrant]:
    """Return every live time-bound grant for the given groups.

    "Live" = ``revoked_at IS NULL`` AND ``expires_at > now()``. The
    ``expires_at`` filter is belt-and-suspenders: it makes expiry effective
    immediately at request time even before the 60 s sweep flips
    ``revoked_at``. Covered by ``ix_time_bound_grant_live``.

    Returns an empty list when ``group_ids`` is empty so callers can stash it
    unconditionally.
    """
    if not group_ids:
        return []
    now = datetime.now(UTC)
    stmt = (
        select(TimeBoundGrant)
        .where(TimeBoundGrant.group_id.in_(group_ids))
        .where(TimeBoundGrant.revoked_at.is_(None))
        .where(TimeBoundGrant.expires_at > now)
    )
    return list((await db.execute(stmt)).scalars().all())


async def load_user_with_grants(db: AsyncSession, user_id: uuid.UUID) -> User | None:
    """``user_id`` with what a permission check reads: groups, their roles and
    the groups' live time-bound grants, all as they are now.

    For every user who is not the one signed in to the request (``app.api.deps``
    loads that one). ``populate_existing`` re-reads a user the session already
    holds, so a group they have left does not keep counting. A disabled user is
    returned too: the caller decides, and ``user_has_permission`` refuses them.
    API-token narrowing is not loaded here; it belongs to the request that
    presented the token, and an instance the session already holds keeps it.
    """
    user = (
        await db.execute(
            select(User)
            .options(selectinload(User.groups).selectinload(Group.roles))
            .where(User.id == user_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if user is not None:
        user._active_time_bound_grants = await load_active_grants_for_groups(
            db, [g.id for g in user.groups]
        )
    return user


def grant_matches(
    grant: TimeBoundGrant,
    action: str,
    resource_type: str,
    resource_id: str | None,
) -> bool:
    """Whether ``grant`` covers the requested ``(action, resource_type,
    resource_id)`` triple — same predicates a static role permission uses."""
    if not _action_matches(grant.action, action):
        return False
    if not _resource_type_matches(grant.resource_type, resource_type):
        return False
    if not _resource_id_matches(grant.resource_id, resource_id):
        return False
    return True
