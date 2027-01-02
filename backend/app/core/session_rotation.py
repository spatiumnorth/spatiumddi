"""Refresh-rotation grace window (#2941).

``POST /auth/refresh`` rotates a session: the old ``UserSession`` row is
revoked and a successor is minted. The tabs of one browser share the
HttpOnly refresh cookie, and each holds an access token whose ``jti`` names
the session it was minted for. Without a grace window, one tab's refresh
kills every other tab's access token on the spot, and two tabs refreshing
at the same moment race on the one cookie: the loser gets a 401 and the
console sends the operator to ``/login``.

So for :data:`ROTATION_GRACE` after a rotation, the rotated-away session
stands for its successor:

* a refresh presenting the rotated cookie is answered with the SAME
  successor (a new access token for it), never a third session;
* an access token naming the rotated session is accepted as the successor.

The grace follows ONLY a rotation. A row records that it was revoked by
rotation in ``rotated_at`` + ``rotated_to_id``, which nothing else writes.
Every other revocation (logout, an admin's force-logout, a password change,
disabling the account, unlinking a provider) flips ``revoked`` on the LIVE
row, which has no ``rotated_at``, so the walk below stops there and refuses
at once. Revoking the successor therefore also ends the grace of every row
that rotated into it: the grace never outlives the session it points to.

A rotation and a revocation take the same per-user lock
(:func:`lock_user_rotations`), so no successor appears while one session, or
all of an account's, is being revoked.
"""

from __future__ import annotations

import uuid
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Final

#: How long a rotated-away session keeps standing for its successor. Long
#: enough for a concurrent refresh from another tab, and for requests already
#: in flight with the old access token, to land; short enough that a cookie
#: or token captured from a rotated session is useless almost at once.
ROTATION_GRACE: Final[timedelta] = timedelta(seconds=10)

# A chain longer than this inside one grace window is not tabs racing.
_MAX_HOPS: Final[int] = 4


def in_rotation_grace(session: Any, now: datetime) -> bool:
    """True when ``session`` was revoked by a rotation within the window."""
    rotated_at = session.rotated_at
    return (
        bool(session.revoked)
        and rotated_at is not None
        and session.rotated_to_id is not None
        and timedelta(0) <= now - rotated_at <= ROTATION_GRACE
    )


async def rotation_successor(db: Any, session: Any, now: datetime) -> Any:
    """The session a revoked row stands for, or ``None``.

    ``session`` itself when it is not revoked. For a row revoked by a
    rotation within :data:`ROTATION_GRACE`, the successor, followed while it
    too was rotated within its own window. ``None`` for any other
    revocation, a window that has passed, or a successor that has itself
    been revoked by anything but a rotation. The caller still applies the
    expiry, idle and account checks to what is returned.
    """
    from app.models.auth import UserSession  # noqa: PLC0415 — keep import-light

    current = session
    for _ in range(_MAX_HOPS + 1):
        if not current.revoked:
            return current
        if not in_rotation_grace(current, now):
            return None
        nxt = await db.get(UserSession, current.rotated_to_id)
        if nxt is None:
            return None
        current = nxt
    return None


async def resolve_live_session_id(db: Any, jti: str | None, now: datetime) -> str | None:
    """The id of the session an access token's ``jti`` currently stands for.

    The jti itself for a live session, the successor's id for one inside
    its rotation grace. Used by the paths that spare "the caller's own
    session" when revoking the rest, which must spare the session the
    caller's refresh cookie now names, not the one their access token was
    minted for. Returns ``jti`` unchanged when it resolves to nothing.
    """
    from app.models.auth import UserSession  # noqa: PLC0415

    if jti is None:
        return None
    try:
        session_id = uuid.UUID(str(jti))
    except ValueError:
        return jti
    session = await db.get(UserSession, session_id)
    if session is None:
        return jti
    live = await rotation_successor(db, session, now)
    return str(live.id) if live is not None else jti


#: Lock namespace of a user's refresh rotations, "SESS".
_ROTATION_LOCK_NS: Final[int] = 0x53455353
#: Lock every rotation holds shared, "SEAL": taken exclusively to revoke the
#: sessions of several accounts without one lock per account.
_ALL_ROTATIONS_LOCK_NS: Final[int] = 0x5345414C


async def lock_user_rotations(db: Any, user_id: uuid.UUID) -> None:
    """Hold off other rotations of ``user_id``'s sessions to the end of the
    transaction.

    Taken by ``/auth/refresh`` and by :func:`revoke_session_chain`, before
    either locks a ``user_session`` row. Row locks alone do not do it: a
    client that refreshes in a loop rotates the end of its chain away again
    while a revocation is still on its way to it. These locks are queued,
    so a revocation waits only for the refreshes already ahead of it. Two
    users whose ids collide on the crc32 share a lock, which only costs a
    wait. Also holds the all-accounts lock shared, first.
    """
    from sqlalchemy import text  # noqa: PLC0415

    await db.execute(
        text("SELECT pg_advisory_xact_lock_shared(:ns, 0)"), {"ns": _ALL_ROTATIONS_LOCK_NS}
    )
    key = zlib.crc32(str(user_id).encode("utf-8"))
    await db.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :key)"),
        {"ns": _ROTATION_LOCK_NS, "key": key - 2**32 if key >= 2**31 else key},
    )


async def _lock_rotations_of(db: Any, live: tuple[Any, ...]) -> None:
    """Take the rotation lock for the owners of the sessions matching ``live``.

    Before the caller's pending changes are flushed, so this lock comes first
    and the account row and audit-chain locks after it.
    """
    from sqlalchemy import select, text  # noqa: PLC0415

    from app.models.auth import UserSession  # noqa: PLC0415

    with db.no_autoflush:
        owners = (
            (await db.execute(select(UserSession.user_id).where(*live).distinct().limit(2)))
            .scalars()
            .all()
        )
        if len(owners) == 1:
            await lock_user_rotations(db, owners[0])
        elif owners:
            await db.execute(
                text("SELECT pg_advisory_xact_lock(:ns, 0)"), {"ns": _ALL_ROTATIONS_LOCK_NS}
            )


async def revoke_live_sessions(db: Any, *criteria: Any) -> int:
    """Revoke every live ``UserSession`` matching ``criteria``; return how many.

    The bulk revocations (logout, password change and reset, disabling an
    account, unlinking or deleting a provider). A refresh rotating one of
    the matching rows would put a successor past the UPDATE, whose snapshot
    is taken when it starts (#2941). So the rotation lock is taken first:
    refreshes already running are waited for, and later ones wait, then find
    their row revoked by something that is not a rotation and get a 401.

    The rows are then locked in id order (two revocations of one account
    must not deadlock on each other) and updated as a second statement,
    which still covers most of the same ground against an API process of an
    earlier release, mid rolling upgrade, that rotates under the row lock
    only.
    """
    from sqlalchemy import select, update  # noqa: PLC0415

    from app.models.auth import UserSession  # noqa: PLC0415

    live = (UserSession.revoked.is_(False), *criteria)
    await _lock_rotations_of(db, live)
    await db.execute(select(UserSession.id).where(*live).order_by(UserSession.id).with_for_update())
    result = await db.execute(update(UserSession).where(*live).values(revoked=True))
    return int(result.rowcount or 0)


class ChainOutcome(StrEnum):
    """What :func:`revoke_session_chain` found at the end of a chain."""

    #: The live end was revoked by this call.
    REVOKED = "revoked"
    #: The chain ends in a row revoked some other way: already logged out.
    ENDED = "ended"
    #: The end could not be reached: a cycle, a row that is gone, or a
    #: successor that belongs to another user. A session may still be live.
    BROKEN = "broken"


@dataclass(frozen=True)
class ChainRevocation:
    outcome: ChainOutcome
    #: The row revoked, only for :attr:`ChainOutcome.REVOKED`.
    session: Any = None


async def _chain_end(db: Any, session_id: uuid.UUID) -> uuid.UUID | None:
    """The id of the last row of the rotation chain starting at ``session_id``,
    or ``None`` when there is none: the row is gone, or the chain loops.

    One recursive query, so the length of the chain costs no round trips. It
    only steps onto a successor of the same user, and ``UNION`` drops a row
    already visited, which is what stops it on a loop.
    """
    from sqlalchemy import and_, exists, select  # noqa: PLC0415
    from sqlalchemy.orm import aliased  # noqa: PLC0415

    from app.models.auth import UserSession  # noqa: PLC0415

    def columns(row: Any) -> tuple[Any, ...]:
        return (row.id, row.user_id, row.revoked, row.rotated_at, row.rotated_to_id)

    chain = select(*columns(UserSession)).where(UserSession.id == session_id).cte(recursive=True)
    nxt = aliased(UserSession)
    chain = chain.union(
        select(*columns(nxt))
        .join(chain, nxt.id == chain.c.rotated_to_id)
        .where(
            chain.c.revoked.is_(True),
            chain.c.rotated_at.is_not(None),
            nxt.user_id == chain.c.user_id,
        )
    )
    successor = aliased(UserSession)
    has_successor = and_(
        chain.c.revoked.is_(True),
        chain.c.rotated_at.is_not(None),
        exists().where(successor.id == chain.c.rotated_to_id, successor.user_id == chain.c.user_id),
    )
    end: uuid.UUID | None = (
        await db.execute(select(chain.c.id).where(~has_successor))
    ).scalar_one_or_none()
    return end


async def revoke_session_chain(db: Any, session_id: uuid.UUID) -> ChainRevocation:
    """Force-logout the session ``session_id`` names, however many rotations
    ago that was.

    A session id is a moment in a chain of rotations: the viewer lists the
    row live when it was fetched, and by the time an operator clicks
    Revoke, a refresh may have rotated it into a successor. Revoking the
    named row then changes nothing (it is already revoked), the successor
    stays live, and so does the rotated cookie's grace into it. So the
    revocation follows ``rotated_to_id`` to the end of the chain and
    revokes that. There is no limit on the length: the client holding the
    session decides how long its chain is.

    Takes :func:`lock_user_rotations` and then the row lock on the end. A
    row that turns out to have been rotated after all (by an API process
    that does not take the lock, during a rolling upgrade) is followed on.

    Only ever revokes a session of the SAME user as the named row: the
    caller has authorised that user, and a successor naming anyone else is
    corrupt data.
    """
    from sqlalchemy import select  # noqa: PLC0415

    from app.models.auth import UserSession  # noqa: PLC0415

    broken = ChainRevocation(ChainOutcome.BROKEN)
    owner = (
        await db.execute(select(UserSession.user_id).where(UserSession.id == session_id))
    ).scalar_one_or_none()
    if owner is None:
        return broken
    await lock_user_rotations(db, owner)

    current = session_id
    tried: set[uuid.UUID] = set()
    while True:
        end_id = await _chain_end(db, current)
        # Coming back to a row already locked means it names a successor
        # that cannot be followed.
        if end_id is None or end_id in tried:
            return broken
        row = (
            await db.execute(
                select(UserSession)
                .where(UserSession.id == end_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if row is None:
            return broken
        if not row.revoked:
            row.revoked = True
            return ChainRevocation(ChainOutcome.REVOKED, row)
        if row.rotated_at is None:
            return ChainRevocation(ChainOutcome.ENDED)
        tried.add(end_id)
        current = end_id


def request_session_jti(request: Any) -> str | None:
    """The ``jti`` of the access token on ``request``, best effort.

    None for an API token, a missing header, or anything that does not
    decode. The caller resolves it through the grace with
    :func:`resolve_live_session_id` to learn which session is the caller's.
    """
    from app.core.jwt_compat import JWTError  # noqa: PLC0415
    from app.core.security import decode_access_token  # noqa: PLC0415

    header = request.headers.get("authorization") or ""
    scheme, _, raw = header.partition(" ")
    if scheme.lower() != "bearer" or not raw:
        return None
    try:
        payload = decode_access_token(raw)
    except JWTError:
        return None
    jti = payload.get("jti")
    return str(jti) if jti is not None else None
