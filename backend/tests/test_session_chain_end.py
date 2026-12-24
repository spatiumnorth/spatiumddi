"""Ending one session ends the live end of its rotation chain, however long.

The session viewer's force-logout and the refresh-cookie reuse detection both
name ONE row and follow ``rotated_to_id`` to the row in use now. The client
holding the session decides how long that chain is, so it has no limit. Pinned
here: long chains for both callers, a refresh loop running at the same time,
chains that cannot be followed (which never answer like an ended session), and
a session already logged out (the idempotent 204 it always was).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_refresh_token
from app.core.session_rotation import (
    ROTATION_GRACE,
    ChainOutcome,
    lock_user_rotations,
    revoke_live_sessions,
    revoke_session_chain,
)
from app.db import get_db
from app.main import app
from app.models.audit import AuditLog
from app.models.auth import User, UserSession
from tests.conftest import _TestSessionLocal
from tests.test_fix_m3_m4_auth_session import _bearer, _ensure_settings, _user
from tests.test_refresh_rotation_grace_2941 import (
    _PASSWORD,
    _backdate_rotation,
    _cookie_from,
    _login,
    _me,
    _refresh_with,
    _row,
)

# 63 and 64 sit either side of the length the walk used to stop at.
_LENGTHS = [63, 64, 70, 300]


@pytest.fixture(autouse=True)
def _no_login_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.v1.auth import router as auth_router

    async def _not_limited(_ip: str | None) -> bool:
        return False

    monkeypatch.setattr(auth_router, "login_rate_limited", _not_limited)


async def _new_user(db: AsyncSession, **kwargs) -> User:
    await _ensure_settings(db)
    user = await _user(db, password=_PASSWORD, **kwargs)
    await db.commit()
    return user


async def _rotate(client: AsyncClient, cookie: str, times: int) -> tuple[str, str]:
    """Refresh ``times`` times, each with the newest cookie; return the last
    (access token, cookie)."""
    token = ""
    for _ in range(times):
        r = await _refresh_with(client, cookie)
        assert r.status_code == 200, r.text
        token, cookie = r.json()["access_token"], _cookie_from(r)
    return token, cookie


async def _live(db: AsyncSession, user: User) -> list[uuid.UUID]:
    return list(
        (
            await db.execute(
                select(UserSession.id).where(
                    UserSession.user_id == user.id, UserSession.revoked.is_(False)
                )
            )
        ).scalars()
    )


async def _audits(db: AsyncSession, action: str) -> list[AuditLog]:
    return list(
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.action == action)
                .execution_options(populate_existing=True)
            )
        ).scalars()
    )


async def _assert_ended(client: AsyncClient, token: str, cookie: str) -> None:
    assert await _me(client, token) == 401
    assert (await _refresh_with(client, cookie)).status_code == 401


# ── long chains ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("rotations", _LENGTHS)
async def test_force_logout_ends_a_long_chain(
    client: AsyncClient, db_session: AsyncSession, rotations: int
) -> None:
    user = await _new_user(db_session)
    admin = await _new_user(db_session, is_superadmin=True)
    _t, first = await _login(client, user)
    listed = (await _row(db_session, first)).id
    token, cookie = await _rotate(client, first, rotations)
    [newest] = await _live(db_session, user)

    r = await client.delete(f"/api/v1/sessions/{listed}", headers=_bearer(admin))

    assert r.status_code == 204, r.text
    assert await _live(db_session, user) == []
    [audit] = await _audits(db_session, "session.revoked")
    assert audit.result == "success"
    assert audit.resource_id == str(listed)
    assert audit.new_value["revoked_session_id"] == str(newest)
    await _assert_ended(client, token, cookie)


@pytest.mark.parametrize("rotations", _LENGTHS)
async def test_reuse_ends_a_long_chain(
    client: AsyncClient, db_session: AsyncSession, rotations: int
) -> None:
    user = await _new_user(db_session)
    _t, first = await _login(client, user)
    _ot, other = await _login(client, user)
    token, cookie = await _rotate(client, first, rotations)
    await _backdate_rotation(db_session, first)

    assert (await _refresh_with(client, first)).status_code == 401

    [audit] = await _audits(db_session, "session.refresh_reuse_detected")
    assert audit.new_value["family_revoked"] is True
    assert audit.new_value["revoked_session_id"] is not None
    assert "chain_broken" not in audit.new_value
    await _assert_ended(client, token, cookie)
    # The account's other sign-in is not part of the family.
    assert (await _refresh_with(client, other)).status_code == 200


async def test_own_session_revoked_from_my_sessions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await _new_user(db_session)
    mine, _mc = await _login(client, user)
    _t, first = await _login(client, user)
    listed = (await _row(db_session, first)).id
    r = await client.get("/api/v1/sessions/me", headers={"Authorization": f"Bearer {mine}"})
    assert str(listed) in {row["id"] for row in r.json()}
    token, cookie = await _rotate(client, first, 70)

    r = await client.delete(
        f"/api/v1/sessions/{listed}", headers={"Authorization": f"Bearer {mine}"}
    )

    assert r.status_code == 204, r.text
    assert await _me(client, mine) == 200
    await _assert_ended(client, token, cookie)


# ── a refresh at the same moment ────────────────────────────────────────────


@pytest.fixture
async def real_connections() -> AsyncGenerator[None, None]:
    """Give every request its own database connection, as in production."""

    async def own_session() -> AsyncGenerator[AsyncSession, None]:
        async with _TestSessionLocal() as s:
            yield s

    app.dependency_overrides[get_db] = own_session
    try:
        yield
    finally:
        app.dependency_overrides.pop(get_db, None)


def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


@pytest.mark.parametrize("caller", ["force_logout", "reuse", "both"])
async def test_a_refresh_loop_does_not_outrun_the_revocation(
    db_session: AsyncSession, real_connections: None, caller: str
) -> None:
    user = await _new_user(db_session)
    admin = await _new_user(db_session, is_superadmin=True)
    async with _client() as holder, _client() as other:
        _t, first = await _login(holder, user)
        listed = (await _row(db_session, first)).id
        _token, cookie = await _rotate(holder, first, 70)
        await _backdate_rotation(db_session, first)
        running = asyncio.Event()

        async def loop() -> tuple[int, str]:
            nonlocal cookie
            token = ""
            for n in range(600):
                r = await _refresh_with(holder, cookie)
                if r.status_code != 200:
                    return r.status_code, token
                token, cookie = r.json()["access_token"], _cookie_from(r)
                if n >= 10:
                    running.set()
            running.set()
            return 200, token

        task = asyncio.create_task(loop())
        await asyncio.wait_for(running.wait(), 30)

        async def force_logout() -> None:
            r = await other.delete(f"/api/v1/sessions/{listed}", headers=_bearer(admin))
            assert r.status_code == 204, r.text

        async def reuse() -> None:
            async with _client() as copy:
                assert (await _refresh_with(copy, first)).status_code == 401

        # "both" is two revocations of one chain against the same refreshes,
        # which must neither deadlock nor miss.
        calls = {"force_logout": [force_logout], "reuse": [reuse], "both": [force_logout, reuse]}
        await asyncio.wait_for(asyncio.gather(*(c() for c in calls[caller])), 60)
        status, token = await asyncio.wait_for(task, 60)

        assert status == 401, "the holder was still refreshing"
        assert await _me(other, token) == 401
        await db_session.rollback()
        assert await _live(db_session, user) == []


async def _lock_waiters() -> int:
    async with _TestSessionLocal() as probe:
        return (
            await probe.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE wait_event_type = 'Lock' AND datname = current_database()"
                )
            )
        ).scalar_one()


async def _until_waiting_on_a_lock() -> None:
    for _ in range(400):
        if await _lock_waiters():
            return
        await asyncio.sleep(0.025)
    raise AssertionError("nothing queued on a lock")  # pragma: no cover


async def test_a_refresh_queues_behind_the_users_rotation_lock(
    db_session: AsyncSession, real_connections: None
) -> None:
    """What lets a revocation go next instead of after the next refresh."""
    user = await _new_user(db_session)
    async with _client() as tab:
        _t, cookie = await _login(tab, user)
        async with _TestSessionLocal() as holder:
            await lock_user_rotations(holder, user.id)
            task = asyncio.create_task(_refresh_with(tab, cookie))
            await _until_waiting_on_a_lock()
            assert not task.done()
            await holder.commit()
        assert (await task).status_code == 200


async def test_a_rotation_that_skips_the_lock_is_still_followed(
    db_session: AsyncSession, real_connections: None
) -> None:
    """An API process of the previous release, mid rolling upgrade, rotates
    under the row lock only."""
    user = await _new_user(db_session)
    async with _client() as tab:
        _t, cookie = await _login(tab, user)
    async with _TestSessionLocal() as rotator, _TestSessionLocal() as revoker:
        a = (
            await rotator.execute(
                select(UserSession).where(UserSession.user_id == user.id).with_for_update()
            )
        ).scalar_one()
        successor = UserSession(
            user_id=user.id,
            refresh_token_hash=create_refresh_token(str(user.id))[1],
            created_at=a.created_at,
            expires_at=a.expires_at,
        )
        rotator.add(successor)
        await rotator.flush()
        a.revoked = True
        a.rotated_at = datetime.now(UTC)
        a.rotated_to_id = successor.id
        await rotator.flush()

        task = asyncio.create_task(revoke_session_chain(revoker, a.id))
        await _until_waiting_on_a_lock()
        await rotator.commit()
        found = await task
        await revoker.commit()

    assert found.outcome is ChainOutcome.REVOKED
    assert found.session.id == successor.id
    assert await _live(db_session, user) == []


# ── chains that cannot be followed ──────────────────────────────────────────


async def _damaged(
    client: AsyncClient, db: AsyncSession, damage: str
) -> tuple[User, str, uuid.UUID, str, str]:
    """A user with a rotated session whose chain is then damaged, plus a second
    sign-in. Returns (user, first cookie, first row id, the successor's token,
    the second sign-in's cookie)."""
    user = await _new_user(db)
    _t, first = await _login(client, user)
    token, cookie = await _rotate(client, first, 1)
    _ot, second = await _login(client, user)
    a = await _row(db, first)
    b = await _row(db, cookie)
    if damage == "cycle":
        target = a.id
        row_id = b.id
        await db.execute(update(UserSession).where(UserSession.id == b.id).values(revoked=True))
        values = {"rotated_at": datetime.now(UTC), "rotated_to_id": target}
    elif damage == "missing":
        row_id = a.id
        values = {"rotated_to_id": uuid.uuid4()}
    else:
        stranger = await _new_user(db)
        _st, theirs = await _login(client, stranger)
        row_id = a.id
        values = {"rotated_to_id": (await _row(db, theirs)).id}
    await db.execute(update(UserSession).where(UserSession.id == row_id).values(**values))
    await db.commit()
    await _backdate_rotation(db, first)
    return user, first, a.id, token, second


async def _live_of_others(db: AsyncSession, user: User) -> int:
    return (
        await db.execute(
            select(func.count()).where(
                UserSession.user_id != user.id, UserSession.revoked.is_(False)
            )
        )
    ).scalar_one()


_DAMAGE = ["cycle", "missing", "other_user"]


@pytest.mark.parametrize("damage", _DAMAGE)
async def test_force_logout_of_a_broken_chain_is_an_error(
    client: AsyncClient, db_session: AsyncSession, damage: str
) -> None:
    user, _first, listed, _token, _second = await _damaged(client, db_session, damage)
    admin = await _new_user(db_session, is_superadmin=True)
    live = await _live(db_session, user)
    others = await _live_of_others(db_session, user)

    r = await client.delete(f"/api/v1/sessions/{listed}", headers=_bearer(admin))

    assert r.status_code == 409, r.text
    [audit] = await _audits(db_session, "session.revoked")
    assert audit.result == "failure"
    assert audit.new_value["revoked_session_id"] is None
    assert await _live(db_session, user) == live
    assert await _live_of_others(db_session, user) == others
    assert (await revoke_session_chain(db_session, listed)).outcome is ChainOutcome.BROKEN


@pytest.mark.parametrize("damage", _DAMAGE)
async def test_reuse_of_a_broken_chain_ends_every_session_of_the_account(
    client: AsyncClient, db_session: AsyncSession, damage: str
) -> None:
    user, first, _listed, token, second = await _damaged(client, db_session, damage)
    live = await _live(db_session, user)
    others = await _live_of_others(db_session, user)

    assert (await _refresh_with(client, first)).status_code == 401

    assert await _live(db_session, user) == []
    assert await _live_of_others(db_session, user) == others
    [audit] = await _audits(db_session, "session.refresh_reuse_detected")
    assert audit.new_value["family_revoked"] is True
    assert audit.new_value["chain_broken"] is True
    assert audit.new_value["sessions_revoked"] == len(live)
    assert await _me(client, token) == 401
    assert (await _refresh_with(client, second)).status_code == 401


async def test_a_logged_out_chain_is_told_apart(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await _new_user(db_session)
    _t, first = await _login(client, user)
    listed = (await _row(db_session, first)).id
    token, _c = await _rotate(client, first, 70)
    r = await client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 204
    again, _ac = await _login(client, user)

    assert (await revoke_session_chain(db_session, listed)).outcome is ChainOutcome.ENDED
    r = await client.delete(
        f"/api/v1/sessions/{listed}", headers={"Authorization": f"Bearer {again}"}
    )
    assert r.status_code == 204, r.text
    assert await _audits(db_session, "session.revoked") == []

    await _backdate_rotation(db_session, first)
    assert (await _refresh_with(client, first)).status_code == 401
    [audit] = await _audits(db_session, "session.refresh_reuse_detected")
    assert audit.new_value["family_revoked"] is False
    assert await _me(client, again) == 200


async def test_an_unknown_id_is_not_an_ended_session(db_session: AsyncSession) -> None:
    found = await revoke_session_chain(db_session, uuid.uuid4())
    assert found.outcome is ChainOutcome.BROKEN


# ── revocations of every session, beside a refresh ──────────────────────────


async def _rotate_row(db: AsyncSession, row_id: uuid.UUID) -> uuid.UUID | None:
    """What ``/auth/refresh`` does to the row ``row_id``, up to but not
    including the commit. ``None`` when the row is no longer live."""
    row = (
        await db.execute(
            select(UserSession)
            .where(UserSession.id == row_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    if row.revoked:
        return None
    successor = UserSession(
        user_id=row.user_id,
        refresh_token_hash=create_refresh_token(str(row.user_id))[1],
        created_at=row.created_at,
        expires_at=row.expires_at,
    )
    db.add(successor)
    await db.flush()
    row.revoked = True
    row.rotated_at = datetime.now(UTC)
    row.rotated_to_id = successor.id
    await db.flush()
    return successor.id


async def test_revoking_every_session_is_not_passed_by_two_rotations(
    db_session: AsyncSession, real_connections: None
) -> None:
    """One rotation is in flight when the revocation starts, and the next one
    arrives between its row locks and its UPDATE."""
    user = await _new_user(db_session)
    async with _client() as tab:
        _t, cookie = await _login(tab, user)
    first = (await _row(db_session, cookie)).id
    await db_session.commit()
    async with _TestSessionLocal() as a, _TestSessionLocal() as b, _TestSessionLocal() as rev:
        await lock_user_rotations(a, user.id)
        second = await _rotate_row(a, first)
        assert second is not None
        written = asyncio.Event()

        async def next_rotation() -> None:
            await lock_user_rotations(b, user.id)
            await _rotate_row(b, second)
            written.set()

        tasks: list[asyncio.Task[None]] = []
        execute = rev.execute

        async def paused_before_update(statement, *args, **kwargs):
            if getattr(statement, "is_update", False):
                tasks.append(asyncio.create_task(next_rotation()))
                # It either does its writes now, or queues behind the revocation.
                for _ in range(400):
                    if written.is_set() or await _lock_waiters():
                        break
                    await asyncio.sleep(0.025)

                async def commit_once_waited_for() -> None:
                    await written.wait()
                    await _until_waiting_on_a_lock()
                    await b.commit()

                if written.is_set():
                    tasks.append(asyncio.create_task(commit_once_waited_for()))
            return await execute(statement, *args, **kwargs)

        rev.execute = paused_before_update  # type: ignore[method-assign]
        revocation = asyncio.create_task(revoke_live_sessions(rev, UserSession.user_id == user.id))
        await _until_waiting_on_a_lock()
        await a.commit()
        await asyncio.wait_for(revocation, 30)
        await rev.commit()
        await asyncio.wait_for(asyncio.gather(*tasks), 30)
        await b.commit()

    await db_session.rollback()
    assert await _live(db_session, user) == []


async def test_revoking_several_accounts_waits_for_their_rotations(
    db_session: AsyncSession, real_connections: None
) -> None:
    one, two = await _new_user(db_session), await _new_user(db_session)
    async with _client() as tab:
        await _login(tab, one)
        await _login(tab, two)
    async with _TestSessionLocal() as holder, _TestSessionLocal() as rev:
        await lock_user_rotations(holder, two.id)
        task = asyncio.create_task(
            revoke_live_sessions(rev, UserSession.user_id.in_([one.id, two.id]))
        )
        await _until_waiting_on_a_lock()
        assert not task.done()
        await holder.commit()
        assert await asyncio.wait_for(task, 30) == 2
        await rev.commit()


async def test_a_second_tab_that_waited_for_the_lock_keeps_its_grace(
    db_session: AsyncSession, real_connections: None
) -> None:
    """The window is measured from when the request arrived, not from when
    it got the lock."""
    user = await _new_user(db_session)
    async with _client() as tab:
        _t, first = await _login(tab, user)
        await _rotate(tab, first, 1)
        await db_session.execute(
            update(UserSession)
            .where(UserSession.id == (await _row(db_session, first)).id)
            .values(rotated_at=datetime.now(UTC) - ROTATION_GRACE + timedelta(seconds=2))
        )
        await db_session.commit()
        async with _TestSessionLocal() as holder:
            await lock_user_rotations(holder, user.id)
            task = asyncio.create_task(_refresh_with(tab, first))
            await _until_waiting_on_a_lock()
            await asyncio.sleep(3)
            await holder.commit()
        r = await task

    assert r.status_code == 200, r.text
    await db_session.rollback()
    assert await _audits(db_session, "session.refresh_reuse_detected") == []
    assert len(await _live(db_session, user)) == 1
