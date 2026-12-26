"""Sign-in attempts sent together are counted and locked one at a time.

Real concurrent requests, each on a database connection of its own.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncGenerator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

import app.api.v1.auth.router as auth_router
from app.core.security import create_access_token, hash_password
from app.db import get_db
from app.main import app
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services import feature_modules

_PW = "Sign-in-pw-together-1!"
_LOGIN = "/api/v1/auth/login"


@pytest.fixture(autouse=True)
def _no_address_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """The per-address budget is shared by every test on one client address."""

    async def _open(_ip: str | None) -> bool:
        return False

    monkeypatch.setattr(auth_router, "login_rate_limited", _open)


async def _account(db: AsyncSession, *, threshold: int, **kwargs: Any) -> User:
    user = User(
        username=f"s-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="s",
        auth_source="local",
        hashed_password=hash_password(_PW),
        **kwargs,
    )
    user.groups = []
    db.add(user)
    db.add(
        PlatformSettings(
            id=1,
            lockout_threshold=threshold,
            lockout_duration_minutes=15,
            lockout_reset_minutes=15,
        )
    )
    await db.commit()
    return user


async def _own_sessions() -> AsyncGenerator[AsyncSession, None]:
    from tests.conftest import _TestSessionLocal  # noqa: PLC0415

    async with _TestSessionLocal() as session:
        yield session


async def _send(client: AsyncClient, user: User, passwords: list[str]) -> list[int]:
    app.dependency_overrides[get_db] = _own_sessions
    answers = await asyncio.gather(
        *(client.post(_LOGIN, json={"username": user.username, "password": p}) for p in passwords)
    )
    return [a.status_code for a in answers]


async def _actions(db: AsyncSession, user: User, action: str) -> int:
    rows = await db.execute(
        select(AuditLog.id).where(AuditLog.action == action, AuditLog.resource_id == str(user.id))
    )
    return len(rows.all())


def _user_locks(seen: list[str]) -> list[str]:
    """Statements that lock a user row to read its lockout counters."""
    return [s for s in seen if "failed_login_count" in s and "FOR NO KEY UPDATE" in s]


@pytest.fixture
def statements() -> Iterator[list[str]]:
    from tests.conftest import _test_engine  # noqa: PLC0415

    seen: list[str] = []

    def _record(_conn: Any, _cur: Any, statement: str, *_a: Any) -> None:
        seen.append(statement)

    event.listen(_test_engine.sync_engine, "before_cursor_execute", _record)
    yield seen
    event.remove(_test_engine.sync_engine, "before_cursor_execute", _record)


async def test_fifteen_wrong_passwords_lock_at_the_threshold(
    client: AsyncClient, db_session: AsyncSession, statements: list[str]
) -> None:
    user = await _account(db_session, threshold=5)

    statuses = await _send(client, user, ["nope"] * 15)

    assert sorted(statuses) == [401] * 5 + [403] * 10
    await db_session.refresh(user)
    assert user.failed_login_count == 5
    assert user.failed_login_locked_until is not None
    assert await _actions(db_session, user, "account.locked") == 1
    assert _user_locks(statements)


async def test_a_right_password_among_them_does_not_pass_a_lock(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await _account(db_session, threshold=5)

    statuses = await _send(client, user, ["nope"] * 7 + [_PW] + ["nope"] * 7)

    right = statuses.pop(7)
    assert right in (200, 403)
    if right == 403:
        assert sorted(statuses) == [401] * 5 + [403] * 9
        assert await _actions(db_session, user, "account.locked") == 1


async def test_an_account_locked_while_its_password_is_checked_is_refused(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _account(db_session, threshold=5)
    real = auth_router.lock_for_count

    async def _locked_meanwhile(db: AsyncSession, row: User) -> None:
        from tests.conftest import _TestSessionLocal  # noqa: PLC0415

        async with _TestSessionLocal() as other:
            await other.execute(
                update(User)
                .where(User.id == row.id)
                .values(failed_login_locked_until=datetime.now(UTC) + timedelta(minutes=5))
            )
            await other.commit()
        await real(db, row)

    monkeypatch.setattr(auth_router, "lock_for_count", _locked_meanwhile)

    assert await _send(client, user, [_PW]) == [403]
    assert await _actions(db_session, user, "login") == 1


async def test_with_lockout_off_nothing_is_counted_or_locked_for_it(
    client: AsyncClient, db_session: AsyncSession, statements: list[str]
) -> None:
    user = await _account(db_session, threshold=0)

    assert await _send(client, user, ["nope"] * 15) == [401] * 15
    assert await _send(client, user, [_PW]) == [200]

    await db_session.refresh(user)
    assert user.failed_login_count == 0 and user.failed_login_locked_until is None
    assert not _user_locks(statements)


async def test_the_forced_change_flag_and_the_count_survive_a_right_password(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await _account(db_session, threshold=5, force_password_change=True)

    assert await _send(client, user, ["nope"] * 3) == [401] * 3
    app.dependency_overrides[get_db] = _own_sessions
    r = await client.post(_LOGIN, json={"username": user.username, "password": _PW})

    assert r.status_code == 200 and r.json()["force_password_change"] is True, r.text
    await db_session.refresh(user)
    assert user.failed_login_count == 0 and user.force_password_change is True


async def test_break_glass_answers_sent_together_are_all_counted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await _account(db_session, threshold=10, is_superadmin=True)
    feature_modules.invalidate_cache()
    app.dependency_overrides[get_db] = _own_sessions
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    body = {"kind": "disable_module", "password": "nope", "confirm_phrase": "BREAK GLASS"}

    answers = await asyncio.gather(
        *(
            client.post("/api/v1/admin/feature-modules/break-glass", headers=headers, json=body)
            for _ in range(5)
        )
    )

    assert [a.status_code for a in answers] == [403] * 5
    await db_session.refresh(user)
    assert user.failed_login_count == 5


async def _until_a_statement_waits_for_a_lock() -> None:
    from tests.conftest import _TestSessionLocal  # noqa: PLC0415

    waiting = text(
        "SELECT count(*) FROM pg_stat_activity"
        " WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )
    async with asyncio.timeout(20):
        while True:
            async with _TestSessionLocal() as other:
                if await other.scalar(waiting):
                    return
            await asyncio.sleep(0.05)


async def test_an_edit_of_the_account_during_a_wrong_sign_in_does_not_deadlock(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sign-in holds the user row while it writes its audit row, so an edit of
    the same account must take the row and the audit chain in the same order."""
    user = await _account(db_session, threshold=5)
    admin = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        auth_source="local",
        hashed_password=hash_password(_PW),
        is_superadmin=True,
    )
    admin.groups = []
    db_session.add(admin)
    await db_session.commit()
    locked = asyncio.Event()
    real = auth_router.lock_for_count

    async def _lock_until_the_edit_waits(db: AsyncSession, row: User) -> None:
        await real(db, row)
        locked.set()
        await _until_a_statement_waits_for_a_lock()

    monkeypatch.setattr(auth_router, "lock_for_count", _lock_until_the_edit_waits)
    app.dependency_overrides[get_db] = _own_sessions
    headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}

    async def _edit() -> int:
        await locked.wait()
        r = await client.put(
            f"/api/v1/users/{user.id}", headers=headers, json={"display_name": "renamed"}
        )
        return r.status_code

    signed, edited = await asyncio.gather(
        client.post(_LOGIN, json={"username": user.username, "password": "nope"}), _edit()
    )

    assert (signed.status_code, edited) == (401, 200)
    await db_session.refresh(user)
    assert user.failed_login_count == 1 and user.display_name == "renamed"
