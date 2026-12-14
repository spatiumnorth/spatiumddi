"""A rejected Bearer on a public-with-more-for-signed-in route is a 401 (#5352).

``/health/platform`` and ``/api/v1/version`` answer everyone, and tell a
signed-in caller more (#2935). They used to answer an expired or invalid
Bearer with the anonymous body and a 200, so the console, whose
refresh-and-retry runs only on a 401, kept drawing the anonymous answer after
its access token lapsed in a background tab: the Dashboard's Platform health
card broke and the maintenance / demo banners and the sidebar version went
blank. A caller with no credential (an uptime monitor, the installer's probe)
still gets the anonymous answer, and so do the 403 cases (a disabled account,
one that must change its password), which no refresh would cure.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User

PATHS = ["/health/platform", "/api/v1/version"]


class _Redis:
    async def get(self, _key: str) -> bytes | None:
        return None

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _Control:
    def inspect(self, timeout: float = 1.0) -> _Control:
        return self

    def ping(self) -> dict[str, Any]:
        return {"celery@worker-5352": {"ok": "pong"}}


@pytest.fixture(autouse=True)
def workers(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.celery_app import celery_app

    monkeypatch.setattr(celery_app, "control", _Control())
    monkeypatch.setattr("app.core.redis_client.make_async_redis", lambda *a, **k: _Redis())


async def _user(db: AsyncSession, **kw: Any) -> User:
    fields: dict[str, Any] = {
        "username": f"u-{uuid.uuid4().hex[:8]}",
        "email": f"{uuid.uuid4().hex[:8]}@example.com",
        "display_name": "Signed in",
        "hashed_password": hash_password("OldPass123!"),
        "auth_source": "local",
        "is_active": True,
        "is_superadmin": False,
        "force_password_change": False,
        "password_changed_at": datetime.now(UTC),
    }
    fields.update(kw)
    user = User(**fields)
    db.add(user)
    await db.commit()
    return user


def _is_full(path: str, body: dict[str, Any]) -> bool:
    if path == "/health/platform":
        return "components" in body
    return body["restricted"] is False


@pytest.mark.parametrize("path", PATHS, ids=["platform", "version"])
async def test_no_credential_is_the_anonymous_answer(client: AsyncClient, path: str) -> None:
    r = await client.get(path)
    assert r.status_code == 200, r.text
    assert not _is_full(path, r.json())


@pytest.mark.parametrize("path", PATHS, ids=["platform", "version"])
async def test_valid_token_gets_the_full_answer(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    user = await _user(db_session)
    r = await client.get(
        path, headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    )
    assert r.status_code == 200, r.text
    assert _is_full(path, r.json())


@pytest.mark.parametrize("path", PATHS, ids=["platform", "version"])
async def test_expired_token_is_401(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    user = await _user(db_session)
    expired = create_access_token(
        str(user.id), extra={"exp": datetime.now(UTC) - timedelta(minutes=1)}
    )
    r = await client.get(path, headers={"Authorization": f"Bearer {expired}"})
    assert r.status_code == 401, r.text


@pytest.mark.parametrize("path", PATHS, ids=["platform", "version"])
@pytest.mark.parametrize(
    "raw",
    ["not-a-real-token", "sddi_" + "0" * 40],
    ids=["garbage-jwt", "unknown-api-token"],
)
async def test_unacceptable_token_is_401(client: AsyncClient, path: str, raw: str) -> None:
    r = await client.get(path, headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 401, r.text


@pytest.mark.parametrize("path", PATHS, ids=["platform", "version"])
@pytest.mark.parametrize(
    "user_kw",
    [{"is_active": False}, {"force_password_change": True}],
    ids=["disabled", "must-change"],
)
async def test_refused_account_stays_anonymous(
    client: AsyncClient, db_session: AsyncSession, path: str, user_kw: dict[str, Any]
) -> None:
    """A 403 from the auth layer is not cured by a refresh, so these keep the
    anonymous answer rather than an error."""
    user = await _user(db_session, **user_kw)
    r = await client.get(
        path, headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    )
    assert r.status_code == 200, r.text
    assert not _is_full(path, r.json())
