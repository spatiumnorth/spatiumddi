"""A confirmed host settings save and any other settings save sent together
both succeed.

Real concurrent requests, each on a database connection of its own.
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from collections.abc import AsyncGenerator
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

import app.api.v1.settings.router as settings_router
from app.core.security import create_access_token, hash_password
from app.db import get_db
from app.main import app
from app.models.auth import User
from app.models.settings import PlatformSettings

_PW = "Host-together-pw-1!"
_URL = "/api/v1/settings"


def _key(seed: str) -> str:
    name = b"ssh-ed25519"
    blob = len(name).to_bytes(4, "big") + name + (32).to_bytes(4, "big") + seed.encode() * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


async def _own_sessions() -> AsyncGenerator[AsyncSession, None]:
    from tests.conftest import _TestSessionLocal  # noqa: PLC0415

    async with _TestSessionLocal() as session:
        yield session


async def _operator(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"h-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="h",
        auth_source="local",
        hashed_password=hash_password(_PW),
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    db.add(PlatformSettings(id=1))
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.parametrize(
    "other",
    [{"app_title": "Renamed"}, {"ssh_authorized_keys": []}],
    ids=["unrelated setting", "another host setting"],
)
async def test_a_save_made_while_a_confirmation_is_checked(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    other: dict[str, Any],
) -> None:
    """The second save arrives while the first is between reading the stored
    settings and writing them, which is where the password check sits."""
    headers = await _operator(db_session)
    app.dependency_overrides[get_db] = _own_sessions

    checking = asyncio.Event()
    carry_on = asyncio.Event()
    real = settings_router.require_operator_stepup

    async def _slow(*args: Any, **kwargs: Any) -> str:
        checking.set()
        await carry_on.wait()
        return await real(*args, **kwargs)

    monkeypatch.setattr(settings_router, "require_operator_stepup", _slow)

    confirmed = asyncio.create_task(
        client.put(
            _URL,
            headers=headers,
            json={
                "ssh_authorized_keys": [{"name": "new", "public_key": _key("b")}],
                "stepup_password": _PW,
            },
        )
    )
    await asyncio.wait_for(checking.wait(), 10)
    second = asyncio.create_task(client.put(_URL, headers=headers, json=other))
    # Long enough for the second save to finish, or to reach the lock it waits on.
    await asyncio.wait({second}, timeout=1.5)
    carry_on.set()
    answers = await asyncio.wait_for(asyncio.gather(confirmed, second), 30)

    assert [a.status_code for a in answers] == [200, 200], [a.text for a in answers]
