"""A held heartbeat answers a change whose wake was lost (#5749).

A demote moves the Redis master off a leaving member before it commits and
publishes. The heartbeats already held are subscribed on the old master: they
hear nothing, and their wait comes back ``UNAVAILABLE`` when that connection is
closed. The hold ran to its end (up to 28 s) before the member was told to
leave. Any result but a wake or a shutdown now looks at the committed row again.

The hold is driven by a stand-in ``wake_subscription``, so no Redis. Each case
commits its change on its own connection during the first wait and returns
``UNAVAILABLE`` / ``TIMEOUT``; the second wait must never be reached.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import supervisor as supervisor_mod
from app.core.agent_wake import WakeResult
from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    CLUSTER_ROLE_MEMBER,
    DESIRED_CLUSTER_ROLE_NONE,
    Appliance,
)
from app.services.appliance.ca import generate_session_token
from tests.conftest import _TestSessionLocal

_HEARTBEAT = "/api/v1/appliance/supervisor/heartbeat"


@pytest.fixture(autouse=True)
def _no_failure_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(supervisor_mod, "_CONSUME_FAILURE_DELAY_S", 0.0)


def _lossy_subscription(
    monkeypatch: pytest.MonkeyPatch,
    result: WakeResult,
    during: Callable[[], Awaitable[None]] | None,
) -> list[int]:
    """The first wait runs ``during`` and returns ``result`` (no wake). A
    second wait wakes, so a hold that wrongly goes on still ends. Returns a
    list that gets one entry per wait."""
    waits: list[int] = []

    class _Sub:
        async def wait(self, _timeout: float) -> WakeResult:
            waits.append(1)
            if len(waits) > 1:
                return WakeResult.WAKE
            if during is not None:
                await during()
            return result

    @asynccontextmanager
    async def _fake(_channels: Any) -> AsyncIterator[_Sub]:
        yield _Sub()

    monkeypatch.setattr(supervisor_mod, "wake_subscription", _fake)
    return waits


async def _member(db: AsyncSession) -> tuple[uuid.UUID, str]:
    token, token_hash = generate_session_token()
    der = os.urandom(32)
    row = Appliance(
        id=uuid.uuid4(),
        hostname="leaver",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        session_token_hash=token_hash,
        cluster_role=CLUSTER_ROLE_MEMBER,
    )
    db.add(row)
    await db.commit()
    return row.id, token


def _commit(appliance_id: uuid.UUID, **values: Any) -> Callable[[], Awaitable[None]]:
    async def _run() -> None:
        async with _TestSessionLocal() as other:
            await other.execute(
                update(Appliance).where(Appliance.id == appliance_id).values(**values)
            )
            await other.commit()

    return _run


async def _held(client: AsyncClient, appliance_id: uuid.UUID, token: str) -> Any:
    return await client.post(
        _HEARTBEAT,
        json={"appliance_id": str(appliance_id), "session_token": token, "wait_seconds": 5},
    )


@pytest.mark.parametrize("result", [WakeResult.UNAVAILABLE, WakeResult.TIMEOUT])
async def test_a_demote_whose_wake_was_lost_is_answered_on_the_next_pass(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    result: WakeResult,
) -> None:
    appliance_id, token = await _member(db_session)
    waits = _lossy_subscription(
        monkeypatch,
        result,
        _commit(appliance_id, desired_cluster_role=DESIRED_CLUSTER_ROLE_NONE),
    )

    r = await _held(client, appliance_id, token)

    assert r.status_code == 200, r.text
    assert waits == [1]
    assert r.json()["desired_cluster_role"] == DESIRED_CLUSTER_ROLE_NONE
    assert r.json()["long_poll"] is True


async def test_a_reboot_whose_wake_was_lost_ends_the_hold(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    appliance_id, token = await _member(db_session)
    waits = _lossy_subscription(
        monkeypatch, WakeResult.UNAVAILABLE, _commit(appliance_id, reboot_requested=True)
    )

    r = await _held(client, appliance_id, token)

    assert r.status_code == 200, r.text
    assert waits == [1]
    # Re-armed at once, and the next heartbeat carries the reboot.
    assert r.json()["long_poll"] is True


async def test_nothing_changed_goes_on_holding(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    appliance_id, token = await _member(db_session)
    waits = _lossy_subscription(monkeypatch, WakeResult.UNAVAILABLE, None)

    r = await _held(client, appliance_id, token)

    assert r.status_code == 200, r.text
    assert waits == [1, 1]


async def test_a_read_that_fails_during_the_hold_does_not_fail_the_heartbeat(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The demote moves the Postgres primary while heartbeats are held, so the
    read after a lost wake can fail. The hold goes on."""
    appliance_id, token = await _member(db_session)
    broken: list[int] = []
    real_get = AsyncSession.get

    async def _get(self: AsyncSession, *args: Any, **kwargs: Any) -> Any:
        if broken:
            broken.clear()
            raise ConnectionError("database is switching over")
        return await real_get(self, *args, **kwargs)

    async def _break_next_read() -> None:
        broken.append(1)

    monkeypatch.setattr(AsyncSession, "get", _get)
    waits = _lossy_subscription(monkeypatch, WakeResult.UNAVAILABLE, _break_next_read)

    r = await _held(client, appliance_id, token)

    assert r.status_code == 200, r.text
    assert waits == [1, 1]
