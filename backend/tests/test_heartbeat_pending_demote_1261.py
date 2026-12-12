"""A heartbeat answers a committed demote at once (#1261).

The demote's wake reaches a node only while its heartbeat is held, and a node
is between two heartbeats for a few seconds of every beat. A heartbeat that
arrives after the commit used to hold for up to the cap, so the leaver (and the
seed, which carries the demote's target size) acted a beat late. Now the hold is
skipped when the node's desired cluster role is one it does not yet report
acting on, or (seed) a demote / promote was stamped since its last answer, and
the row is looked at once more after subscribing so a commit in the window
between the first read and the subscribe is not lost either.

The hold is driven by a stand-in ``wake_subscription``, so no Redis and no
real waiting.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import supervisor as supervisor_mod
from app.core.agent_wake import WakeResult
from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    CLUSTER_JOIN_STATE_LEAVING,
    CLUSTER_ROLE_MEMBER,
    CLUSTER_ROLE_PRIMARY,
    DESIRED_CLUSTER_ROLE_NONE,
    Appliance,
)
from app.services.appliance.ca import generate_session_token
from tests.conftest import _TestSessionLocal

_HEARTBEAT = "/api/v1/appliance/supervisor/heartbeat"


@pytest.fixture(autouse=True)
def _no_failure_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(supervisor_mod, "_CONSUME_FAILURE_DELAY_S", 0.0)


class _Spy:
    def __init__(self) -> None:
        self.subscribed = 0
        self.waits = 0


def _fake_subscription(
    monkeypatch: pytest.MonkeyPatch, on_subscribe: Callable[[], Awaitable[None]] | None = None
) -> _Spy:
    spy = _Spy()

    class _Sub:
        async def wait(self, _timeout: float) -> WakeResult:
            spy.waits += 1
            return WakeResult.WAKE

    @asynccontextmanager
    async def _fake(_channels: Any) -> AsyncIterator[_Sub]:
        spy.subscribed += 1
        if on_subscribe is not None:
            await on_subscribe()
        yield _Sub()

    monkeypatch.setattr(supervisor_mod, "wake_subscription", _fake)
    return spy


async def _node(
    db: AsyncSession, *, cluster_role: str, hostname: str, last_seen: datetime | None = None
) -> tuple[Appliance, str]:
    token, token_hash = generate_session_token()
    der = os.urandom(32)
    row = Appliance(
        id=uuid.uuid4(),
        hostname=hostname,
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        session_token_hash=token_hash,
        cluster_role=cluster_role,
        last_seen_at=last_seen,
    )
    db.add(row)
    await db.commit()
    return row, token


async def _demote(row: Appliance, db: AsyncSession | None = None) -> None:
    """What ``demote_control_plane`` commits, on its own connection. Pass
    ``db`` (the session the app under test shares) to reload the row, as a
    request in a different process would never hold a stale copy of it."""
    async with _TestSessionLocal() as other:
        await other.execute(
            update(Appliance)
            .where(Appliance.id == row.id)
            .values(
                desired_cluster_role=DESIRED_CLUSTER_ROLE_NONE,
                cluster_join_state=CLUSTER_JOIN_STATE_LEAVING,
                cluster_join_state_at=datetime.now(UTC),
            )
        )
        await other.commit()
    if db is not None:
        await db.refresh(row)


async def _beat(
    client: AsyncClient, row: Appliance, token: str, join_state: str | None = "ready"
) -> Any:
    body: dict[str, Any] = {
        "appliance_id": str(row.id),
        "session_token": token,
        "wait_seconds": 5,
    }
    if join_state is not None:
        body["cluster_join_state"] = join_state
    return await client.post(_HEARTBEAT, json=body)


def test_cluster_role_unacted_is_false_in_steady_state() -> None:
    f = supervisor_mod._cluster_role_unacted
    assert f(None, None) is False
    assert f(None, "ready") is False
    assert f("none", "leaving") is False
    assert f("none", "left") is False
    assert f("member", "joining") is False
    assert f("member", "ready") is False
    assert f("none", "ready") is True
    assert f("none", None) is True
    assert f("member", None) is True


async def test_demote_committed_before_the_heartbeat_answers_at_once(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The leaver still reports ``ready``: it has not seen the demote."""
    row, token = await _node(db_session, cluster_role=CLUSTER_ROLE_MEMBER, hostname="leaver")
    await _demote(row, db_session)
    spy = _fake_subscription(monkeypatch)

    r = await _beat(client, row, token, "ready")

    assert r.status_code == 200, r.text
    assert r.json()["desired_cluster_role"] == "none"
    assert r.json()["long_poll"] is False
    assert spy.subscribed == 0


async def test_steady_state_still_holds(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No desired change, and a leaver already reporting ``leaving``: held,
    so a wake-less heartbeat does not become a hot loop."""
    idle, idle_token = await _node(db_session, cluster_role=CLUSTER_ROLE_MEMBER, hostname="idle")
    leaver, leaver_token = await _node(
        db_session, cluster_role=CLUSTER_ROLE_MEMBER, hostname="leaving"
    )
    await _demote(leaver, db_session)
    spy = _fake_subscription(monkeypatch)

    r = await _beat(client, idle, idle_token, "ready")
    assert r.json()["long_poll"] is True
    assert (spy.subscribed, spy.waits) == (1, 1)

    r = await _beat(client, leaver, leaver_token, "leaving")
    assert r.json()["desired_cluster_role"] == "none"
    assert r.json()["long_poll"] is True
    assert (spy.subscribed, spy.waits) == (2, 2)


async def test_change_committed_between_the_read_and_the_subscribe_is_not_lost(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The demote commits (and its wake is published) after the handler read
    the row but before the subscription is live: the wake reaches nobody, so
    the handler must see the change itself and not wait."""
    row, token = await _node(db_session, cluster_role=CLUSTER_ROLE_MEMBER, hostname="racer")

    async def demote_in_the_window() -> None:
        await _demote(row)

    spy = _fake_subscription(monkeypatch, demote_in_the_window)

    r = await _beat(client, row, token, "ready")

    assert r.status_code == 200, r.text
    assert spy.subscribed == 1
    assert spy.waits == 0
    assert r.json()["desired_cluster_role"] == "none"
    assert r.json()["long_poll"] is False


async def test_seed_answers_at_once_for_a_demote_since_its_last_answer(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The seed reports nothing about a demote; it must be handed the target
    size by the first heartbeat after the commit."""
    now = datetime.now(UTC)
    seed, token = await _node(
        db_session,
        cluster_role=CLUSTER_ROLE_PRIMARY,
        hostname="seed",
        last_seen=now - timedelta(seconds=10),
    )
    leaver, _ = await _node(db_session, cluster_role=CLUSTER_ROLE_MEMBER, hostname="gone")
    await _demote(leaver, db_session)  # stamped just now, after the seed's last answer
    spy = _fake_subscription(monkeypatch)

    r = await _beat(client, seed, token, None)
    assert r.status_code == 200, r.text
    assert r.json()["long_poll"] is False
    assert spy.subscribed == 0

    # The seed's last answer is now later than the demote: held again.
    r = await _beat(client, seed, token, None)
    assert r.json()["long_poll"] is True
    assert spy.subscribed == 1
