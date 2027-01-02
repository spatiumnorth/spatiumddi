"""The looking-glass agent long-poll skips the bundle rebuild while nothing moved (#1109).

Two halves, and the second is the one that matters:

* an idle tick (the collector's etag is current, nothing was written) builds no
  bundle at all -- before, every tick of every parked collector assembled the
  whole bundle from the database to produce a 304;
* the version key MOVES for every column the bundle reads, and does not move
  for the heartbeat's own writes. A key that missed a contributor would freeze
  a collector's config while every surface reports converged.

(The DHCP and DNS polls serve a stored bundle since #1111 / #1741 and never
build one on an idle tick, so only the LG poll needs a key.)
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.looking_glass import agents as lg_agents
from app.core.agent_wake import WakeResult
from app.main import app
from app.models.bgp_looking_glass import BGPLGPeer, LookingGlassCollector
from app.services.agents.config_version import VersionCache
from app.services.looking_glass.config_version import (
    LG_COLLECTOR_VOLATILE,
    LG_CONFIG_PROBES,
    LG_PEER_VOLATILE,
    lg_config_version,
)
from tests.conftest import _TestSessionLocal
from tests.test_lg_longpoll_wake_2040 import _estate as _lg_estate
from tests.test_lg_longpoll_wake_2040 import fresh_session_per_request  # noqa: F401


class _IdleWake:
    """``idle`` no-change wakes, then the test fires one after its edit."""

    def __init__(self, idle: int) -> None:
        self.idle = idle
        self.parked = asyncio.Event()
        self.fire = asyncio.Event()
        self.waits = 0

    async def wait(self, timeout: float) -> WakeResult:
        self.waits += 1
        if self.waits <= self.idle:
            return WakeResult.WAKE
        if self.waits == self.idle + 1:
            self.parked.set()
            await asyncio.wait_for(self.fire.wait(), timeout=timeout)
            return WakeResult.WAKE
        await asyncio.sleep(timeout)
        return WakeResult.TIMEOUT


async def _idle_then_edit(
    monkeypatch: pytest.MonkeyPatch,
    module: Any,
    build_name: str,
    url: str,
    headers: dict[str, str],
    edit: Callable[[AsyncSession], Awaitable[None]],
    idle: int = 4,
) -> tuple[int, int, int]:
    """(builds in the idle ticks, builds in total, status of the poll after the edit)."""
    fake = _IdleWake(idle)

    @asynccontextmanager
    async def _subscription(_channels: Any) -> AsyncIterator[_IdleWake]:
        yield fake

    real = getattr(module, build_name)
    builds = {"n": 0}

    async def _counting(*args: Any, **kwargs: Any) -> Any:
        builds["n"] += 1
        return await real(*args, **kwargs)

    monkeypatch.setattr(module, "wake_subscription", _subscription)
    monkeypatch.setattr(module, "LONGPOLL_TIMEOUT_SECONDS", 6)
    monkeypatch.setattr(module, build_name, _counting)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        first = await ac.get(url, headers=headers)
        assert first.status_code == 200, first.text
        etag = first.json()["etag"]
        builds["n"] = 0
        poll = asyncio.create_task(ac.get(url, headers={**headers, "If-None-Match": f'"{etag}"'}))
        await asyncio.wait_for(fake.parked.wait(), timeout=10)
        idle_builds = builds["n"]
        async with _TestSessionLocal() as other:
            await edit(other)
            await other.commit()
        fake.fire.set()
        resp = await asyncio.wait_for(poll, timeout=20)
    return idle_builds, builds["n"], resp.status_code


async def test_an_idle_lg_poll_builds_no_bundle_and_still_sees_an_edit(
    db_session: AsyncSession,
    fresh_session_per_request: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ids = await _lg_estate(db_session)
    lg_agents._BUNDLE_VERSIONS.clear()

    async def edit(other: AsyncSession) -> None:
        await other.execute(
            update(BGPLGPeer).where(BGPLGPeer.id == ids["peer"]).values(peer_asn=65099)
        )

    idle_builds, total, status = await _idle_then_edit(
        monkeypatch,
        lg_agents,
        "build_lg_config_bundle",
        "/api/v1/looking-glass/agents/config",
        {"Authorization": f"Bearer {ids['token']}"},
        edit,
    )
    assert idle_builds == 0, f"{idle_builds} bundle build(s) across idle ticks that changed nothing"
    assert status == 200
    assert total == 1


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(
            lambda ids: update(BGPLGPeer).where(BGPLGPeer.id == ids["peer"]).values(peer_asn=1),
            id="peer-asn",
        ),
        pytest.param(
            lambda ids: update(BGPLGPeer).where(BGPLGPeer.id == ids["peer"]).values(enabled=False),
            id="peer-enabled",
        ),
        pytest.param(
            lambda ids: update(BGPLGPeer)
            .where(BGPLGPeer.id == ids["peer"])
            .values(md5_password_encrypted=b"x"),
            id="peer-md5",
        ),
        pytest.param(
            lambda ids: update(BGPLGPeer)
            .where(BGPLGPeer.id == ids["peer"])
            .values(import_filter={"mode": "scope"}),
            id="peer-filter",
        ),
        pytest.param(
            lambda ids: update(LookingGlassCollector)
            .where(LookingGlassCollector.id == ids["collector"])
            .values(enabled=False),
            id="collector-enabled",
        ),
        pytest.param(
            lambda ids: update(LookingGlassCollector)
            .where(LookingGlassCollector.id == ids["collector"])
            .values(name="renamed"),
            id="collector-name",
        ),
    ],
)
async def test_a_write_to_each_lg_contributor_moves_the_key(
    db_session: AsyncSession, mutate: Callable[[dict[str, Any]], Any]
) -> None:
    ids = await _lg_estate(db_session)

    async def key() -> str:
        db_session.expire_all()
        col = await db_session.get(LookingGlassCollector, ids["collector"])
        assert col is not None
        k = await lg_config_version(db_session, col)
        await db_session.commit()
        return k

    before = await key()
    assert await key() == before
    await db_session.execute(mutate(ids))
    await db_session.commit()
    assert await key() != before


async def test_an_lg_heartbeat_report_does_not_move_the_key(db_session: AsyncSession) -> None:
    ids = await _lg_estate(db_session)

    async def key() -> str:
        db_session.expire_all()
        col = await db_session.get(LookingGlassCollector, ids["collector"])
        assert col is not None
        k = await lg_config_version(db_session, col)
        await db_session.commit()
        return k

    before = await key()
    await db_session.execute(
        update(BGPLGPeer)
        .where(BGPLGPeer.id == ids["peer"])
        .values(session_state="established", prefixes_received=5, prefixes_accepted=5)
    )
    await db_session.execute(
        update(LookingGlassCollector)
        .where(LookingGlassCollector.id == ids["collector"])
        .values(last_seen_at=datetime.now(UTC), status="active")
    )
    await db_session.commit()
    assert await key() == before


def test_the_volatile_column_lists_name_real_columns() -> None:
    for model, names in (
        (BGPLGPeer, LG_PEER_VOLATILE),
        (LookingGlassCollector, LG_COLLECTOR_VOLATILE),
    ):
        cols = set(model.__table__.columns.keys())
        assert set(names) <= cols, f"{model.__name__}: {sorted(set(names) - cols)}"
    assert {p.name for p in LG_CONFIG_PROBES} == {"looking_glass_collector", "bgp_lg_peer"}


def test_a_cached_etag_is_not_trusted_past_the_safety_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = VersionCache(max_age=300.0)
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    cache.store("srv", "k1", "sha256:abc")
    assert cache.hit("srv", "k1", '"sha256:abc"') is not None
    assert cache.hit("srv", "k2", '"sha256:abc"') is None, "a moved key rebuilds"
    assert cache.hit("srv", "k1", '"sha256:other"') is None, "an agent on another etag gets a build"
    now[0] += 301.0
    assert cache.hit("srv", "k1", '"sha256:abc"') is None, "past the interval it rebuilds anyway"
