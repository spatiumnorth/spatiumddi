"""#5800 — one pull per mirror target at a time: a sweep or "Sync now" that
finds the target's run in progress skips it, and the lock never outlives a
crashed run."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.ddi_mirror import DDIMirrorTarget
from app.tasks import ddi_mirror_sync as task


class _FakeAsyncRedis:
    store: dict[str, str] = {}

    async def set(self, key: str, value: str, nx: bool = False, ex: int | None = None) -> bool:
        if nx and key in self.store:
            return False
        self.store[key] = value
        return True

    async def eval(self, script: str, numkeys: int, key: str, token: str, *rest: Any) -> int:
        if self.store.get(key) != token:
            return 0
        if script == task._RELEASE_LUA:
            del self.store[key]
        return 1

    async def aclose(self) -> None:
        pass


class _Summary:
    ok = True
    error = None
    warning = None
    version = "1"
    object_count = 0


@pytest.fixture(autouse=True)
def _fakes(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeAsyncRedis.store = {}
    monkeypatch.setattr(task, "make_async_redis", lambda *a, **k: _FakeAsyncRedis())

    async def _on(*a: Any, **k: Any) -> bool:
        return True

    monkeypatch.setattr(task, "is_module_enabled", _on)


async def _target(db: AsyncSession) -> uuid.UUID:
    t = DDIMirrorTarget(
        name=f"t-{uuid.uuid4().hex[:6]}",
        base_url="https://gm.test",
        username="admin",
        password_encrypted=encrypt_str("secret"),
        enabled=True,
    )
    db.add(t)
    await db.commit()
    return t.id


@pytest.mark.asyncio
async def test_running_target_is_skipped_by_sweep_and_sync_now(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    tid = await _target(db_session)
    calls: list[uuid.UUID] = []

    async def _fake(db: AsyncSession, target: DDIMirrorTarget) -> _Summary:
        calls.append(target.id)
        return _Summary()

    monkeypatch.setattr("app.services.ddi_mirror.reconcile.reconcile_target", _fake)

    async with task._target_lock(tid) as owned:  # a pull in progress
        assert owned
        sweep = await task._run_sweep()
        now = await task._run_one(str(tid))
    assert calls == []
    assert sweep["skipped_running"] == 1 and sweep["ran"] == 0
    assert now == {"status": "already_running"}

    # Lock released on exit: the next run goes ahead and releases it again.
    assert (await task._run_one(str(tid)))["status"] == "ok"
    assert calls == [tid]
    assert _FakeAsyncRedis.store == {}


@pytest.mark.asyncio
async def test_lock_is_released_when_the_pull_crashes(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    tid = await _target(db_session)

    async def _boom(db: AsyncSession, target: DDIMirrorTarget) -> _Summary:
        raise RuntimeError("boom")

    monkeypatch.setattr("app.services.ddi_mirror.reconcile.reconcile_target", _boom)
    assert (await task._run_one(str(tid)))["status"] == "error"
    assert _FakeAsyncRedis.store == {}


async def _overlapping_pulls(db: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Start a sweep and a "Sync now" on one target while its pull is still running."""
    tid = await _target(db)
    calls: list[uuid.UUID] = []
    started = asyncio.Event()
    release = asyncio.Event()

    async def _slow(db: AsyncSession, target: DDIMirrorTarget) -> _Summary:
        calls.append(target.id)
        started.set()
        await release.wait()
        return _Summary()

    monkeypatch.setattr("app.services.ddi_mirror.reconcile.reconcile_target", _slow)
    first = asyncio.create_task(task._run_one(str(tid)))
    await started.wait()
    second = asyncio.create_task(task._run_sweep())
    third = asyncio.create_task(task._run_one(str(tid)))
    await asyncio.sleep(0.2)  # let the later runs reach the lock (or the pull)
    release.set()
    await asyncio.gather(first, second, third)
    return calls


@pytest.mark.asyncio
async def test_overlapping_runs_pull_once(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert len(await _overlapping_pulls(db_session, monkeypatch)) == 1


@pytest.mark.asyncio
async def test_negative_control_without_the_lock_pulls_repeatedly(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proves the scenario above does duplicate pulls when the lock is a no-op."""

    @contextlib.asynccontextmanager
    async def _no_lock(target_id: uuid.UUID) -> AsyncIterator[bool]:
        yield True

    monkeypatch.setattr(task, "_target_lock", _no_lock)
    assert len(await _overlapping_pulls(db_session, monkeypatch)) >= 2


@pytest.mark.asyncio
async def test_sweep_skips_a_target_that_is_no_longer_due(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The due list is built once; a pull finishing meanwhile must not be repeated."""
    from datetime import UTC, datetime

    await _target(db_session)
    calls: list[uuid.UUID] = []

    async def _fake(db: AsyncSession, target: DDIMirrorTarget) -> _Summary:
        calls.append(target.id)
        return _Summary()

    monkeypatch.setattr("app.services.ddi_mirror.reconcile.reconcile_target", _fake)
    real = task._target_lock

    @contextlib.asynccontextmanager
    async def _finish_first(target_id: uuid.UUID) -> AsyncIterator[bool]:
        # Another run completes between the due list and this target's lock.
        from sqlalchemy import update

        async with real(target_id) as owned:
            from app.db import AsyncSessionLocal  # noqa: PLC0415

            async with AsyncSessionLocal() as other:
                await other.execute(
                    update(DDIMirrorTarget)
                    .where(DDIMirrorTarget.id == target_id)
                    .values(last_synced_at=datetime.now(UTC))
                )
                await other.commit()
            yield owned

    monkeypatch.setattr(task, "_target_lock", _finish_first)
    out = await task._run_sweep()
    assert calls == [] and out["skipped_interval"] == 1


@pytest.mark.asyncio
async def test_heartbeat_does_not_extend_a_lock_it_lost(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(task, "_LOCK_HEARTBEAT_SECONDS", 0.01)
    tid = uuid.uuid4()
    async with task._target_lock(tid) as owned:
        assert owned
        key = f"{task._LOCK_PREFIX}{tid}"
        _FakeAsyncRedis.store[key] = "someone-else"  # lapsed, re-taken by another run
        await asyncio.sleep(0.1)
    # Release is token-checked: the other owner's lock survives.
    assert _FakeAsyncRedis.store[key] == "someone-else"
