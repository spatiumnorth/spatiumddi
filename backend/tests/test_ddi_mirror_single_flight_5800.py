"""#5800 — one pull per mirror target at a time: a sweep or "Sync now" that
finds the target's run in progress skips it, and the lock never outlives a
crashed run."""

from __future__ import annotations

import uuid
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
