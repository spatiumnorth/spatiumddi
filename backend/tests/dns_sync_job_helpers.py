"""Drive the DNS server / group sync job in-process (#5337).

The sync endpoints answer 202 and enqueue ``run_sync_job``; a test captures
that call instead of reaching a broker, runs the job body on the test
database, and reads the end state back through the status route.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient, Response

from app.services.dns import sync_job as sj
from app.tasks import dns_sync_job
from tests.conftest import _TestSessionLocal


class FakeAsyncRedis:
    """The few redis-py calls the job store makes, with no TTL expiry."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.ttl: dict[str, int] = {}

    async def set(
        self, key: str, value: str, nx: bool = False, ex: int | None = None, **_: Any
    ) -> bool:
        if nx and key in self.store:
            return False
        self.store[key] = value
        self.ttl[key] = ex or 0
        return True

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def eval(self, script: str, numkeys: int, key: str, *argv: Any) -> Any:
        """The store's Lua scripts, by identity."""
        cur = self.store.get(key)
        if script == sj._TAKE:
            queued, owner, ttl = argv
            if cur is None or cur == queued:
                self.store[key], self.ttl[key] = owner, int(ttl)
                return ""
            return cur
        if script == sj._EXTEND:
            owner, ttl = argv
            if cur is None:
                self.store[key] = owner
            elif cur != owner:
                return 0
            self.ttl[key] = int(ttl)
            return 1
        if script == sj._RELEASE_IF_OWNER:
            if cur != argv[0]:
                return 0
            del self.store[key]
            return 1
        raise AssertionError(f"unexpected script {script!r}")

    async def aclose(self) -> None:
        pass


def install(monkeypatch: pytest.MonkeyPatch) -> tuple[FakeAsyncRedis, list[tuple[Any, ...]]]:
    """Fake Redis for the store and a capture of the enqueued task calls."""
    fake = FakeAsyncRedis()
    monkeypatch.setattr(sj, "make_async_redis", lambda *a, **k: fake)
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(
        dns_sync_job.run_sync_job, "delay", lambda *args: calls.append(args), raising=False
    )

    async def _no_wake(*_channels: str) -> None:
        return None

    monkeypatch.setattr(dns_sync_job, "publish_wake", _no_wake)
    return fake, calls


async def run_call(call: tuple[Any, ...]) -> dict[str, Any]:
    """Run one captured ``run_sync_job`` call the way the worker does."""
    job_id, group_id, server_id, import_new_zones, actor = call
    store = sj.SyncJobStore()
    try:
        return await dns_sync_job.run_job(
            _TestSessionLocal,
            store,
            job_id=job_id,
            group_id=uuid.UUID(group_id),
            server_id=uuid.UUID(server_id) if server_id else None,
            import_new_zones=import_new_zones,
            actor=actor,
        )
    finally:
        await store.aclose()


async def sync_and_wait(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    url: str,
    headers: dict[str, str],
    params: dict[str, str] | None = None,
) -> dict[str, Any]:
    """POST a sync, run its job, return the finished job from the status route."""
    _fake, calls = install(monkeypatch)
    resp: Response = await client.post(url, params=params, headers=headers)
    assert resp.status_code == 202, resp.text
    (call,) = calls
    await run_call(call)
    group_url = url.split("/servers/")[0].removesuffix("/sync-with-servers")
    got = await client.get(f"{group_url}/sync-jobs/{resp.json()['job_id']}", headers=headers)
    assert got.status_code == 200, got.text
    job: dict[str, Any] = got.json()
    return job
