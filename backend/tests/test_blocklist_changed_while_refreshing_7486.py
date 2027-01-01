"""#7486: what a feed refresh stores belongs to what the list shows.

A refresh read the list, downloaded, and wrote the result without looking
again: a list whose feed address or subdomain setting was changed meanwhile
showed the new one and "success" and held entries built from the old one. A
second request made meanwhile (the Refresh pressed for the new address, or the
one a change to "by syntax" queues) ended at once with ``already_refreshing``.

The task runs on its own engine, as in the worker, and the edit runs through
the real handler on another connection; only the download is held.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dns import blocklist_router
from app.core.safe_fetch import FetchRefusedError
from app.models.auth import User
from app.models.dns import DNSBlockList, DNSBlockListEntry
from app.tasks import dns as dns_tasks
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token
from tests.test_ipam_overlap_race_6273 import engine

__all__ = ["engine"]  # the fixture, re-used

pytestmark = pytest.mark.asyncio

OLD = "http://93.184.216.34/old.txt"
NEW = "http://93.184.216.34/new.txt"


class _Marks:
    """The two Redis commands the marks need; ``down`` is a Redis that is away."""

    def __init__(self) -> None:
        self.keys: set[str] = set()
        self.down = False

    async def set(self, key: str, _value: str, **_kw: Any) -> None:
        if self.down:
            raise ConnectionError("away")
        self.keys.add(key)

    async def delete(self, key: str) -> int:
        if self.down:
            raise ConnectionError("away")
        there = key in self.keys
        self.keys.discard(key)
        return int(there)

    async def aclose(self) -> None:
        return None


class Feed:
    """The feed server. The first download waits for ``release``."""

    marks: _Marks

    def __init__(self) -> None:
        self.bodies = {OLD: "old.example.com\n", NEW: "new.example.com\n"}
        self.fetched: list[str] = []
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.refuse_first = False
        self.queued: list[dict[str, Any]] = []

    async def get(self, url: str, **_kw: Any) -> str:
        self.fetched.append(url)
        body = self.bodies[url]  # what the server had when asked
        if len(self.fetched) == 1:
            self.started.set()
            await asyncio.wait_for(self.release.wait(), timeout=30)
            if self.refuse_first:
                raise FetchRefusedError("no")
        return body


@pytest.fixture
def feed(monkeypatch: pytest.MonkeyPatch) -> Feed:
    server = Feed()

    async def _noop(_channel: str) -> None:
        return None

    monkeypatch.setattr(dns_tasks, "safe_get_text", server.get)
    monkeypatch.setattr(dns_tasks, "publish_wake", _noop)
    server.marks = _Marks()
    monkeypatch.setattr(
        dns_tasks, "make_async_redis", lambda *_a, **_kw: server.marks, raising=False
    )
    monkeypatch.setattr(
        dns_tasks.refresh_blocklist_feed, "apply_async", lambda **kw: server.queued.append(kw)
    )
    monkeypatch.setattr(blocklist_router, "_enqueue_initial_refresh", lambda _bl: None)
    return server


@pytest.fixture
async def user_id(db_session: AsyncSession) -> Any:
    await _superadmin_token(db_session)
    await db_session.commit()
    return (await db_session.execute(select(User.id).limit(1))).scalar_one()


async def _list(db_session: AsyncSession, **fields: Any) -> str:
    bl = DNSBlockList(
        **{
            "name": "feed",
            "source_type": "url",
            "feed_url": OLD,
            "feed_format": "domains",
            "feed_wildcard_mode": "always",
            **fields,
        }
    )
    db_session.add(bl)
    await db_session.commit()
    return str(bl.id)


def _edit(engine: AsyncEngine, user_id: Any, list_id: str, **changes: Any) -> Awaitable[Any]:
    async def _run() -> Any:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            user = await db.get(User, user_id)
            assert user is not None
            return await blocklist_router.update_blocklist(
                list_id, blocklist_router.BlockListUpdate(**changes), db, user
            )

    return _run()


def _refresh(list_id: str) -> asyncio.Task[dict[str, int | str]]:
    return asyncio.create_task(dns_tasks._refresh_blocklist_feed_async(list_id))


async def _entries(engine: AsyncEngine, list_id: str) -> dict[str, bool]:
    async with AsyncSession(engine) as db:
        rows = await db.execute(
            select(DNSBlockListEntry.domain, DNSBlockListEntry.is_wildcard).where(
                DNSBlockListEntry.list_id == list_id
            )
        )
        return dict(rows.tuples().all())


async def _state(engine: AsyncEngine, list_id: str) -> tuple[str | None, str | None]:
    async with AsyncSession(engine) as db:
        row = await db.execute(
            select(DNSBlockList.last_sync_status, DNSBlockList.last_sync_error).where(
                DNSBlockList.id == list_id
            )
        )
        status, error = row.one()
        return status, error


async def _during_the_download(
    feed: Feed, list_id: str, change: Callable[[], Awaitable[Any]]
) -> dict[str, int | str]:
    refresh = _refresh(list_id)
    await asyncio.wait_for(feed.started.wait(), timeout=30)
    await change()
    feed.release.set()
    return await asyncio.wait_for(refresh, timeout=60)


# What is changed, and the entries the list must then hold.
CHANGES: dict[str, tuple[dict[str, Any], dict[str, bool]]] = {
    "address": ({"feed_url": NEW}, {"new.example.com": True}),
    "never": ({"feed_wildcard_mode": "never"}, {"old.example.com": False}),
    "by-syntax": ({"feed_wildcard_mode": "by_syntax"}, {"old.example.com": False}),
}


@pytest.mark.parametrize("change", list(CHANGES))
async def test_a_change_during_the_download_arrives(
    change: str, engine: AsyncEngine, db_session: AsyncSession, feed: Feed, user_id: Any
) -> None:
    list_id = await _list(db_session)
    fields, expected = CHANGES[change]
    out = await _during_the_download(
        feed, list_id, lambda: _edit(engine, user_id, list_id, **fields)
    )
    assert out["status"] == "success"
    assert await _entries(engine, list_id) == expected
    assert await _state(engine, list_id) == ("success", None)


@pytest.mark.parametrize("change", list(CHANGES))
async def test_the_same_change_between_two_refreshes(
    change: str, engine: AsyncEngine, db_session: AsyncSession, feed: Feed, user_id: Any
) -> None:
    """Control: no refresh running while the list is changed."""
    list_id = await _list(db_session)
    fields, expected = CHANGES[change]
    feed.release.set()
    await _refresh(list_id)
    await _edit(engine, user_id, list_id, **fields)
    await _refresh(list_id)
    assert await _entries(engine, list_id) == expected


async def test_the_old_address_failing_is_not_recorded_on_the_new_one(
    engine: AsyncEngine, db_session: AsyncSession, feed: Feed, user_id: Any
) -> None:
    list_id = await _list(db_session)
    feed.refuse_first = True
    await _during_the_download(feed, list_id, lambda: _edit(engine, user_id, list_id, feed_url=NEW))
    assert await _entries(engine, list_id) == {"new.example.com": True}
    assert await _state(engine, list_id) == ("success", None)


async def test_a_list_deleted_during_the_download_ends_quietly(
    engine: AsyncEngine, db_session: AsyncSession, feed: Feed
) -> None:
    list_id = await _list(db_session)

    async def _delete() -> None:
        async with AsyncSession(engine) as db:
            await db.execute(delete(DNSBlockList).where(DNSBlockList.id == list_id))
            await db.commit()

    out = await _during_the_download(feed, list_id, _delete)
    assert out["status"] == "not_found"


async def test_a_refresh_pressed_during_one_runs_after_it(
    engine: AsyncEngine, db_session: AsyncSession, feed: Feed
) -> None:
    """Presses during a refresh end at once, holding no worker place, and one
    refresh is queued for all of them when the running one is done."""
    list_id = await _list(db_session)
    first = _refresh(list_id)
    await asyncio.wait_for(feed.started.wait(), timeout=30)
    feed.bodies[OLD] = "later.example.com\n"  # the feed moved on
    for _press in range(2):
        out = await asyncio.wait_for(_refresh(list_id), timeout=20)
        assert out["status"] == "already_refreshing"
    assert feed.fetched == [OLD]  # nothing ran beside the first
    assert feed.queued == []  # and nothing is queued before it has ended
    feed.release.set()
    await asyncio.wait_for(first, timeout=60)
    assert feed.queued == [{"args": [list_id], "countdown": 0}]

    await _refresh(list_id)  # the queued one
    assert await _entries(engine, list_id) == {"later.example.com": True}
    assert len(feed.queued) == 1  # it asks for no further one
    assert feed.marks.keys == set()


async def test_a_refresh_that_fails_is_followed_by_the_one_asked_for(
    db_session: AsyncSession, feed: Feed
) -> None:
    list_id = await _list(db_session)
    feed.refuse_first = True
    first = _refresh(list_id)
    await asyncio.wait_for(feed.started.wait(), timeout=30)
    await _refresh(list_id)
    feed.release.set()
    await asyncio.wait_for(first, timeout=60)
    assert feed.queued == [{"args": [list_id], "countdown": 0}]


async def test_a_retry_that_finds_the_list_busy_asks_for_nothing(
    db_session: AsyncSession, feed: Feed
) -> None:
    """The refresh it meets began after the failure it belongs to."""
    list_id = await _list(db_session)
    first = _refresh(list_id)
    await asyncio.wait_for(feed.started.wait(), timeout=30)
    out = await asyncio.wait_for(
        dns_tasks._refresh_blocklist_feed_async(list_id, is_retry=True), timeout=20
    )
    assert out["status"] == "already_refreshing"
    assert feed.marks.keys == set()
    feed.release.set()
    await asyncio.wait_for(first, timeout=60)
    assert feed.queued == []


@pytest.mark.parametrize("retries", [0, 2])
def test_the_task_says_whether_it_is_a_retry(monkeypatch: pytest.MonkeyPatch, retries: int) -> None:
    told = []

    async def _core(_list_id: str, is_retry: bool = False) -> dict[str, int | str]:
        told.append(is_retry)
        return {"status": "success"}

    monkeypatch.setattr(dns_tasks, "_refresh_blocklist_feed_async", _core)
    task = dns_tasks.refresh_blocklist_feed
    task.push_request(retries=retries)
    try:
        task.run("x")
    finally:
        task.pop_request()
    assert told == [retries > 0]


async def test_a_feed_that_fails_slowly_is_not_asked_without_end(
    db_session: AsyncSession, feed: Feed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One press during a refresh of a feed that fails after a while. celery's
    side is played here: each failure comes back as a retry, at most three."""
    list_id = await _list(db_session)
    asked = []

    async def _fails_slowly(_url: str, **_kw: Any) -> str:
        asked.append(1)
        await asyncio.sleep(0.5)
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(dns_tasks, "safe_get_text", _fails_slowly)
    running: set[asyncio.Task[None]] = set()

    async def _task(retries: int = 0) -> None:
        try:
            await dns_tasks._refresh_blocklist_feed_async(list_id, is_retry=retries > 0)
        except httpx.HTTPError:
            if retries < 3 and len(asked) < 30:
                await asyncio.sleep(0.25)  # the queued refresh is at work by then
                _start(retries + 1)

    def _start(retries: int = 0) -> None:
        job = asyncio.create_task(_task(retries))
        running.add(job)
        job.add_done_callback(running.discard)

    monkeypatch.setattr(dns_tasks.refresh_blocklist_feed, "apply_async", lambda **_kw: _start())
    _start()
    while not asked:
        await asyncio.sleep(0.02)
    _start()  # the press
    while running:
        await asyncio.sleep(0.1)
    # The first, and the one asked for with its three retries.
    assert len(asked) == 5


async def test_a_press_as_the_refresh_ends_runs_itself(
    engine: AsyncEngine,
    db_session: AsyncSession,
    feed: Feed,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The list is busy at the first look and free at the second: the refresh
    that has gone looked for the mark too early to see it."""
    list_id = await _list(db_session)
    feed.release.set()
    real, looks = dns_tasks._try_lock_list, []

    async def _busy_once(db: AsyncSession, lid: str) -> bool:
        looks.append(lid)
        return False if len(looks) == 1 else await real(db, lid)

    monkeypatch.setattr(dns_tasks, "_try_lock_list", _busy_once)
    out = await dns_tasks._refresh_blocklist_feed_async(list_id)
    assert out["status"] == "success"
    assert await _entries(engine, list_id) == {"old.example.com": True}
    assert feed.queued == []


async def test_without_redis_the_press_is_queued_for_later(
    db_session: AsyncSession, feed: Feed
) -> None:
    list_id = await _list(db_session)
    feed.marks.down = True
    first = _refresh(list_id)
    await asyncio.wait_for(feed.started.wait(), timeout=30)
    await asyncio.wait_for(_refresh(list_id), timeout=20)
    assert feed.queued == [{"args": [list_id], "countdown": dns_tasks._REFRESH_REQUEUE_SECONDS}]
    feed.release.set()
    assert (await asyncio.wait_for(first, timeout=60))["status"] == "success"


async def test_an_edit_restamping_while_the_result_is_written(
    engine: AsyncEngine,
    db_session: AsyncSession,
    feed: Feed,
    user_id: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The edit holds the list row and waits for entries the refresh has
    changed. The refresh must give way, not deadlock with it."""
    list_id = await _list(db_session)
    feed.release.set()
    await _refresh(list_id)
    feed.bodies[OLD] = "other.example.com\n"  # the next refresh deletes the row

    written, edit_started = asyncio.Event(), asyncio.Event()
    real = dns_tasks._lock_if_unchanged

    async def _held(*args: Any) -> bool:
        if not written.is_set():
            written.set()
            await asyncio.wait_for(edit_started.wait(), timeout=30)
        return await real(*args)

    monkeypatch.setattr(dns_tasks, "_lock_if_unchanged", _held)
    refresh = _refresh(list_id)
    await asyncio.wait_for(written.wait(), timeout=30)
    edit = asyncio.create_task(_edit(engine, user_id, list_id, feed_wildcard_mode="never"))
    async with AsyncSession(engine) as db:
        async with asyncio.timeout(20):
            while not await db.scalar(
                text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")
            ):
                await db.rollback()
                await asyncio.sleep(0.05)
    edit_started.set()
    await asyncio.wait_for(asyncio.gather(refresh, edit), timeout=60)
    assert await _entries(engine, list_id) == {"other.example.com": False}
    assert await _state(engine, list_id) == ("success", None)


async def test_a_list_that_keeps_changing_is_queued_again(
    db_session: AsyncSession, feed: Feed, monkeypatch: pytest.MonkeyPatch
) -> None:
    list_id = await _list(db_session)
    feed.release.set()

    async def _never(*_a: Any) -> bool:
        return False

    monkeypatch.setattr(dns_tasks, "_lock_if_unchanged", _never)
    out = await dns_tasks._refresh_blocklist_feed_async(list_id)
    assert out["status"] == "requeued"
    assert len(feed.fetched) == dns_tasks._SETTINGS_ATTEMPTS
    assert feed.queued == [{"args": [list_id], "countdown": dns_tasks._REFRESH_REQUEUE_SECONDS}]
