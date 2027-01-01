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


class Feed:
    """The feed server. The first download waits for ``release``."""

    def __init__(self) -> None:
        self.bodies = {OLD: "old.example.com\n", NEW: "new.example.com\n"}
        self.fetched: list[str] = []
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.refuse_first = False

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
    monkeypatch.setattr(dns_tasks, "_REFRESH_WAIT_POLL", 0.05, raising=False)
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
    """One press waits and fetches again; further ones are covered by it, and
    the two never run side by side."""
    list_id = await _list(db_session)
    first = _refresh(list_id)
    await asyncio.wait_for(feed.started.wait(), timeout=30)
    feed.bodies[OLD] = "later.example.com\n"  # the feed moved on
    second = _refresh(list_id)
    async with AsyncSession(engine) as db:
        async with asyncio.timeout(20):
            while not await db.scalar(
                text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c"),
                {"c": 0x424C4632},
            ):
                if second.done():
                    break
                await asyncio.sleep(0.05)
    third = _refresh(list_id)
    done, _ = await asyncio.wait({third}, timeout=20)
    assert done
    assert (await third)["status"] == "already_refreshing"
    assert feed.fetched == [OLD]  # nothing ran beside the first
    feed.release.set()
    await asyncio.wait_for(asyncio.gather(first, second), timeout=60)
    assert await _entries(engine, list_id) == {"later.example.com": True}
    assert feed.fetched == [OLD, OLD]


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
    queued: list[dict[str, Any]] = []
    monkeypatch.setattr(
        dns_tasks.refresh_blocklist_feed, "apply_async", lambda **kw: queued.append(kw)
    )

    async def _never(*_a: Any) -> bool:
        return False

    monkeypatch.setattr(dns_tasks, "_lock_if_unchanged", _never)
    out = await dns_tasks._refresh_blocklist_feed_async(list_id)
    assert out["status"] == "requeued"
    assert len(feed.fetched) == dns_tasks._SETTINGS_ATTEMPTS
    assert queued == [{"args": [list_id], "countdown": dns_tasks._REFRESH_REQUEUE_SECONDS}]
