"""#4625 — what an edit of a router's entry does to its session and its
path-limit hold, and the words a lost session leaves behind."""

from __future__ import annotations

import asyncio
import errno
from typing import Any

import pytest

from spatium_lg_agent.bmp import station as station_mod
from spatium_lg_agent.bmp.station import BMPStation

from . import bmp_build as b
from .test_bmp_station_4625 import _closed_by_station, _router, _started, _until

HEAD = b.peer_header(flags=0x40)
PRE = b.peer_header()
ADDRESS = "127.0.0.1"
LIMIT = "session closed: more than 2 paths (the router's limit)"


async def _edit(st: BMPStation, **kw: Any) -> None:
    note = kw.pop("description", "")
    st.set_routers([dict(_router(**kw), description=note)])
    await st._apply_config()


async def _connect(
    st: BMPStation, count: int, head: bytes = HEAD
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """A router session that sends ``count`` paths and then stays quiet."""
    reader, writer = await asyncio.open_connection(ADDRESS, st.bound_port)
    writer.write(b.peer_up(head))
    for i in range(count):
        writer.write(b.route_monitoring(head, b.update([f"10.0.{i}.0/24"])))
    await writer.drain()
    return reader, writer


async def _holding(st: BMPStation, count: int) -> None:
    await _until(st, lambda: st.routers[ADDRESS].rib.route_count == count)


def test_a_limit_below_what_a_quiet_session_holds_closes_it_at_once():
    async def go():
        st, cp = await _started([_router(max_routes=10)])
        reader, writer = await _connect(st, 3)
        await _holding(st, 3)

        await _edit(st, max_routes=3)  # exactly what is held: still allowed
        assert st.routers[ADDRESS].state == "connected"

        await _edit(st, max_routes=2)
        router = st.routers[ADDRESS]
        assert await _closed_by_station(reader)
        assert router.error == LIMIT
        assert router.blocked_until > 0
        assert st.budget.used == 0
        await _until(st, lambda: cp.statuses[-1]["routers"][0]["error"] == LIMIT)
        again, w2 = await asyncio.open_connection(ADDRESS, st.bound_port)
        assert await _closed_by_station(again)
        writer.close()
        w2.close()
        await st._close_listener()

    asyncio.run(go())


@pytest.mark.parametrize(
    "edit",
    [
        {"max_routes": 1000},
        {"max_routes": 2, "views": ("post_policy", "loc_rib")},
        {"max_routes": 1000, "views": ("loc_rib",)},
        {"max_routes": 2, "description": "moved to the lab"},
    ],
)
def test_any_edit_of_the_entry_lifts_the_hold(edit):
    async def go():
        st, _ = await _started([_router(max_routes=2)])
        reader, writer = await _connect(st, 3)
        assert await _closed_by_station(reader)
        assert st.routers[ADDRESS].blocked_until > 0

        await _edit(st, **edit)
        assert st.routers[ADDRESS].blocked_until == 0.0
        _, again = await asyncio.open_connection(ADDRESS, st.bound_port)
        await _until(st, lambda: st.routers[ADDRESS].state == "connected")
        writer.close()
        again.close()
        await st._close_listener()

    asyncio.run(go())


def test_tables_and_limit_edited_together_reconnect_exceed_and_hold():
    async def go():
        st, _ = await _started([_router(max_routes=10)])
        reader, writer = await _connect(st, 3)
        await _holding(st, 3)

        # The new tables may hold less, so the edit alone holds nothing back.
        await _edit(st, max_routes=2, views=("post_policy", "loc_rib"))
        router = st.routers[ADDRESS]
        assert await _closed_by_station(reader)
        assert router.blocked_until == 0.0
        writer.close()

        reader, writer = await _connect(st, 3)
        assert await _closed_by_station(reader)
        assert router.error == LIMIT
        assert router.blocked_until > 0
        writer.close()

        # Raised, but still under what the router sends: one more try, held.
        await _edit(st, max_routes=1, views=("post_policy", "loc_rib"))
        await _edit(st, max_routes=2, views=("post_policy", "loc_rib"))
        reader, writer = await _connect(st, 3)
        assert await _closed_by_station(reader)
        assert router.error == LIMIT
        assert router.blocked_until > 0
        writer.close()
        await st._close_listener()

    asyncio.run(go())


def test_a_table_dropped_with_the_limit_lowered_is_not_held():
    async def go():
        st, _ = await _started([_router(max_routes=10, views=("pre_policy",))])
        reader, writer = await _connect(st, 3, PRE)
        await _holding(st, 3)
        await _edit(st, max_routes=2, views=("post_policy",))
        assert await _closed_by_station(reader)
        writer.close()

        _, writer = await _connect(st, 2)
        await _holding(st, 2)
        assert st.routers[ADDRESS].blocked_until == 0.0
        writer.close()
        await st._close_listener()

    asyncio.run(go())


def test_an_edit_while_a_message_is_half_read():
    async def go():
        st, _ = await _started([_router()])
        reader, writer = await _connect(st, 1)
        await _holding(st, 1)
        writer.write(b.route_monitoring(HEAD, b.update(["10.1.0.0/24"]))[:12])
        await writer.drain()
        await asyncio.sleep(0.05)
        await _edit(st, views=("loc_rib",))
        assert await _closed_by_station(reader)
        await asyncio.sleep(0.05)
        router = st.routers[ADDRESS]
        assert router.error == "views changed; waiting for the router to reconnect"
        assert st.budget.used == 0
        writer.close()
        await st._close_listener()

    asyncio.run(go())


def test_a_message_that_never_arrives_in_full_says_so(monkeypatch):
    monkeypatch.setattr(station_mod, "BODY_TIMEOUT", 0.1)

    async def go():
        st, _ = await _started([_router()])
        reader, writer = await _connect(st, 1)
        writer.write(b.route_monitoring(HEAD, b.update(["10.1.0.0/24"]))[:12])
        assert await _closed_by_station(reader)
        assert (
            st.routers[ADDRESS].error
            == "session closed: a message did not arrive in full"
        )
        writer.close()
        await st._close_listener()

    asyncio.run(go())


@pytest.mark.parametrize(
    "lost, words",
    [
        (errno.ETIMEDOUT, station_mod.NO_ANSWER),
        (errno.EHOSTUNREACH, station_mod.NO_ANSWER),
        (errno.ECONNRESET, "connection closed by the router"),
    ],
)
def test_a_lost_connection_is_named_for_what_happened(lost, words):
    async def go():
        st, _ = await _started([_router()])

        async def read(*_: Any) -> None:
            raise OSError(lost, "from the socket")

        st._read_session = read  # type: ignore[method-assign]
        reader, writer = await asyncio.open_connection(ADDRESS, st.bound_port)
        assert await _closed_by_station(reader)
        assert st.routers[ADDRESS].error == words
        writer.close()
        await st._close_listener()

    asyncio.run(go())
