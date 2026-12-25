"""#4625 — one router must not hold up another, and a push stays small enough
to be accepted."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import httpx

from spatium_lg_agent import sync as sync_mod
from spatium_lg_agent.bmp import station as station_mod
from spatium_lg_agent.bmp import wire
from spatium_lg_agent.bmp.station import BMPStation

from . import bmp_build as b
from .test_bmp_station_4625 import FakeControlPlane, _cfg, _router

HEAD = b.peer_header(flags=0x40)


def _two_routers() -> list[dict[str, Any]]:
    return [
        _router(),
        dict(_router(address="127.0.0.2"), router_id="r2", name="core"),
    ]


def _feed(st: BMPStation, address: str, *messages: bytes) -> None:
    """Hand a connected router's messages to the station, without a socket."""
    router = st.routers[address]
    router.state = "connected"
    for message in messages:
        st._handle(router, message[5], message[wire.COMMON_HEADER_LEN :])


def _dump(st: BMPStation, address: str, count: int, *, extra: bytes = b"") -> None:
    third = 0 if address == "127.0.0.1" else 1
    _feed(
        st,
        address,
        b.peer_up(HEAD),
        *(
            b.route_monitoring(HEAD, b.update([f"10.{third}.{i}.0/24"], extra=extra))
            for i in range(count)
        ),
    )


async def _station(routers: list[dict[str, Any]]) -> tuple[BMPStation, list]:
    st = BMPStation(_cfg(), ["t"], host="127.0.0.1", port=0)
    cp = FakeControlPlane()
    st.set_routers(routers)
    await st._apply_config()
    return st, [cp]


def test_a_refused_router_does_not_hold_up_another():
    async def go():
        st, (cp,) = await _station(_two_routers())

        async def post(client, path, body):
            if path == "status" and body["routers"][0]["router_id"] == "r1":
                return {"failed": True}
            return await cp.post(client, path, body)

        st._post = post  # type: ignore[method-assign]
        _dump(st, "127.0.0.1", 3)
        _dump(st, "127.0.0.2", 3)
        for _ in range(3):
            await st.sync_once()
        sent = [r["router_id"] for s in cp.statuses for r in s["routers"]]
        assert sent == ["r2"]
        assert len(cp.tables) == 1
        assert len(next(iter(cp.tables.values()))) == 3
        await st._close_listener()

    asyncio.run(go())


def test_one_pass_sends_one_batch_per_table(monkeypatch):
    monkeypatch.setattr(station_mod, "BATCH", 2)

    async def go():
        st, (cp,) = await _station(_two_routers())
        bodies: list[dict[str, Any]] = []

        async def post(client, path, body):
            if path == "routes":
                bodies.append(body)
            data = await cp.post(client, path, body)
            for n in (data or {}).get("neighbours", []):
                n["peer_id"] = n["router_id"]
            return data

        st._post = post  # type: ignore[method-assign]
        _dump(st, "127.0.0.1", 9)
        _dump(st, "127.0.0.2", 3)
        assert await st.sync_once() is True
        assert sorted(body["peer_id"] for body in bodies) == ["r1", "r2"]
        while await st.sync_once():
            pass
        assert len(cp.tables[("r1", "post_policy")]) == 9
        assert len(cp.tables[("r2", "post_policy")]) == 3
        await st._close_listener()

    asyncio.run(go())


def test_a_push_fits_through_the_web_ui():
    """nginx refuses an ``/api/`` body over 1 MiB, which 2,000 paths with their
    communities exceed."""
    many = b"".join(i.to_bytes(4, "big") for i in range(200))

    async def go():
        st, (cp,) = await _station([_router(max_routes=10_000)])
        sizes: list[int] = []

        async def post(client, path, body):
            if path == "routes":
                sizes.append(len(json.dumps(body)))
            return await cp.post(client, path, body)

        st._post = post  # type: ignore[method-assign]
        _feed(st, "127.0.0.1", b.peer_up(HEAD))
        for i in range(1000):
            _feed(
                st,
                "127.0.0.1",
                b.route_monitoring(
                    HEAD,
                    b.update([f"10.{i // 256}.{i % 256}.0/24"], extra=b.attr(8, many)),
                ),
            )
        while await st.sync_once():
            pass
        assert len(cp.tables[("peer-192.0.2.1", "post_policy")]) == 1000
        assert max(sizes) < 1024 * 1024
        await st._close_listener()

    asyncio.run(go())


def test_a_smaller_body_limit_shrinks_the_batch():
    async def go():
        st, (cp,) = await _station([_router()])

        async def post(client, path, body):
            if path == "routes" and len(json.dumps(body)) > 20_000:
                return {"too_large": True}
            return await cp.post(client, path, body)

        st._post = post  # type: ignore[method-assign]
        _dump(st, "127.0.0.1", 200)
        for _ in range(50):
            st.routers["127.0.0.1"].retry_at = 0.0
            await st.sync_once()
        assert len(cp.tables[("peer-192.0.2.1", "post_policy")]) == 200
        await st._close_listener()

    asyncio.run(go())


def test_an_unrelated_change_keeps_the_path_limit_hold():
    async def go():
        st, _ = await _station([_router()])
        st.routers["127.0.0.1"].blocked_until = 10**9
        st.set_routers([_router()])  # the bundle arrived again, unchanged
        await st._apply_config()
        assert st.routers["127.0.0.1"].blocked_until == 10**9
        st.set_routers([_router(max_routes=5000)])
        await st._apply_config()
        assert st.routers["127.0.0.1"].blocked_until == 0.0
        await st._close_listener()

    asyncio.run(go())


def test_a_removed_router_is_shut_out_while_a_push_hangs():
    async def go():
        st = BMPStation(_cfg(), ["t"], host="127.0.0.1", port=0)
        hung = asyncio.Event()

        async def post(client, path, body):
            hung.set()
            await asyncio.sleep(3600)

        st._post = post  # type: ignore[method-assign]
        st.set_routers([_router()])
        task = asyncio.create_task(st.main())
        await asyncio.wait_for(hung.wait(), 5)
        assert st.bound_port
        st.set_routers([])
        for _ in range(100):
            if st.bound_port is None:
                break
            await asyncio.sleep(0.02)
        assert st.bound_port is None
        assert not st.routers
        task.cancel()

    asyncio.run(go())


def test_a_refused_config_poll_closes_the_listener(monkeypatch, tmp_path):
    """The module off (or the collector deleted) answers 404: the cached allow
    list must not keep the port open."""
    order: list[Any] = []
    monkeypatch.setattr(sync_mod, "reauthenticate", lambda *a: order.append("register"))
    loop = SimpleNamespace(
        _reauth_gen=sync_mod.reauth_generation(),
        _current_etag="old",
        _quarantine=SimpleNamespace(retry_due=lambda: False),
        token_ref=["t"],
        cfg=_cfg(),
        bmp=SimpleNamespace(set_routers=order.append),
        _client=lambda: httpx.Client(
            base_url="http://cp",
            transport=httpx.MockTransport(lambda r: httpx.Response(404)),
        ),
    )
    sync_mod.SyncLoop._poll_once(loop)  # type: ignore[arg-type]
    assert order == [[], "register"]


def test_two_devices_behind_one_address_are_named():
    async def go():
        st, _ = await _station([_router()])
        first = await asyncio.open_connection("127.0.0.1", st.bound_port)
        await asyncio.sleep(0.05)
        second = await asyncio.open_connection("127.0.0.1", st.bound_port)
        await asyncio.sleep(0.05)
        assert "two devices" in st.routers["127.0.0.1"].error
        first[1].close()
        second[1].close()
        await st._close_listener()

    asyncio.run(go())
