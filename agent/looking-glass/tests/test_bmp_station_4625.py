"""#4625 — the listener and the control-plane sync, over real sockets."""

from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
from typing import Any

from spatium_lg_agent.bmp import station as station_mod
from spatium_lg_agent.bmp.station import BMPStation
from spatium_lg_agent.config import AgentConfig

from . import bmp_build as b


def _cfg() -> AgentConfig:
    return AgentConfig(
        control_plane_url="http://127.0.0.1:1",
        lg_agent_key="k",
        server_name="c",
        state_dir=Path("/nonexistent"),
        gobgpd_config_path=Path("/nonexistent"),
        gobgpd_bin="",
        gobgp_bin="",
        gobgp_grpc_host="",
        gobgp_grpc_port=1,
        tls_ca_path=None,
        insecure_skip_tls_verify=False,
    )


class FakeControlPlane:
    """Enough of the two BMP endpoints to see what the agent sends."""

    def __init__(self) -> None:
        self.down = False
        self.statuses: list[dict[str, Any]] = []
        self.tables: dict[tuple[str, str], dict[str, str]] = {}
        self.sweeps: list[tuple[str, str]] = []

    async def post(
        self, _client: Any, path: str, body: dict[str, Any]
    ) -> dict[str, Any] | None:
        if self.down:
            return None
        if path == "status":
            self.statuses.append(body)
            return {
                "server_time": "2026-01-01T00:00:00+00:00",
                "neighbours": [
                    {
                        "router_id": r["router_id"],
                        "peer_type": n["peer_type"],
                        "distinguisher": n["distinguisher"],
                        "address": n["address"],
                        "peer_id": f"peer-{n['address']}",
                        "created": False,
                    }
                    for r in body["routers"]
                    for n in r["neighbours"]
                ],
            }
        key = (body["peer_id"], body["rib_view"])
        table = self.tables.setdefault(key, {})
        for route in body.get("routes") or []:
            table[route["prefix"]] = route["next_hop"]
        for gone in body.get("withdrawn") or []:
            table.pop(gone["prefix"], None)
        if body.get("sweep_before"):
            self.sweeps.append(key)
        return {"active_count": len(table)}


def _router(address="127.0.0.1", max_routes=1000, views=("post_policy",)):
    return {
        "router_id": "r1",
        "name": "edge",
        "source_address": address,
        "views": list(views),
        "max_routes": max_routes,
    }


async def _started(routers) -> tuple[BMPStation, FakeControlPlane]:
    st = BMPStation(_cfg(), ["t"], host="127.0.0.1", port=0)
    cp = FakeControlPlane()
    st._post = cp.post  # type: ignore[method-assign]
    st.set_routers(routers)
    await st._apply_config()
    return st, cp


async def _until(st: BMPStation, predicate, timeout=5.0) -> None:
    for _ in range(int(timeout / 0.02)):
        st._retry_at = 0.0
        for router in st.routers.values():
            router.retry_at = 0.0
        await st.sync_once()
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not reached")


async def _closed_by_station(reader: asyncio.StreamReader) -> bool:
    try:
        return await asyncio.wait_for(reader.read(1), 3) == b""
    except ConnectionError:
        return True


def test_no_listener_without_a_router():
    async def go():
        st, _ = await _started([])
        assert st.bound_port is None
        st.set_routers([_router()])
        await st._apply_config()
        assert st.bound_port
        st.set_routers([])
        await st._apply_config()
        assert st.bound_port is None

    asyncio.run(go())


def test_unconfigured_source_is_refused():
    async def go():
        st, _ = await _started([_router(address="192.0.2.77")])
        reader, writer = await asyncio.open_connection("127.0.0.1", st.bound_port)
        assert await _closed_by_station(reader)
        writer.close()
        await st._close_listener()

    asyncio.run(go())


def test_routes_reach_the_control_plane_and_survive_an_outage():
    async def go():
        st, cp = await _started([_router()])
        _, writer = await asyncio.open_connection("127.0.0.1", st.bound_port)
        head = b.peer_header(flags=0x40)
        writer.write(b.initiation() + b.peer_up(head))
        writer.write(b.route_monitoring(head, b.update(["10.0.0.0/24", "10.0.1.0/24"])))
        writer.write(b.eor(head, 1) + b.eor(head, 2))
        key = ("peer-192.0.2.1", "post_policy")
        await _until(st, lambda: key in cp.sweeps)
        assert set(cp.tables[key]) == {"10.0.0.0/24", "10.0.1.0/24"}
        assert cp.statuses[-1]["routers"][0]["sys_name"] == "r1"

        cp.down = True
        writer.write(
            b.route_monitoring(head, b.update(["10.0.2.0/24"], ["10.0.0.0/24"]))
        )
        await writer.drain()
        rib = st.routers["127.0.0.1"].rib
        await _until(st, lambda: rib.route_count == 2)
        await asyncio.sleep(0.05)
        assert set(cp.tables[key]) == {"10.0.0.0/24", "10.0.1.0/24"}
        cp.down = False
        await _until(st, lambda: set(cp.tables[key]) == {"10.0.1.0/24", "10.0.2.0/24"})

        writer.close()
        await _until(
            st, lambda: cp.statuses[-1]["routers"][0]["state"] == "disconnected"
        )
        assert st.budget.used == 0
        await st._close_listener()

    asyncio.run(go())


def test_garbage_and_limit_close_only_that_session():
    async def go():
        st, _ = await _started([_router(max_routes=1)])
        reader, writer = await asyncio.open_connection("127.0.0.1", st.bound_port)
        writer.write(b"GET / HTTP/1.1\r\n\r\n")
        assert await _closed_by_station(reader)
        assert "version" in st.routers["127.0.0.1"].error

        reader, writer = await asyncio.open_connection("127.0.0.1", st.bound_port)
        head = b.peer_header(flags=0x40)
        # A truncated UPDATE is skipped, the session goes on.
        writer.write(b.peer_up(head) + b.route_monitoring(head, b"\xff" * 20))
        writer.write(b.route_monitoring(head, b.update(["10.0.0.0/24"])))
        await _until(st, lambda: st.budget.used == 1)
        assert st.routers["127.0.0.1"].rib.stats["parse_errors"] == 1
        writer.write(b.route_monitoring(head, b.update(["10.0.1.0/24"])))
        assert await _closed_by_station(reader)
        assert "limit" in st.routers["127.0.0.1"].error
        # … and it is held off for a while.
        reader, writer = await asyncio.open_connection("127.0.0.1", st.bound_port)
        assert await _closed_by_station(reader)
        await st._close_listener()

    asyncio.run(go())


def test_source_addresses_are_normalised():
    assert station_mod.normalise_address("::ffff:192.0.2.1") == "192.0.2.1"
    assert station_mod.normalise_address("fe80::1%eth0") == str(
        ipaddress.ip_address("fe80::1")
    )
