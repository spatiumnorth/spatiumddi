"""The BMP listener and the control-plane sync, one asyncio loop in a thread.

Who may connect is the config bundle's ``bmp_routers`` and nothing else: a
connection from any other address is closed at once, and with no router
configured there is no listener at all. BMP carries no authentication, so keep
the path between router and collector a trusted one. The allow list comes from
the cached bundle too, so it holds while the control plane is away
(non-negotiable #5).

Nothing is ever written to a router (RFC 7854 section 3.2).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
import structlog

from ..bootstrap import reauthenticate
from ..config import AgentConfig
from . import wire
from .rib import Budget, CapExceeded, Neighbour, RouterRib, format_prefix, route_entry

log = structlog.get_logger(__name__)

# A message body must arrive within this once its header has.
BODY_TIMEOUT = 60.0
# Unparseable messages before the session is dropped.
MAX_PARSE_ERRORS = 100
# After a router exceeds its path limit, how long it is refused.
CAP_HOLD_SECONDS = 300.0
BATCH = 2000
STATUS_INTERVAL = 30.0
# Re-check a table's row count against the control plane this often, so a
# restored or edited database is noticed.
VERIFY_INTERVAL = 600.0
_YIELD_EVERY = 200


@dataclass(frozen=True)
class RouterConfig:
    router_id: str
    name: str
    source_address: str
    views: frozenset[str]
    max_routes: int


def normalise_address(value: str) -> str:
    addr = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def parse_router_configs(raw: list[dict[str, Any]]) -> dict[str, RouterConfig]:
    """``source address -> RouterConfig``; a bad entry is skipped, not fatal."""
    out: dict[str, RouterConfig] = {}
    for item in raw:
        try:
            address = normalise_address(item["source_address"])
            out[address] = RouterConfig(
                router_id=str(item["router_id"]),
                name=str(item.get("name") or address),
                source_address=address,
                views=frozenset(item.get("views") or ()),
                max_routes=int(item["max_routes"]),
            )
        except (KeyError, TypeError, ValueError):
            log.warning("bmp_router_config_invalid", item=item)
    return out


class Router:
    """One configured router and its current session, if any."""

    def __init__(self, config: RouterConfig, budget: Budget) -> None:
        self.config = config
        self.rib = RouterRib(config.views, config.max_routes, budget)
        self.writer: asyncio.StreamWriter | None = None
        self.state = "never"
        self.sys_name: str | None = None
        self.sys_descr: str | None = None
        self.error: str | None = None
        self.connected_at = 0.0
        self.last_peer_up = 0.0
        self.blocked_until = 0.0
        self.status_due = True

    def disconnected(self, error: str | None) -> None:
        self.writer = None
        self.state = "disconnected"
        self.error = error or self.error
        self.rib.clear()
        self.status_due = True

    def close(self, error: str) -> None:
        if self.writer is not None:
            self.writer.close()
        self.disconnected(error)

    def neighbours_complete(self, now: float) -> bool:
        """The router has had time to announce and dump every neighbour."""
        if self.state != "connected" or now - self.connected_at < 60.0:
            return False
        if now - self.last_peer_up < 30.0:
            return False
        return all(
            nb.dump_complete(view, now)
            for nb in self.rib.neighbours.values()
            if nb.up
            for view in nb.tables
        )

    def report(self, now: float) -> dict[str, Any]:
        neighbours = []
        for nb in self.rib.neighbours.values():
            peer_type, distinguisher, address = nb.key
            neighbours.append(
                {
                    "peer_type": peer_type,
                    "distinguisher": distinguisher,
                    "address": address,
                    "bgp_id": nb.bgp_id,
                    "peer_asn": nb.asn,
                    "local_asn": nb.local_asn,
                    "vrf_name": nb.vrf_name,
                    "up": nb.up,
                    "down_reason": nb.down_reason,
                    "deconfigured": nb.deconfigured,
                    "address_families": nb.address_families,
                    "view_counts": self.rib.view_counts(nb),
                }
            )
        return {
            "router_id": self.config.router_id,
            "state": self.state,
            "sys_name": self.sys_name,
            "sys_descr": self.sys_descr,
            "error": self.error,
            "route_count": self.rib.route_count,
            "stats": self.rib.stats,
            "neighbours_complete": self.neighbours_complete(now),
            "neighbours": neighbours,
        }


class BMPStation:
    """Listener, sessions and sync. ``set_routers`` is thread-safe; everything
    else runs on the station's own event loop."""

    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        *,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        self.cfg = cfg
        self.token_ref = token_ref
        self.host = host or cfg.bmp_listen_address
        self.port = cfg.bmp_port if port is None else port
        self.routers: dict[str, Router] = {}  # keyed by source address
        self.budget = Budget()
        self._server: asyncio.Server | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake: asyncio.Event | None = None
        self._stop = threading.Event()
        self._pending: list[dict[str, Any]] | None = None
        self._pending_lock = threading.Lock()
        self._last_status = 0.0
        # While the control plane fails, wait longer between attempts.
        self._retry_delay = 0.0
        self._retry_at = 0.0
        self._refused: dict[str, float] = {}

    # ── Lifecycle ────────────────────────────────────────────────────────

    def set_routers(self, raw: list[dict[str, Any]]) -> None:
        with self._pending_lock:
            self._pending = list(raw)
        self._poke()

    def stop(self) -> None:
        self._stop.set()
        self._poke()

    def _poke(self) -> None:
        loop, wake = self._loop, self._wake
        if loop is not None and wake is not None:
            with contextlib.suppress(RuntimeError):  # loop already closed
                loop.call_soon_threadsafe(wake.set)

    def run(self) -> None:
        asyncio.run(self.main())

    async def main(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        try:
            while not self._stop.is_set():
                try:
                    await self._apply_config()
                    await self.sync_once()
                except Exception:
                    log.exception("bmp_sync_cycle_failed")
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._wake.wait(), timeout=2.0)
                    # A burst of Peer Ups becomes one status report.
                    await asyncio.sleep(0.2)
                self._wake.clear()
        finally:
            for router in self.routers.values():
                router.close("collector stopping")
            await self._close_listener()

    # ── Config ───────────────────────────────────────────────────────────

    async def _apply_config(self) -> None:
        with self._pending_lock:
            raw, self._pending = self._pending, None
        if raw is not None:
            wanted = parse_router_configs(raw)
            for address, router in list(self.routers.items()):
                new = wanted.get(address)
                if new is None or new.router_id != router.config.router_id:
                    router.close("removed from the configuration")
                    del self.routers[address]
                elif new.views != router.config.views:
                    # A newly enabled view needs the router's dump again.
                    if router.writer is not None:
                        router.close(
                            "views changed; waiting for the router to reconnect"
                        )
                    router.config, router.rib.views = new, new.views
                    router.rib.max_routes = new.max_routes
                else:
                    router.config = new
                    router.rib.max_routes = new.max_routes
                    router.blocked_until = 0.0
            for address, config in wanted.items():
                if address not in self.routers:
                    self.routers[address] = Router(config, self.budget)
        if self.routers and self._server is None:
            await self._open_listener()
        elif not self.routers and self._server is not None:
            await self._close_listener()

    async def _open_listener(self) -> None:
        try:
            if self.host:
                self._server = await asyncio.start_server(
                    self._serve, self.host, self.port
                )
            else:
                # One dual-stack socket where IPv6 exists.
                family = (
                    socket.AF_INET6 if socket.has_dualstack_ipv6() else socket.AF_INET
                )
                sock = socket.create_server(
                    ("", self.port),
                    family=family,
                    dualstack_ipv6=family == socket.AF_INET6,
                )
                self._server = await asyncio.start_server(self._serve, sock=sock)
        except OSError as exc:
            log.error("bmp_listen_failed", port=self.port, error=str(exc))
            for router in self.routers.values():
                router.error = f"collector cannot listen on port {self.port}: {exc}"
                router.status_due = True
            return
        log.info("bmp_listening", port=self.bound_port, routers=len(self.routers))

    @property
    def bound_port(self) -> int | None:
        if self._server is None or not self._server.sockets:
            return None
        return int(self._server.sockets[0].getsockname()[1])

    async def _close_listener(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None
            log.info("bmp_listener_closed")

    # ── Sessions ─────────────────────────────────────────────────────────

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        try:
            address = normalise_address(peer[0])
        except (TypeError, ValueError, IndexError):
            writer.close()
            return
        router = self.routers.get(address)
        now = time.monotonic()
        if router is None or now < router.blocked_until:
            if now - self._refused.get(address, 0.0) > 60.0:
                if len(self._refused) > 1000:
                    self._refused.clear()
                self._refused[address] = now
                log.warning(
                    "bmp_connection_refused",
                    source=address,
                    reason=(
                        "not a configured router"
                        if router is None
                        else "over its path limit"
                    ),
                )
            writer.close()
            return
        if router.writer is not None:
            # One session per router; the newer one wins (a restarted router
            # leaves a dead connection behind).
            router.close("replaced by a new connection")
        _keepalive(writer)
        router.writer = writer
        router.state = "connected"
        router.error = None
        router.connected_at = router.last_peer_up = now
        router.rib.stats = {}
        router.status_due = True
        log.info("bmp_session_open", router=router.config.name, source=address)
        error = "connection closed by the router"
        try:
            error = await self._read_session(router, reader, writer) or error
        except CapExceeded as exc:
            error = f"session closed: {exc}"
            router.blocked_until = time.monotonic() + CAP_HOLD_SECONDS
            log.error(
                "bmp_path_limit_exceeded", router=router.config.name, error=str(exc)
            )
        except wire.BMPError as exc:
            error = f"session closed: {exc}"
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        except TimeoutError:
            error = "session closed: a message did not arrive in full"
        except Exception:
            log.exception("bmp_session_failed", router=router.config.name)
            error = "session closed: internal error"
        finally:
            writer.close()
            # A replaced session must not tear down its successor.
            if router.writer is writer:
                router.disconnected(error)
                log.info("bmp_session_closed", router=router.config.name, reason=error)
                self._poke()

    async def _read_session(
        self, router: Router, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> str | None:
        errors = 0
        handled = 0
        while router.writer is writer:
            header = await reader.readexactly(wire.COMMON_HEADER_LEN)
            length, msg_type = wire.parse_common_header(header)
            payload = await asyncio.wait_for(
                reader.readexactly(length - wire.COMMON_HEADER_LEN), BODY_TIMEOUT
            )
            if router.writer is not writer:
                break
            try:
                if msg_type == wire.TERMINATION:
                    return (
                        f"router ended the session: {wire.parse_termination(payload)}"
                    )
                self._handle(router, msg_type, payload)
            except CapExceeded:
                raise
            except Exception as exc:  # noqa: BLE001 — one bad message only
                errors += 1
                router.rib.count("parse_errors")
                if errors <= 5:
                    log.warning(
                        "bmp_message_invalid",
                        router=router.config.name,
                        type=msg_type,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                if errors >= MAX_PARSE_ERRORS:
                    return "session closed: too many messages could not be parsed"
            handled += 1
            if handled % _YIELD_EVERY == 0:
                # Buffered reads don't yield, and the sync must get a turn.
                await asyncio.sleep(0)
        return None

    def _handle(self, router: Router, msg_type: int, payload: bytes) -> None:
        message = wire.parse_message(msg_type, payload)
        if msg_type == wire.INITIATION:
            name, descr = wire.parse_initiation(message.body)
            router.sys_name = name or router.sys_name
            router.sys_descr = descr or router.sys_descr
            router.status_due = True
        elif msg_type == wire.ROUTE_MONITORING:
            assert message.peer is not None
            router.rib.route_monitoring(message.peer, message.body)
        elif msg_type == wire.PEER_UP:
            assert message.peer is not None
            router.rib.peer_up(
                message.peer, wire.parse_peer_up(message.peer, message.body)
            )
            router.last_peer_up = time.monotonic()
            router.status_due = True
            self._poke()
        elif msg_type == wire.PEER_DOWN:
            assert message.peer is not None
            router.rib.peer_down(message.peer, *wire.parse_peer_down(message.body))
            router.status_due = True
            self._poke()
        elif msg_type == wire.STATISTICS_REPORT:
            router.rib.count("statistics_reports")
        # Route mirroring and unknown types are ignored (section 4.1).

    # ── Control-plane sync ───────────────────────────────────────────────

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.cfg.control_plane_url,
            verify=self.cfg.httpx_verify(),
            timeout=60.0,
        )

    async def _post(
        self, client: httpx.AsyncClient, path: str, body: dict[str, Any]
    ) -> dict[str, Any] | None:
        token = self.token_ref[0]
        try:
            resp = await client.post(
                f"/api/v1/looking-glass/agents/bmp/{path}",
                json=body,
                headers={"Authorization": f"Bearer {token}"},
            )
        except httpx.HTTPError as exc:
            log.warning("bmp_push_http_error", path=path, error=str(exc))
            return None
        if resp.status_code == 401:
            await asyncio.to_thread(reauthenticate, self.cfg, self.token_ref, token)
            return None
        if resp.status_code == 404 and path == "routes":
            return {"gone": True}  # the neighbour's row was deleted
        if resp.status_code == 422 and path == "routes":
            # Sending it again would fail again and hold up everything else.
            log.error("bmp_batch_rejected", body=resp.text[:300])
            return {"rejected": True}
        if resp.status_code != 200:
            log.warning(
                "bmp_push_failed",
                path=path,
                status=resp.status_code,
                body=resp.text[:300],
            )
            return None
        data: dict[str, Any] = resp.json()
        return data

    async def sync_once(self) -> None:
        if not self.routers or time.monotonic() < self._retry_at:
            return
        async with self._client() as client:
            now = time.monotonic()
            needs_ids = any(
                nb.up and (nb.since is None or nb.peer_id is None)
                for r in self.routers.values()
                for nb in r.rib.neighbours.values()
            )
            due = any(r.status_due for r in self.routers.values())
            if (
                due or needs_ids or now - self._last_status >= STATUS_INTERVAL
            ) and not await self._send_status(client, now):
                self._back_off()
                return
            for router in list(self.routers.values()):
                for nb in list(router.rib.neighbours.values()):
                    if not await self._send_routes(client, nb):
                        self._back_off()
                        return
            self._retry_delay = 0.0

    def _back_off(self) -> None:
        self._retry_delay = min(30.0, max(2.0, self._retry_delay * 2))
        self._retry_at = time.monotonic() + self._retry_delay

    async def _send_status(self, client: httpx.AsyncClient, now: float) -> bool:
        routers = list(self.routers.values())
        reports = [r.report(now) for r in routers]
        epochs = {
            (r.config.router_id, nb.key): nb.epoch
            for r in routers
            for nb in r.rib.neighbours.values()
        }
        for r in routers:
            r.status_due = False
        data = await self._post(client, "status", {"routers": reports})
        if data is None:
            for r in routers:
                r.status_due = True
            return False
        self._last_status = now
        by_id = {r.config.router_id: r for r in routers}
        for item in data.get("neighbours") or []:
            router = by_id.get(item["router_id"])
            if router is None:
                continue
            key = (item["peer_type"], item["distinguisher"], item["address"])
            nb = router.rib.neighbours.get(key)
            if nb is None or epochs.get((item["router_id"], key)) != nb.epoch:
                continue
            if item.get("created") and nb.peer_id is not None:
                nb.resync()  # the row was deleted under us
            nb.peer_id = item["peer_id"]
            if nb.since is None:
                nb.since = data["server_time"]
        # A de-configured neighbour is reported once.
        for router in routers:
            for key, nb in list(router.rib.neighbours.items()):
                if nb.deconfigured and (router.config.router_id, key) in epochs:
                    del router.rib.neighbours[key]
        return True

    async def _send_routes(self, client: httpx.AsyncClient, nb: Neighbour) -> bool:
        """Push one neighbour's changes. False = the control plane is unhappy."""
        for view, table in list(nb.tables.items()):
            while nb.up and nb.peer_id and nb.since and table.dirty:
                epoch = nb.epoch
                keys = [table.dirty.pop() for _ in range(min(BATCH, len(table.dirty)))]
                routes, withdrawn = [], []
                for key in keys:
                    attrs = table.routes.get(key)
                    if attrs is None:
                        withdrawn.append(
                            {"prefix": format_prefix(key), "path_id": key[2]}
                        )
                    else:
                        routes.append(route_entry(key, attrs))
                ok = await self._post(
                    client,
                    "routes",
                    {
                        "peer_id": nb.peer_id,
                        "rib_view": view,
                        "routes": routes,
                        "withdrawn": withdrawn,
                    },
                )
                if ok is None or ok.get("gone"):
                    if nb.epoch == epoch:
                        table.dirty.update(keys)
                    if ok is None:
                        return False
                    nb.since = None  # ask for the neighbour's row again
                    return True
                if nb.epoch != epoch:
                    return True
            if not (nb.up and nb.peer_id and nb.since) or table.dirty:
                continue
            now = time.monotonic()
            first = table.sweep_pending and nb.dump_complete(view, now)
            verify = (
                not table.sweep_pending and now - table.last_sweep >= VERIFY_INTERVAL
            )
            if not (first or verify):
                continue
            expected = len(table.routes)
            epoch = nb.epoch
            data = await self._post(
                client,
                "routes",
                {"peer_id": nb.peer_id, "rib_view": view, "sweep_before": nb.since},
            )
            if data is None:
                return False
            if data.get("gone"):
                nb.since = None
                return True
            if nb.epoch != epoch:
                return True
            if data.get("rejected"):
                table.sweep_pending = False
                table.last_sweep = now
                continue
            table.sweep_pending = False
            table.last_sweep = now
            # Only meaningful if nothing moved while we asked.
            if (
                not table.dirty
                and len(table.routes) == expected != data["active_count"]
            ):
                log.warning(
                    "bmp_resync",
                    peer_id=nb.peer_id,
                    view=view,
                    held=expected,
                    control_plane=data["active_count"],
                )
                nb.resync()
                return True
        return True


def _keepalive(writer: asyncio.StreamWriter) -> None:
    """BMP has no keepalive message, so let TCP find a dead router."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4)
