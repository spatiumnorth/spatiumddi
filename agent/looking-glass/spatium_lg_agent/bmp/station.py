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
from .rib import (
    Budget,
    CapExceeded,
    Neighbour,
    RouterRib,
    Table,
    format_prefix,
    over_router_limit,
    route_entry,
)

log = structlog.get_logger(__name__)

# A message body must arrive within this once its header has.
BODY_TIMEOUT = 60.0
# Unparseable messages before the session is dropped.
MAX_PARSE_ERRORS = 100
# After a router exceeds its path limit, how long it is refused.
CAP_HOLD_SECONDS = 300.0
NO_ANSWER = "session closed: the router stopped answering"
BATCH = 2000
# Bytes of routes per request. The control plane is often reached through the
# web UI's nginx, which refuses an ``/api/`` body over 1 MiB, and 2,000 paths
# with their communities can be well over that. Halved on a 413, never below
# the floor.
BATCH_BYTES = 768 * 1024
MIN_BATCH_BYTES = 16 * 1024
# A session replaced this soon after it opened is not a router restarting.
YOUNG_SESSION_SECONDS = 60.0
STATUS_INTERVAL = 30.0
# Re-check a table's row count against the control plane this often, so a
# restored or edited database is noticed.
VERIFY_INTERVAL = 600.0
_YIELD_EVERY = 200
# What a pass over one router's changes came to.
_DONE = "done"
_MORE = "more"
_FAILED = "failed"


@dataclass(frozen=True)
class RouterConfig:
    router_id: str
    name: str
    source_address: str
    views: frozenset[str]
    max_routes: int
    # Unused here; carried so that editing it is an edit of the entry too.
    description: str = ""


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
                description=str(item.get("description") or ""),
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
        self.last_status = 0.0
        # While the control plane refuses this router's reports, wait longer
        # between attempts; the other routers are not held up.
        self.retry_delay = 0.0
        self.retry_at = 0.0

    def back_off(self) -> None:
        self.retry_delay = min(30.0, max(2.0, self.retry_delay * 2))
        self.retry_at = time.monotonic() + self.retry_delay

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

    def hold(self, error: str) -> None:
        """Over a path limit: refuse the router for a while."""
        self.blocked_until = time.monotonic() + CAP_HOLD_SECONDS
        log.error("bmp_path_limit_exceeded", router=self.config.name, error=error)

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
        self._config_wake: asyncio.Event | None = None
        self._stop = threading.Event()
        self._pending: list[dict[str, Any]] | None = None
        self._pending_lock = threading.Lock()
        self.batch_bytes = BATCH_BYTES
        # While the control plane is unreachable, wait longer between attempts.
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
        loop = self._loop
        if loop is None:
            return
        for event in (self._wake, self._config_wake):
            if event is not None:
                with contextlib.suppress(RuntimeError):  # loop already closed
                    loop.call_soon_threadsafe(event.set)

    def run(self) -> None:
        asyncio.run(self.main())

    async def main(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        self._config_wake = asyncio.Event()
        config_task: asyncio.Task[None] | None = None
        try:
            await self._apply_config()
            # Beside the sync, so a removed router is shut out at once however
            # long a push to the control plane takes.
            config_task = asyncio.create_task(self._config_loop())
            while not self._stop.is_set():
                more = False
                try:
                    more = await self.sync_once()
                except Exception:
                    log.exception("bmp_sync_cycle_failed")
                if more:
                    await asyncio.sleep(0)
                    continue
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._wake.wait(), timeout=2.0)
                    # A burst of Peer Ups becomes one status report.
                    await asyncio.sleep(0.2)
                self._wake.clear()
        finally:
            if config_task is not None:
                config_task.cancel()
            for router in self.routers.values():
                router.close("collector stopping")
            await self._close_listener()

    async def _config_loop(self) -> None:
        assert self._config_wake is not None
        while not self._stop.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._config_wake.wait(), timeout=2.0)
            self._config_wake.clear()
            try:
                await self._apply_config()  # also retries a failed listen
            except Exception:
                log.exception("bmp_config_apply_failed")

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
                elif new != router.config:
                    self._edit_router(router, new)
            for address, config in wanted.items():
                if address not in self.routers:
                    self.routers[address] = Router(config, self.budget)
        if self.routers and self._server is None:
            await self._open_listener()
        elif not self.routers and self._server is not None:
            await self._close_listener()

    def _edit_router(self, router: Router, new: RouterConfig) -> None:
        views_changed = new.views != router.config.views
        router.config, router.rib.views = new, new.views
        router.rib.max_routes = new.max_routes
        # Only a change to this router lifts its path-limit hold: the bundle
        # also arrives for every unrelated change.
        router.blocked_until = 0.0
        if router.writer is None:
            return
        if views_changed:
            # A newly enabled view needs the router's dump again. The limit is
            # left to that dump: it may hold fewer paths than are held now.
            router.close("views changed; waiting for the router to reconnect")
        elif router.rib.route_count > new.max_routes:
            # A quiet router sends nothing that would run into the new limit.
            error = over_router_limit(new.max_routes)
            router.close(f"session closed: {error}")
            router.hold(error)
            self._poke()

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
        warning = None
        if router.writer is not None:
            # One session per router; the newer one wins (a restarted router
            # leaves a dead connection behind).
            if now - router.connected_at < YOUNG_SESSION_SECONDS:
                warning = (
                    "a new connection replaced a session that had just opened: "
                    "two devices may be connecting from this address"
                )
                log.warning("bmp_session_replaced_early", source=address)
            router.close("replaced by a new connection")
        _keepalive(writer)
        router.writer = writer
        router.state = "connected"
        router.error = warning
        router.connected_at = router.last_peer_up = now
        router.rib.stats = {}
        router.status_due = True
        log.info("bmp_session_open", router=router.config.name, source=address)
        error = "connection closed by the router"
        try:
            error = await self._read_session(router, reader, writer) or error
        except CapExceeded as exc:
            error = f"session closed: {exc}"
            router.hold(str(exc))
        except wire.BMPError as exc:
            error = f"session closed: {exc}"
        except TimeoutError as exc:
            # Also an OSError. Only the socket's own (the TCP keepalive gave
            # up) has an errno; BODY_TIMEOUT's has none.
            error = (
                NO_ANSWER
                if exc.errno
                else "session closed: a message did not arrive in full"
            )
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except OSError:
            # An unreachable host or network met while probing, not a close.
            error = NO_ANSWER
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
            if resp.status_code == 413:
                return {"too_large": True}
            # A gateway error means the api is away; anything else is about
            # this request, and the other routers' are still worth sending.
            return None if resp.status_code in (502, 503, 504) else {"failed": True}
        data: dict[str, Any] = resp.json()
        return data

    async def sync_once(self) -> bool:
        """One pass over every router: its status when due, then at most one
        batch per table, so a router that never stops changing cannot hold up
        the others. True = there is more to send now."""
        if not self.routers or time.monotonic() < self._retry_at:
            return False
        more = False
        async with self._client() as client:
            for router in list(self.routers.values()):
                now = time.monotonic()
                if now < router.retry_at:
                    continue
                outcome = await self._sync_router(client, router, now)
                if outcome is None:  # unreachable: no point trying the rest
                    self._retry_delay = min(30.0, max(2.0, self._retry_delay * 2))
                    self._retry_at = time.monotonic() + self._retry_delay
                    return False
                self._retry_delay = 0.0
                if outcome == _FAILED:
                    router.back_off()
                    continue
                router.retry_delay = 0.0
                more = more or outcome == _MORE
        return more

    async def _sync_router(
        self, client: httpx.AsyncClient, router: Router, now: float
    ) -> str | None:
        """``_DONE`` / ``_MORE`` / ``_FAILED``, or None when unreachable."""
        needs_ids = any(
            nb.up and (nb.since is None or nb.peer_id is None)
            for nb in router.rib.neighbours.values()
        )
        if (
            router.status_due
            or needs_ids
            or now - router.last_status >= STATUS_INTERVAL
        ):
            outcome = await self._send_status(client, router, now)
            if outcome != _DONE:
                return outcome
        more = False
        for nb in list(router.rib.neighbours.values()):
            outcome = await self._send_routes(client, nb)
            if outcome is None or outcome == _FAILED:
                return outcome
            more = more or outcome == _MORE
        return _MORE if more else _DONE

    async def _send_status(
        self, client: httpx.AsyncClient, router: Router, now: float
    ) -> str | None:
        report = router.report(now)
        epochs = {nb.key: nb.epoch for nb in router.rib.neighbours.values()}
        router.status_due = False
        data = await self._post(client, "status", {"routers": [report]})
        if data is None or data.get("failed") or data.get("too_large"):
            router.status_due = True
            return None if data is None else _FAILED
        router.last_status = now
        for item in data.get("neighbours") or []:
            if item["router_id"] != router.config.router_id:
                continue
            key = (item["peer_type"], item["distinguisher"], item["address"])
            nb = router.rib.neighbours.get(key)
            if nb is None or epochs.get(key) != nb.epoch:
                continue
            if item.get("created") and nb.peer_id is not None:
                nb.resync()  # the row was deleted under us
            nb.peer_id = item["peer_id"]
            if nb.since is None:
                nb.since = data["server_time"]
        # A de-configured neighbour is reported once.
        for key, nb in list(router.rib.neighbours.items()):
            if nb.deconfigured and key in epochs:
                del router.rib.neighbours[key]
        return _DONE

    async def _send_routes(
        self, client: httpx.AsyncClient, nb: Neighbour
    ) -> str | None:
        """Push one batch of each of a neighbour's changed tables."""
        more = False
        for view, table in list(nb.tables.items()):
            if not (nb.up and nb.peer_id and nb.since):
                break
            if table.dirty:
                epoch = nb.epoch
                keys, routes, withdrawn = _take_batch(table, self.batch_bytes)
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
                if ok is None or any(k in ok for k in ("gone", "failed", "too_large")):
                    if nb.epoch == epoch:
                        table.dirty.update(keys)
                    if ok is None:
                        return None
                    if ok.get("gone"):
                        nb.since = None  # ask for the neighbour's row again
                        return _DONE
                    if ok.get("too_large") and self.batch_bytes > MIN_BATCH_BYTES:
                        self.batch_bytes = max(MIN_BATCH_BYTES, self.batch_bytes // 2)
                        return _MORE
                    return _FAILED
                if nb.epoch != epoch:
                    return _DONE
            if table.dirty:
                more = True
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
                return None
            if data.get("gone"):
                nb.since = None
                return _DONE
            if data.get("failed") or data.get("too_large"):
                return _FAILED
            if nb.epoch != epoch:
                return _DONE
            table.sweep_pending = False
            table.last_sweep = now
            if data.get("rejected"):
                continue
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
                return _DONE
        return _MORE if more else _DONE


def _entry_size(entry: dict[str, Any]) -> int:
    """About how many bytes ``entry`` takes in the request body."""
    size = 260 + 12 * len(entry["as_path"])
    for name in ("communities", "large_communities", "ext_communities"):
        size += sum(len(value) + 4 for value in entry[name])
    return size


def _take_batch(
    table: Table, budget: int
) -> tuple[list[wire.Nlri], list[dict[str, Any]], list[dict[str, Any]]]:
    """Up to ``BATCH`` changed paths, and no more than ``budget`` bytes of
    them (one path always goes)."""
    keys: list[wire.Nlri] = []
    routes: list[dict[str, Any]] = []
    withdrawn: list[dict[str, Any]] = []
    size = 0
    while table.dirty and len(keys) < BATCH:
        key = table.dirty.pop()
        attrs = table.routes.get(key)
        if attrs is None:
            entry = {"prefix": format_prefix(key), "path_id": key[2]}
            cost = 80
        else:
            entry = route_entry(key, attrs)
            cost = _entry_size(entry)
        if keys and size + cost > budget:
            table.dirty.add(key)
            break
        size += cost
        keys.append(key)
        (withdrawn if attrs is None else routes).append(entry)
    return keys, routes, withdrawn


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
