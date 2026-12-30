"""Per-MAC / per-relay DHCPDISCOVER rate watch (#4737).

Sniffs DHCPDISCOVERs with scapy's ``AsyncSniffer`` and counts them in a fixed
window: how many each client MAC sent, and how many distinct MACs each relay
(``giaddr``) forwarded. When a window closes, the sources above a floor are
shipped to ``POST /api/v1/dhcp/agents/discover-rates``; the control plane
decides what is a flood (the ``dhcp_discover_flood`` alert), so thresholds are
tuned in one place and never baked into an agent.

Off by default, for the same reasons as the fingerprint sniffer: the container
needs ``CAP_NET_RAW`` for the BPF socket, scapy is a heavy import, and watching
every DHCP transaction is privacy-sensitive in BYOD / guest-Wi-Fi shops. The
control plane turns it on (``discover_watch`` in the config bundle, true while
an enabled ``dhcp_discover_flood`` alert rule exists, #5704) and
:class:`DiscoverWatchController` starts and stops it at runtime, no Kea restart.
``DHCP_DISCOVER_WATCH_ENABLED`` overrides the bundle: ``1`` forces it on, ``0``
forces it off, unset or empty follows the bundle.

**Wire compatibility.** The stream is new and optional. An older agent never
posts it and the control plane's table stays empty, so the rule has nothing to
fire on; an older control plane answers 404 and the batch is held in the spool
(``discover_rates``, which drops anything older than 15 minutes -- a window that
old is no longer evidence).

**Bounded memory.** A MAC-rotating flood is exactly the input that would grow
a per-MAC table without limit, so the window tracks at most ``MAX_MACS`` MACs
and ``MAX_RELAY_MACS`` distinct MACs per relay; past that a new source is still
counted in the relay's DISCOVER total but is not tracked individually.
"""

from __future__ import annotations

import os
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from .config import AgentConfig
from .dhcp_fingerprint import DHCP_DISCOVER, _format_mac
from .push import CPPoster, disabled_spool, late_bound
from .scapy_sniff import bind_relay_source_ports
from .spool import Shipper, Spool

log = structlog.get_logger(__name__)

WINDOW_SECONDS = 60
#: Ship a MAC only at this many DISCOVERs in the window. A client waiting out a
#: slow OFFER sends a handful; the control plane's threshold is far above this,
#: the floor only keeps the wire quiet.
DEFAULT_CLIENT_FLOOR = 5
#: Ship a relay only when it forwarded this many distinct MACs in the window.
DEFAULT_RELAY_FLOOR = 10
#: How long ``start()`` waits for the sniffer's thread to fail on its socket open.
SNIFFER_SETTLE_SECONDS = 1.0
MAX_MACS = 50_000
MAX_RELAY_MACS = 20_000
#: Server-side caps on one POST (``DiscoverRateBatch``).
MAX_CLIENTS = 500
MAX_RELAYS = 200


def parse_discover(packet: Any) -> tuple[str, str | None] | None:
    """``(client MAC, relay address or None)`` of a DHCPDISCOVER, else ``None``."""
    try:
        from scapy.layers.dhcp import BOOTP, DHCP  # type: ignore[import-not-found]
    except ImportError:
        return None
    if not packet.haslayer(BOOTP) or not packet.haslayer(DHCP):
        return None
    bootp = packet[BOOTP]
    msg_type: int | None = None
    for opt in packet[DHCP].options or []:
        if isinstance(opt, tuple) and len(opt) >= 2 and opt[0] == "message-type":
            try:
                msg_type = int(opt[1])
            except (TypeError, ValueError):
                msg_type = None
    if msg_type != DHCP_DISCOVER:
        return None
    mac = _format_mac(bytes(bootp.chaddr or b""))
    if not mac:
        return None
    giaddr = str(getattr(bootp, "giaddr", "") or "")
    if giaddr in ("", "0.0.0.0"):
        giaddr = ""
    return mac, giaddr or None


class DiscoverWindow:
    """Counts for one window; :meth:`payload` renders and :meth:`reset` clears."""

    def __init__(
        self,
        client_floor: int = DEFAULT_CLIENT_FLOOR,
        relay_floor: int = DEFAULT_RELAY_FLOOR,
    ) -> None:
        self.client_floor = client_floor
        self.relay_floor = relay_floor
        self.reset()

    def reset(self) -> None:
        self.per_mac: Counter[str] = Counter()
        self.mac_relay: dict[str, str] = {}
        self.relay_macs: dict[str, set[str]] = {}
        self.relay_discovers: Counter[str] = Counter()

    def add(self, mac: str, giaddr: str | None) -> None:
        if mac in self.per_mac or len(self.per_mac) < MAX_MACS:
            self.per_mac[mac] += 1
            if giaddr:
                self.mac_relay[mac] = giaddr
        if giaddr:
            self.relay_discovers[giaddr] += 1
            seen = self.relay_macs.setdefault(giaddr, set())
            if mac in seen or len(seen) < MAX_RELAY_MACS:
                seen.add(mac)

    def payload(
        self, window_seconds: int, window_end: datetime
    ) -> dict[str, Any] | None:
        """The POST body, or ``None`` when nothing in the window cleared a floor."""
        clients = [
            {"mac": mac, "discovers": n, "giaddr": self.mac_relay.get(mac)}
            for mac, n in self.per_mac.most_common(MAX_CLIENTS)
            if n >= self.client_floor
        ]
        relays = [
            {
                "giaddr": giaddr,
                "discovers": self.relay_discovers[giaddr],
                "distinct_macs": len(macs),
            }
            for giaddr, macs in sorted(
                self.relay_macs.items(), key=lambda kv: len(kv[1]), reverse=True
            )[:MAX_RELAYS]
            if len(macs) >= self.relay_floor
        ]
        if not clients and not relays:
            return None
        return {
            "window_seconds": window_seconds,
            "window_end": window_end.isoformat(),
            "clients": clients,
            "relays": relays,
        }


def _load_layers() -> None:
    """Register scapy's Ethernet and DHCP layers.

    ``AsyncSniffer`` fixes the link layer it decodes with when its socket is
    opened, from the layers registered *at that moment*. ``scapy.sendrecv``
    alone registers none, so a sniffer opened before something imports
    ``scapy.layers.l2`` types every frame ``Raw`` ("Unable to guess type ...
    Using Raw") -- and :func:`parse_discover`, which imports the DHCP layer
    lazily, only does so after the first packet it can never read. Import them
    before the socket opens.
    """
    import scapy.layers.dhcp  # noqa: F401
    import scapy.layers.l2  # noqa: F401

    bind_relay_source_ports()


def sniff_interfaces(iface: str) -> list[str] | str | None:
    """What to hand ``AsyncSniffer(iface=...)`` for the configured ``iface``.

    ``"any"`` must not become ``iface=None``: scapy 2.8 then opens one socket
    on every interface but types every frame it reads as ``Raw`` (the warning
    is "Unable to guess type ... Using Raw"), so ``udp and dst port 67`` never
    matches and the watch sees nothing -- silently, with the sniffer reported
    as started. Naming the interfaces parses them as Ethernet. Loopback is
    left out (no client DISCOVER arrives there). An interface that appears
    after start is not watched until the agent restarts; ``None`` means the
    host has no interface to name, and lets scapy pick its default.
    """
    if iface != "any":
        return iface
    try:
        names = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
    except OSError:
        return None
    return names or None


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


class DiscoverWatchShipper:
    """Sniffer thread + once-a-window POST loop for DISCOVER rates."""

    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        iface: str | None = None,
        spool: Spool | None = None,
    ) -> None:
        self.cfg = cfg
        self.token_ref = token_ref
        self.iface = (
            iface
            or os.environ.get("DHCP_DISCOVER_WATCH_IFACE")
            or os.environ.get("DHCP_FINGERPRINT_IFACE")
            or "any"
        )
        self._stop = threading.Event()
        self._window = DiscoverWindow(
            _env_int("DHCP_DISCOVER_WATCH_CLIENT_FLOOR", DEFAULT_CLIENT_FLOOR),
            _env_int("DHCP_DISCOVER_WATCH_RELAY_FLOOR", DEFAULT_RELAY_FLOOR),
        )
        self._sniffer: Any = None
        #: Set by ``run``: the sniffer opened / could not open. Read by the
        #: controller for the heartbeat's ``discover_watch`` report.
        self.sniffing = False
        self.sniffer_failed = False
        self._lock = threading.Lock()
        self._window_started = time.monotonic()
        self._shipper = Shipper(
            spool if spool is not None else disabled_spool("discover_rates"),
            CPPoster(
                cfg,
                token_ref,
                "/api/v1/dhcp/agents/discover-rates",
                late_bound(self, "_cp_client"),
            ),
            event_prefix="discover_watch_ship",
            retry_backoff_seconds=10.0,
        )

    def stop(self) -> None:
        self._stop.set()

    def _on_packet(self, packet: Any) -> None:
        try:
            parsed = parse_discover(packet)
        except Exception as exc:  # noqa: BLE001
            log.debug("discover_watch_parse_error", error=str(exc))
            return
        if parsed is None:
            return
        with self._lock:
            self._window.add(*parsed)

    def _start_sniffer(self) -> bool:
        try:
            from scapy.sendrecv import AsyncSniffer  # type: ignore[import-not-found]

            _load_layers()
        except ImportError as exc:
            log.warning("discover_watch_scapy_missing", error=str(exc))
            return False
        try:
            self._sniffer = AsyncSniffer(
                iface=sniff_interfaces(self.iface),
                filter="udp and dst port 67",
                prn=self._on_packet,
                store=False,
            )
            self._sniffer.start()
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "discover_watch_sniffer_start_failed", iface=self.iface, error=str(exc)
            )
            self._sniffer = None
            return False
        # ``start()`` does not raise when the socket cannot open: scapy opens it
        # in the sniffer's own thread, which dies with the ``PermissionError``
        # (``running`` still reads True). Give that thread a moment to fail.
        if not self._sniffer_alive(settle=SNIFFER_SETTLE_SECONDS):
            self._report_sniffer_died("discover_watch_sniffer_start_failed")
            self._sniffer = None
            return False
        log.info("discover_watch_sniffer_started", iface=self.iface)
        self.sniffing = True
        return True

    def _sniffer_alive(self, settle: float = 0.0) -> bool:
        """Is the sniffer's thread alive (so its packet socket is open)?

        With ``settle``, waits that long for a thread that is about to die on
        the socket open (no ``CAP_NET_RAW``); a thread that outlives it holds
        its socket.
        """
        sniffer = self._sniffer
        if sniffer is None:
            return False
        deadline = time.monotonic() + settle
        while True:
            thread = getattr(sniffer, "thread", None)
            if thread is None or not thread.is_alive():
                return False
            if time.monotonic() >= deadline:
                return True
            time.sleep(0.05)

    def _report_sniffer_died(self, event: str) -> None:
        exc = getattr(self._sniffer, "exception", None)
        denied = isinstance(exc, PermissionError)
        log.warning(
            event,
            iface=self.iface,
            error=repr(exc) if exc is not None else "sniffer thread exited",
            missing_capability="CAP_NET_RAW" if denied else None,
            hint=(
                "the agent needs CAP_NET_RAW to open its packet socket"
                if denied
                else None
            ),
        )

    def _cp_client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.cfg.control_plane_url,
            verify=self.cfg.httpx_verify(),
            timeout=15.0,
        )

    def _close_window(self) -> None:
        now = time.monotonic()
        seconds = max(10, min(3600, int(now - self._window_started)))
        self._window_started = now
        with self._lock:
            body = self._window.payload(seconds, datetime.now(UTC))
            self._window.reset()
        if body is not None:
            # Sent now, or spooled for replay; a 401 / 404 is retried rather
            # than dropped (the heartbeat thread owns re-bootstrap).
            self._shipper.ship(body)

    def run(self) -> None:
        log.info("discover_watch_starting", iface=self.iface)
        if not self._start_sniffer():
            self.sniffer_failed = True
            log.warning("discover_watch_disabled_no_sniffer")
            while not self._stop.is_set():
                self._stop.wait(timeout=30.0)
            return
        while not self._stop.is_set():
            if not self._sniffer_alive():
                # The sniffer thread died after it started: nothing is being
                # counted. Report it; the controller restarts the watch on the
                # next bundle.
                self.sniffing = False
                self.sniffer_failed = True
                self._report_sniffer_died("discover_watch_sniffer_died")
                self._sniffer = None
                while not self._stop.is_set():
                    self._stop.wait(timeout=30.0)
                return
            if time.monotonic() - self._window_started >= WINDOW_SECONDS:
                self._close_window()
            elif len(self._shipper.spool):
                self._shipper.drain()
            self._stop.wait(timeout=1.0)
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception as exc:  # noqa: BLE001
                log.debug("discover_watch_sniffer_stop_failed", error=str(exc))
        self.sniffing = False
        log.info("discover_watch_stopped")


ENV_VAR = "DHCP_DISCOVER_WATCH_ENABLED"


def env_override() -> bool | None:
    """``True`` / ``False`` when the environment forces the watch, else ``None``.

    Unset and empty both mean "follow the bundle": the compose files pass the
    variable as ``${VAR:-}``, which is empty when the operator set nothing.
    """
    raw = os.environ.get(ENV_VAR, "").strip()
    if not raw:
        return None
    return raw == "1"


def bundle_flag(bundle: Any) -> bool | None:
    """The bundle's ``discover_watch``; ``None`` when absent (an older control plane)."""
    if not isinstance(bundle, dict):
        return None
    inner = bundle.get("bundle")
    if not isinstance(inner, dict):
        inner = bundle
    flag = inner.get("discover_watch")
    return flag if isinstance(flag, bool) else None


class DiscoverWatchController:
    """Starts and stops the DISCOVER watch from the config bundle (#5704).

    :meth:`apply` is called with every bundle the agent loads, the cached one
    at boot included, so a restart offline restores the last state. It is
    idempotent and cheap; a watch whose sniffer failed to open is retried on
    the next call.
    """

    def __init__(
        self, cfg: AgentConfig, token_ref: list[str], spools: Any | None = None
    ) -> None:
        self.cfg = cfg
        self.token_ref = token_ref
        # The SpoolManager; the ``discover_rates`` stream is fetched when the
        # watch first starts, so an agent that never runs it opens nothing.
        self.spools = spools
        self._lock = threading.Lock()
        self._flag: bool | None = None
        #: True once a bundle (cached or polled) has been applied.
        self.seen_bundle = False
        self._shipper: DiscoverWatchShipper | None = None
        self._thread: threading.Thread | None = None

    def on_bundle(self, bundle: Any) -> None:
        """The SyncLoop's hook: follow the ``discover_watch`` flag of ``bundle``."""
        self.seen_bundle = True
        self.apply(bundle_flag(bundle))

    def wanted(self, flag: bool | None) -> bool:
        override = env_override()
        if override is not None:
            return override
        return bool(flag)

    def apply(self, flag: bool | None) -> None:
        with self._lock:
            self._flag = flag
            want = self.wanted(flag)
            if want and self._shipper is not None and self._shipper.sniffer_failed:
                self._stop_locked()
            if want and self._shipper is None:
                self._shipper = DiscoverWatchShipper(
                    self.cfg,
                    self.token_ref,
                    spool=(
                        self.spools.get("discover_rates")
                        if self.spools is not None
                        else None
                    ),
                )
                self._thread = threading.Thread(
                    target=self._shipper.run, name="discover-watch", daemon=True
                )
                self._thread.start()
                log.info("dhcp_discover_watch_enabled", override=env_override())
            elif not want and self._shipper is not None:
                self._stop_locked()
                log.info("dhcp_discover_watch_disabled", override=env_override())

    def _stop_locked(self) -> None:
        if self._shipper is not None:
            self._shipper.stop()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._shipper = None
        self._thread = None

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def state(self) -> str:
        """``running`` | ``off`` | ``failed``, for the heartbeat."""
        with self._lock:
            if not self.wanted(self._flag):
                return "off"
            shipper = self._shipper
            if shipper is not None and shipper.sniffing:
                return "running"
            return "failed" if shipper is None or shipper.sniffer_failed else "off"


__all__ = [
    "DiscoverWatchController",
    "DiscoverWatchShipper",
    "DiscoverWindow",
    "bundle_flag",
    "env_override",
    "parse_discover",
]
