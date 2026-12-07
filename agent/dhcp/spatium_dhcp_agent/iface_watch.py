"""Re-open Kea's DHCPv4 sockets when a served interface's address changes (#4428).

Kea opens its DHCPv4 sockets when it loads a configuration, one per usable
interface address. It does not notice an address that appears, moves or goes
away afterwards: an interface that had no IPv4 address at the last reload is
logged as "has no usable IPv4 addresses configured" and never retried, and an
interface that was re-addressed keeps a socket on the old address. Anything
that changes host addressing after Kea's last reload (an operator adding an
interface or a VLAN, re-addressing one, a late DHCP lease on the host) leaves
the server deaf until something else forces a reload.

This watcher closes that for any cause. It polls the interfaces the rendered
kea-dhcp4 config names (every interface for ``"*"``), and when their address
set has changed and stayed changed for the debounce window it asks Kea to
reload its configuration, which re-opens the sockets. The reload goes through
the sync loop (``SyncLoop.reopen_sockets``) so it is serialised with config
applies.

Only the primary IPv4 address of each interface is compared (what
``SIOCGIFADDR`` returns, the same value ``intake`` resolves): it is cheap, it
needs no privileges and no ``ip`` binary, and a changed ifindex catches an
interface that was removed and recreated.
"""

from __future__ import annotations

import fcntl
import socket
import struct
import threading
import time
from collections.abc import Callable
from pathlib import Path

import structlog

from .intake import kea_intake_config

log = structlog.get_logger(__name__)

_SIOCGIFADDR = 0x8915

#: How often the interface addresses are read.
POLL_INTERVAL_SECONDS = 5.0
#: A changed address set must be unchanged for this long before Kea is asked
#: to reload, so an interface that is flapping, or a profile being rewritten
#: address by address, costs one reload rather than several.
DEBOUNCE_SECONDS = 10.0
#: Longest wait between retries of a reload Kea keeps refusing.
MAX_RETRY_SECONDS = 300.0

Snapshot = frozenset[tuple[str, int, str | None]]


def _primary_ipv4(name: str) -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        res = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, struct.pack("256s", name.encode()[:15]))
    except OSError:
        return None
    finally:
        sock.close()
    return socket.inet_ntoa(res[20:24])


def interface_snapshot(config_path: Path) -> Snapshot | None:
    """``{(ifname, ifindex, primary IPv4 or None)}`` for the interfaces the
    kea-dhcp4 config at ``config_path`` serves; ``None`` when there is no such
    config (a v6-only server) so there is nothing to watch."""
    cfg = kea_intake_config(config_path)
    if cfg is None:
        return None
    listed = [(idx, n) for idx, n in socket.if_nameindex() if n != "lo"]
    if "*" not in cfg.interfaces:
        wanted = set(cfg.interfaces)
        listed = [(idx, n) for idx, n in listed if n in wanted]
    return frozenset((n, idx, _primary_ipv4(n)) for idx, n in listed)


class InterfaceAddressWatcher:
    """Calls ``reopen`` once per settled change of the served interfaces'
    addresses. ``reopen`` returns True when Kea took the reload; anything else
    is retried after another debounce window."""

    def __init__(
        self,
        config_path: Path,
        reopen: Callable[[str], bool | None],
        *,
        snapshot: Callable[[], Snapshot | None] | None = None,
        poll_interval: float = POLL_INTERVAL_SECONDS,
        debounce: float = DEBOUNCE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._snapshot = snapshot or (lambda: interface_snapshot(config_path))
        self._reopen = reopen
        self._poll = poll_interval
        self._debounce = debounce
        self._clock = clock
        self._baseline: Snapshot | None = None
        self._candidate: Snapshot | None = None
        self._since = 0.0
        self._failures = 0
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def check(self) -> bool:
        """One poll. True when it asked Kea to reload and Kea took it."""
        snap = self._snapshot()
        if snap is None:
            self._baseline = self._candidate = None
            return False
        if self._baseline is None:
            self._baseline = snap
            return False
        if snap == self._baseline:
            self._candidate = None
            return False
        now = self._clock()
        if snap != self._candidate:
            self._candidate, self._since, self._failures = snap, now, 0
            return False
        # A reload Kea keeps refusing is retried at doubling intervals (capped),
        # not every window forever.
        wait = min(self._debounce * 2 ** max(self._failures - 1, 0), MAX_RETRY_SECONDS)
        if now - self._since < wait:
            return False
        log.info(
            "dhcp_interface_addresses_changed",
            before=sorted(f"{n}/{a}" for n, _i, a in self._baseline if a),
            after=sorted(f"{n}/{a}" for n, _i, a in snap if a),
        )
        ok = self._reopen("interface_addresses_changed") is True
        if ok:
            self._baseline, self._candidate, self._failures = snap, None, 0
        else:
            self._failures += 1
            # Kea did not take it (restarting, refused): ask again after
            # another settled window rather than every poll.
            self._since = now
        return ok

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.check()
            except Exception as exc:  # noqa: BLE001 - a watcher must not kill the agent
                log.warning("dhcp_interface_watch_failed", error=str(exc))
            self._stop.wait(self._poll)


__all__ = ["InterfaceAddressWatcher", "interface_snapshot"]
