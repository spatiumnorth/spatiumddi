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

The watched state is exactly what Kea's sockets depend on: every IPv4 address
of each served interface, keyed with the interface's name and ifindex.
Interfaces with no IPv4 address (a pod veth) are ignored (#5585). Every
address is compared, not only the primary one, because Kea opens one socket
per address: a second address added to (or removed from) an interface it
already serves would otherwise draw no event (#5072). They are read with ``getifaddrs(3)``, which needs no privileges and
no ``ip`` binary, and a changed ifindex catches an interface that was removed
and recreated.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path

import structlog

from .intake import kea_intake_config

log = structlog.get_logger(__name__)

#: How often the interface addresses are read.
POLL_INTERVAL_SECONDS = 5.0
#: A changed address set must be unchanged for this long before Kea is asked
#: to reload, so an interface that is flapping, or a profile being rewritten
#: address by address, costs one reload rather than several.
DEBOUNCE_SECONDS = 10.0
#: Longest wait between retries of a reload Kea keeps refusing.
MAX_RETRY_SECONDS = 300.0

#: ``(ifname, ifindex, IPv4 address)``: one entry per address Kea could bind.
Snapshot = frozenset[tuple[str, int, str]]


class _SockAddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", ctypes.c_ubyte * 4),
    ]


class _IfAddrs(ctypes.Structure):
    pass


_IfAddrs._fields_ = [
    ("ifa_next", ctypes.POINTER(_IfAddrs)),
    ("ifa_name", ctypes.c_char_p),
    ("ifa_flags", ctypes.c_uint),
    ("ifa_addr", ctypes.POINTER(_SockAddrIn)),
]


def _getifaddrs_ipv4() -> list[tuple[str, str]]:
    """``(name, address)`` for every IPv4 entry ``getifaddrs(3)`` returns."""
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    libc.getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_IfAddrs))]
    libc.freeifaddrs.argtypes = [ctypes.POINTER(_IfAddrs)]
    head = ctypes.POINTER(_IfAddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        # Raised, not read as "no addresses": an empty read would look like
        # every address going away and queue a reload (``run`` logs it).
        err = ctypes.get_errno()
        raise OSError(err, f"getifaddrs: {os.strerror(err)}")
    pairs: list[tuple[str, str]] = []
    try:
        node = head
        while node:
            ifa = node.contents
            if ifa.ifa_addr and ifa.ifa_addr.contents.sin_family == socket.AF_INET:
                addr = socket.inet_ntoa(bytes(ifa.ifa_addr.contents.sin_addr))
                pairs.append((ifa.ifa_name.decode(), addr))
            node = ifa.ifa_next
    finally:
        libc.freeifaddrs(head)
    return pairs


def _ipv4_addresses() -> dict[str, tuple[str, ...]]:
    """Every IPv4 address of every interface, sorted.

    An address added with a label (``ip addr add ... label eth0:1``, or an
    ifupdown ``iface eth0:1`` stanza) is reported under its label, but it is
    an address of ``eth0`` and Kea opens a socket on it there, so the label
    suffix is dropped. A device name cannot contain ``:``.
    """
    found: dict[str, set[str]] = {}
    for name, addr in _getifaddrs_ipv4():
        found.setdefault(name.split(":", 1)[0], set()).add(addr)
    return {n: tuple(sorted(a)) for n, a in found.items()}


def interface_snapshot(config_path: Path) -> Snapshot | None:
    """``{(ifname, ifindex, IPv4 address)}``, one entry per address, for the
    interfaces the kea-dhcp4 config at ``config_path`` serves; ``None`` when
    there is no such config (a v6-only server), or it lists no interface (the
    image's config before the first apply, #6308), so there is nothing to
    watch.

    An interface with no IPv4 address contributes nothing: Kea opens no socket
    on it, so a pod veth appearing or disappearing under ``"*"`` must not look
    like a change (#5585). ifindex stays in each entry so an interface removed
    and recreated with the same name and address (its socket is bound to the
    old ifindex) still does."""
    cfg = kea_intake_config(config_path)
    if cfg is None or not cfg.interfaces:
        return None
    return _addressed(None if "*" in cfg.interfaces else set(cfg.interfaces))


def idle_snapshot(config_path: Path) -> Snapshot | None:
    """Every interface address, while the config at ``config_path`` lists no
    interface (#6308); ``None`` otherwise. What was there before Kea was told
    to listen, so the first real config can be judged against it."""
    cfg = kea_intake_config(config_path)
    if cfg is None or cfg.interfaces:
        return None
    return _addressed(None)


def _addressed(wanted: set[str] | None) -> Snapshot:
    """The entries of the ``wanted`` interfaces (``None``: all but loopback)."""
    listed = [(idx, n) for idx, n in socket.if_nameindex() if n != "lo"]
    if wanted is not None:
        listed = [(idx, n) for idx, n in listed if n in wanted]
    addrs = _ipv4_addresses()
    return frozenset((n, idx, a) for idx, n in listed for a in addrs.get(n, ()))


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
        idle: Callable[[], Snapshot | None] | None = None,
        poll_interval: float = POLL_INTERVAL_SECONDS,
        debounce: float = DEBOUNCE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._snapshot = snapshot or (lambda: interface_snapshot(config_path))
        self._idle = idle or (lambda: idle_snapshot(config_path))
        #: The addresses last seen while Kea listened nowhere.
        self._while_idle: Snapshot | None = None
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
        idle = self._idle()
        if idle is not None:
            self._while_idle = idle
        snap = self._snapshot()
        if snap is None:
            self._baseline = self._candidate = None
            return False
        if self._baseline is None:
            # #6308 — after the image's config, only what was already there
            # then is known to have a socket: an address that arrived since
            # may be newer than the load, so it counts as a change. One that
            # was there all along does not, and draws no second reload.
            before, self._while_idle = self._while_idle, None
            self._baseline = snap if before is None else snap & before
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
            before=sorted(f"{n}/{a}" for n, _i, a in self._baseline),
            after=sorted(f"{n}/{a}" for n, _i, a in snap),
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
