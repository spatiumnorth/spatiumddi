"""Shared setup for the agent's scapy ``AsyncSniffer`` users (#5001).

The passive fingerprint, L2 MAC-sighting and Router-Advertisement sniffers all
open an ``AsyncSniffer`` and decode what it reads. Two things have to be right
before the socket opens, and neither shows in the sniffer's own "started" log.
The DISCOVER watch (:mod:`.discover_watch`) shares the packet socket and the
liveness check.

The socket is bound to no interface, so the kernel hands it the frames of
every interface there is at that moment: one that goes down and comes back,
is removed and recreated, or appears after the start is heard without
reopening anything (#6154). A socket bound to a named interface loses it for
good, and the set scapy opens for a list of names is fixed at start. A
configured interface name is therefore held by the kernel filter, on the
interface's current index, so that frames of other interfaces are never queued.
"""

from __future__ import annotations

import ctypes
import fcntl
import socket
import struct
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any

import structlog

log = structlog.get_logger(__name__)

#: How long a sniffer's ``start`` is given for its thread to fail on the socket
#: open before it is called started.
SNIFFER_SETTLE_SECONDS = 1.0

#: How often the interfaces are looked at, for promiscuous mode and the log.
FOLLOW_INTERVAL_SECONDS = 5.0
#: A lost interface must stay back this long before it is logged as back, so a
#: flapping link is one line and not one per flap.
BACK_AFTER_SECONDS = 30.0
#: A removed interface nobody named is forgotten after this long, so a host that
#: makes and removes networks all day keeps no list of every one it ever had.
FORGET_AFTER_SECONDS = 3600.0
#: Interfaces that come and go with containers and pods: not worth a line.
_PLUMBING_PREFIXES = ("veth", "cali")

_SIOCGIFFLAGS = 0x8913
_IFF_UP = 0x1
_IFF_RUNNING = 0x40
_ARPHRD_ETHER = 1
_ETH_P_ALL = 0x3
_SOL_PACKET = 263
_PACKET_ADD_MEMBERSHIP = 1
_PACKET_MR_PROMISC = 1
_PACKET_AUXDATA = 8
_SO_TIMESTAMPNS = 35
#: One socket takes the frames of every interface, and a bridge hands it a copy
#: per port, so it asks for more than scapy's 64 KiB. The kernel caps the
#: request at ``net.core.rmem_max``.
RECEIVE_BUFFER_BYTES = 4 * 1024 * 1024

# Classic BPF, for the two checks libpcap cannot compile without a live device.
_BPF_LD_W_ABS = 0x20
_BPF_JEQ_K = 0x15
_BPF_RET_K = 0x06
_SKF_AD_OFF = 0xFFFFF000  # -0x1000: the kernel's ancillary loads
_SKF_AD_PKTTYPE = 4
_SKF_AD_IFINDEX = 8
_PACKET_OUTGOING = 4
_NO_INTERFACE = 0xFFFFFFFF


def load_layers() -> None:
    """Register scapy's Ethernet, DHCP and IPv6 layers before a socket opens.

    ``AsyncSniffer`` fixes the link layer it decodes with when its socket is
    opened, from the layers registered *at that moment*. ``scapy.sendrecv``
    alone registers none, so a sniffer opened before something imports
    ``scapy.layers.l2`` types every frame ``Raw`` ("Unable to guess type ...
    Using Raw") and every ``haslayer`` check afterwards is false. The parsers
    import their layers lazily, but only after a first packet they can never
    read, so the sniffer reports "started" and records nothing -- unless some
    other thread happened to import the layers first.
    """
    import scapy.layers.dhcp  # noqa: F401, PLC0415
    import scapy.layers.inet  # noqa: F401, PLC0415
    import scapy.layers.inet6  # noqa: F401, PLC0415
    import scapy.layers.l2  # noqa: F401, PLC0415

    bind_relay_source_ports()


_relay_ports_bound = False


def bind_relay_source_ports() -> None:
    """Decode a UDP payload to port 67 as BOOTP whatever the source port is (#5707).

    scapy picks BOOTP from the *pair* of ports (67/68 either way round), so a
    relay forwarding from another source port (RFC 8357) leaves the payload
    ``Raw``: the DISCOVER watch and the fingerprint sniffer both read nothing.
    Both capture filters already admit destination port 67. Dissection only
    (``bind_bottom_up``): building a BOOTP packet is unchanged. Idempotent,
    and called from :func:`load_layers` so it holds before any socket opens.
    """
    global _relay_ports_bound
    if _relay_ports_bound:
        return
    from scapy.layers.dhcp import BOOTP  # noqa: PLC0415
    from scapy.layers.inet import UDP  # noqa: PLC0415
    from scapy.packet import bind_bottom_up  # noqa: PLC0415

    bind_bottom_up(UDP, BOOTP, dport=67)
    _relay_ports_bound = True


def interface_is_usable(name: str) -> bool:
    """Is the interface up with a carrier? False when it cannot be asked."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            reply = fcntl.ioctl(
                sock.fileno(), _SIOCGIFFLAGS, struct.pack("256s", name.encode()[:15])
            )
    except OSError:
        return False
    flags = struct.unpack_from("H", reply, 16)[0]
    return flags & (_IFF_UP | _IFF_RUNNING) == _IFF_UP | _IFF_RUNNING


def interface_names() -> dict[str, int]:
    """``{name: ifindex}`` of every interface but loopback, from the kernel's
    interface table (``/sys/class/net`` also holds the bonding driver's
    ``bonding_masters`` file, #6146)."""
    return {name: idx for idx, name in socket.if_nameindex() if name != "lo"}


def hears(iface: str, name: str) -> bool:
    """Does a sniffer configured with ``iface`` take frames from ``name``?
    ``"any"`` leaves loopback out: no client frame arrives there."""
    return name != "lo" if iface == "any" else name == iface


def _guarded_filter(program: Any, ifindex: int | None, inbound_only: bool) -> bytes:
    """``program``'s instructions, preceded by a drop of frames from any other
    interface than ``ifindex`` (unless None) and, with ``inbound_only``, of
    frames going out. Jumps are relative, so prepending keeps them right."""
    guards: list[tuple[int, int, int, int]] = []
    if ifindex is not None:
        guards += [
            (_BPF_LD_W_ABS, 0, 0, _SKF_AD_OFF + _SKF_AD_IFINDEX),
            (_BPF_JEQ_K, 1, 0, ifindex),
            (_BPF_RET_K, 0, 0, 0),
        ]
    if inbound_only:
        guards += [
            (_BPF_LD_W_ABS, 0, 0, _SKF_AD_OFF + _SKF_AD_PKTTYPE),
            (_BPF_JEQ_K, 0, 1, _PACKET_OUTGOING),
            (_BPF_RET_K, 0, 0, 0),
        ]
    body = [
        (i.code, i.jt, i.jf, i.k)
        for i in (program.bf_insns[n] for n in range(program.bf_len))
    ]
    return b"".join(struct.pack("HBBI", *insn) for insn in guards + body)


def open_listen_socket(iface: str, bpf_filter: str, inbound_only: bool = False) -> Any:
    """A scapy listen socket for ``iface`` (``"any"`` or one name) that keeps
    hearing it through every link change. ``inbound_only`` leaves out the
    frames going out, which a bridge repeats on every port. Raises when it
    cannot be opened."""
    from scapy.arch.common import compile_filter  # type: ignore[import-not-found]
    from scapy.arch.linux import (  # type: ignore[import-not-found]
        SO_ATTACH_FILTER,
        L2ListenSocket,
        _flush_fd,
    )
    from scapy.config import conf  # type: ignore[import-not-found]

    class FollowingSocket(L2ListenSocket):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            self.iface = self.wanted = iface
            self.type = _ETH_P_ALL
            # Promiscuous mode is per interface; ``follow`` turns it on.
            self.promisc = False
            self.outs = None  # type: ignore[assignment]  # never sends
            self._promisc: set[int] = set()
            # Bound to no interface: every one, those yet to appear included.
            protocol = socket.htons(_ETH_P_ALL)
            self.ins = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, protocol)
            self._program = compile_filter(bpf_filter, linktype=_ARPHRD_ETHER)
            #: The index the filter holds frames to; None for ``"any"``.
            self._ifindex: int | None = None
            self._attach(self._index_of(interface_names()))
            # What arrived before the filter was in place.
            _flush_fd(self.ins.fileno())
            self.ins.setsockopt(
                socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER_BYTES
            )
            # The VLAN tag and the timestamp arrive beside the frame.
            self.ins.setsockopt(_SOL_PACKET, _PACKET_AUXDATA, 1)
            self.ins.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
            self.auxdata_available = True
            self.LL = conf.l2types.num2layer[_ARPHRD_ETHER]
            self.lvl = 2

        def _index_of(self, names: dict[str, int]) -> int | None:
            if self.wanted == "any":
                return None
            return names.get(self.wanted, _NO_INTERFACE)

        def _attach(self, ifindex: int | None) -> None:
            code = _guarded_filter(self._program, ifindex, inbound_only)
            buffer = ctypes.create_string_buffer(code, len(code))
            fprog = struct.pack("HP", len(code) // 8, ctypes.addressof(buffer))
            self.ins.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
            self._ifindex = ifindex

        def recv_raw(self, x: int = 65535) -> tuple[Any, Any, Any]:
            data, address, stamp = self._recv_raw(self.ins, x)
            name, hatype = address[0], address[3]
            if hatype != _ARPHRD_ETHER or not hears(self.wanted, name):
                return None, None, None
            return self.LL, data, stamp

        def follow(self, names: dict[str, int]) -> None:
            """Promiscuous mode on every interface heard, the new ones
            included. The kernel drops it when an interface is removed. A
            configured name that now has another index gets its filter moved."""
            index = self._index_of(names)
            if index != self._ifindex:
                self._attach(index)
            if not conf.sniff_promisc:
                return
            wanted = {i for n, i in names.items() if hears(self.wanted, n)}
            self._promisc &= wanted
            for index in wanted - self._promisc:
                request = struct.pack("iHH8s", index, _PACKET_MR_PROMISC, 0, b"")
                try:
                    self.ins.setsockopt(_SOL_PACKET, _PACKET_ADD_MEMBERSHIP, request)
                except OSError:
                    continue  # gone since it was listed; asked again next time
                self._promisc.add(index)

    sock = FollowingSocket()
    sock.follow(interface_names())
    return sock


class InterfaceFollower:
    """Keeps the open listen sockets promiscuous on interfaces as they come,
    and logs a lost interface once, whichever sniffers were hearing it."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._sockets: weakref.WeakSet[Any] = weakref.WeakSet()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        #: Interfaces heard before, or named by the operator.
        self._known: set[str] = set()
        #: Those reported lost, and since when each has been back.
        self._lost: set[str] = set()
        self._back_since: dict[str, float] = {}
        self._gone_since: dict[str, float] = {}
        self._first = True

    def add(self, sock: Any) -> None:
        with self._lock:
            self._sockets.add(sock)
            if self._thread is None:
                self._thread = threading.Thread(
                    target=self._run, name="sniff-interfaces", daemon=True
                )
                self._thread.start()

    def tick(self) -> None:
        with self._lock:
            sockets = [s for s in self._sockets if not s.closed]
        if not sockets:
            return
        names = interface_names()
        for sock in sockets:
            sock.follow(names)
        wanted = {s.wanted for s in sockets}
        usable = {
            n
            for n in names
            if any(hears(w, n) for w in wanted) and interface_is_usable(n)
        }
        self._known |= wanted - {"any"}
        now = self._clock()
        for name in sorted(self._known):
            if name in names or name in wanted:
                self._gone_since.pop(name, None)
            elif now - self._gone_since.setdefault(name, now) >= FORGET_AFTER_SECONDS:
                for seen in (self._known, self._lost):
                    seen.discard(name)
                self._back_since.pop(name, None)
                del self._gone_since[name]
                continue
            if name not in usable:
                self._back_since.pop(name, None)
                if name not in self._lost:
                    self._lost.add(name)
                    log.warning(
                        "dhcp_listen_interface_lost",
                        iface=name,
                        hint="nothing is heard there until it is up with a carrier",
                    )
            elif name in self._lost and (
                now - self._back_since.setdefault(name, now) >= BACK_AFTER_SECONDS
            ):
                self._lost.discard(name)
                log.info("dhcp_listen_interface_back", iface=name)
        for name in sorted(usable - self._known):
            if name.startswith(_PLUMBING_PREFIXES):
                continue
            self._known.add(name)
            if not self._first:
                log.info("dhcp_listen_interface_added", iface=name)
        self._first = False

    def _run(self) -> None:
        while True:
            time.sleep(FOLLOW_INTERVAL_SECONDS)
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - keep following
                log.warning("dhcp_listen_interfaces_check_failed", error=str(exc))


_follower = InterfaceFollower()


def open_sniffer(
    factory: Callable[..., Any],
    iface: str,
    bpf_filter: str,
    prn: Callable[[Any], None],
    *,
    inbound_only: bool = False,
) -> Any:
    """An unstarted ``factory`` (scapy's ``AsyncSniffer``) reading a listen
    socket for ``iface``. Pair it with :func:`close_sniffer`."""
    sock = open_listen_socket(iface, bpf_filter, inbound_only)
    sniffer = factory(opened_socket=sock, prn=prn, store=False)
    # scapy does not close a socket it was handed.
    sniffer.listen_socket = sock
    _follower.add(sock)
    return sniffer


def close_sniffer(sniffer: Any) -> None:
    """Stop the sniffer and close its socket. Raises what ``stop`` raises."""
    try:
        sniffer.stop()
    finally:
        sock = getattr(sniffer, "listen_socket", None)
        if sock is not None:
            sock.close()


def sniffer_alive(sniffer: Any, settle: float = 0.0) -> bool:
    """Is the sniffer's thread alive (so its packet socket is open)?

    ``AsyncSniffer.start()`` does not raise when a socket cannot open: scapy
    opens it in the sniffer's own thread, which dies with the error
    (``running`` still reads True). With ``settle``, waits that long for a
    thread that is about to die on the open; a thread that outlives it holds
    its sockets.
    """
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


def report_sniffer_failure(log: Any, event: str, exc: Any, iface: str) -> None:
    """Warn why there is no sniffer, naming ``CAP_NET_RAW`` only when the
    socket open was refused."""
    denied = isinstance(exc, PermissionError)
    log.warning(
        event,
        iface=iface,
        error=repr(exc) if exc is not None else "sniffer thread exited",
        missing_capability="CAP_NET_RAW" if denied else None,
        hint=(
            "the agent needs CAP_NET_RAW to open its packet socket" if denied else None
        ),
    )


def report_sniffer_died(log: Any, event: str, sniffer: Any, iface: str) -> None:
    """Warn why the sniffer's thread is gone."""
    report_sniffer_failure(log, event, getattr(sniffer, "exception", None), iface)
