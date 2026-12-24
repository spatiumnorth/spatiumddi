"""Shared setup for the agent's scapy ``AsyncSniffer`` users (#5001).

The passive fingerprint, L2 MAC-sighting and Router-Advertisement sniffers all
open an ``AsyncSniffer`` and decode what it reads. Two things have to be right
before the socket opens, and neither shows in the sniffer's own "started" log.
The DISCOVER watch (:mod:`.discover_watch`) shares the interface list and the
liveness check.
"""

from __future__ import annotations

import fcntl
<<<<<<< HEAD
import socket
import struct
import time
from typing import Any

#: How long a sniffer's ``start`` is given for its thread to fail on the socket
#: open before it is called started.
SNIFFER_SETTLE_SECONDS = 1.0

_SIOCGIFFLAGS = 0x8913
_IFF_UP = 0x1
=======
import os
import socket
import struct

_SIOCGIFFLAGS = 0x8913
_IFF_UP = 0x1
_IFF_RUNNING = 0x40
>>>>>>> origin/release/1.1.1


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


<<<<<<< HEAD
def interface_is_up(name: str) -> bool:
    """Is the interface administratively up? False when it cannot be asked."""
=======
def interface_is_usable(name: str) -> bool:
    """Is the interface up with a carrier? False when it cannot be asked."""
>>>>>>> origin/release/1.1.1
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            reply = fcntl.ioctl(
                sock.fileno(), _SIOCGIFFLAGS, struct.pack("256s", name.encode()[:15])
            )
    except OSError:
        return False
<<<<<<< HEAD
    return bool(struct.unpack_from("H", reply, 16)[0] & _IFF_UP)
=======
    flags = struct.unpack_from("H", reply, 16)[0]
    return flags & (_IFF_UP | _IFF_RUNNING) == _IFF_UP | _IFF_RUNNING


def interface_names() -> dict[str, int]:
    """``{name: ifindex}`` of every interface but loopback, from the kernel's
    interface table (``/sys/class/net`` also holds the bonding driver's
    ``bonding_masters`` file, #6146)."""
    return {name: idx for idx, name in socket.if_nameindex() if name != "lo"}
>>>>>>> origin/release/1.1.1


def sniff_interfaces(iface: str) -> list[str] | str | None:
    """What to hand ``AsyncSniffer(iface=...)`` for the configured ``iface``.

    ``"any"`` is turned into the names of the non-loopback interfaces that are
    up, rather than ``iface=None`` (scapy's "every interface" socket, whose
    frames scapy 2.8 types by a link layer of its own guessing). Loopback is
    left out: no client frame arrives there. A down interface is left out too:
    its socket fails with "Network is down", and that ends the whole sniffer
    (#6146). An interface that appears or comes up after start is not watched
    until the agent restarts; ``None`` means the host has no interface to name,
    and lets scapy pick its default.

    The names come from the kernel's interface table, not ``/sys/class/net``:
    once the bonding driver is loaded that directory also holds the file
    ``bonding_masters``, and one name scapy cannot open ends the whole sniffer,
    the real interfaces included (#6146).
    """
    if iface != "any":
        return iface
    try:
        names = sorted(
            n for _i, n in socket.if_nameindex() if n != "lo" and interface_is_up(n)
        )
    except OSError:
        return None
    return names or None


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


def report_sniffer_died(log: Any, event: str, sniffer: Any, iface: str) -> None:
    """Warn why the sniffer's thread is gone, naming ``CAP_NET_RAW`` only when
    the socket open was refused."""
    exc = getattr(sniffer, "exception", None)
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
