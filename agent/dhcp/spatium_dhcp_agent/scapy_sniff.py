"""Shared setup for the agent's scapy ``AsyncSniffer`` users (#5001).

The passive fingerprint, L2 MAC-sighting and Router-Advertisement sniffers all
open an ``AsyncSniffer`` and decode what it reads. Two things have to be right
before the socket opens, and neither shows in the sniffer's own "started" log.
"""

from __future__ import annotations

import fcntl
import os
import socket
import struct

_SIOCGIFFLAGS = 0x8913
_IFF_UP = 0x1
_IFF_RUNNING = 0x40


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


def sniff_interfaces(iface: str) -> list[str] | str | None:
    """What to hand ``AsyncSniffer(iface=...)`` for the configured ``iface``.

    ``"any"`` is turned into the non-loopback interface names rather than
    ``iface=None`` (scapy's "every interface" socket, whose frames scapy 2.8
    types by a link layer of its own guessing). Loopback is left out: no
    client frame arrives there. An interface that appears after start is not
    watched until the agent restarts; ``None`` means the host has no interface
    to name, and lets scapy pick its default.
    """
    if iface != "any":
        return iface
    try:
        names = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
    except OSError:
        return None
    return names or None
