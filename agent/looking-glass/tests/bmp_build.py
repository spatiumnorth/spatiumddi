"""Builders for BMP messages, written from RFC 7854 / 9069 (test helper)."""

from __future__ import annotations

import ipaddress
import struct


def bmp(msg_type: int, payload: bytes) -> bytes:
    return struct.pack("!BIB", 3, 6 + len(payload), msg_type) + payload


def peer_header(
    address="192.0.2.1",
    asn=64500,
    *,
    peer_type=0,
    flags=0,
    dist=b"\x00" * 8,
    bgp_id="192.0.2.1",
) -> bytes:
    addr = ipaddress.ip_address(address)
    if addr.version == 6:
        flags |= 0x80
        raw = addr.packed
    else:
        raw = b"\x00" * 12 + addr.packed
    return (
        struct.pack("!BB", peer_type, flags)
        + dist
        + raw
        + struct.pack("!I", asn)
        + ipaddress.IPv4Address(bgp_id).packed
        + b"\x00" * 8
    )


def pdu(kind: int, body: bytes) -> bytes:
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def cap(code: int, value: bytes) -> bytes:
    return struct.pack("!BB", code, len(value)) + value


def open_msg(
    asn=64500, *, add_path: int | None = None, families=((1, 1), (2, 1))
) -> bytes:
    caps = b"".join(cap(1, struct.pack("!HBB", afi, 0, safi)) for afi, safi in families)
    caps += cap(65, struct.pack("!I", asn))
    if add_path is not None:
        caps += cap(
            69, b"".join(struct.pack("!HBB", a, s, add_path) for a, s in families)
        )
    params = struct.pack("!BB", 2, len(caps)) + caps
    body = (
        struct.pack("!BHH4sB", 4, 23456, 90, bytes([10, 0, 0, 1]), len(params)) + params
    )
    return pdu(1, body)


def initiation(name="r1", descr="test router") -> bytes:
    out = b""
    for kind, value in ((1, descr), (2, name)):
        out += struct.pack("!HH", kind, len(value)) + value.encode()
    return bmp(4, out)


def peer_up(header: bytes, *, sent=None, received=None, tlvs=b"") -> bytes:
    body = b"\x00" * 16 + struct.pack("!HH", 179, 40000)
    body += (sent or open_msg(64999)) + (received or open_msg(64500)) + tlvs
    return bmp(3, header + body)


def peer_down(header: bytes, reason=4, data=b"") -> bytes:
    return bmp(2, header + bytes([reason]) + data)


def nlri(prefix: str, path_id: int | None = None) -> bytes:
    net = ipaddress.ip_network(prefix)
    out = (
        bytes([net.prefixlen]) + net.network_address.packed[: (net.prefixlen + 7) // 8]
    )
    return out if path_id is None else struct.pack("!I", path_id) + out


def attr(kind: int, value: bytes, flags=0x40) -> bytes:
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, kind, len(value)) + value
    return struct.pack("!BBB", flags, kind, len(value)) + value


def as_path(asns, size=4) -> bytes:
    return bytes([2, len(asns)]) + b"".join(a.to_bytes(size, "big") for a in asns)


def update(
    announce=(),
    withdraw=(),
    *,
    next_hop="192.0.2.1",
    path=(64500, 65010),
    path_id=None,
    extra=b"",
) -> bytes:
    """A BGP UPDATE; IPv6 prefixes go into MP_REACH / MP_UNREACH."""
    v4 = [p for p in announce if ":" not in p]
    v6 = [p for p in announce if ":" in p]
    w4 = b"".join(nlri(p, path_id) for p in withdraw if ":" not in p)
    w6 = [p for p in withdraw if ":" in p]
    attrs = b""
    if announce:
        attrs += attr(1, b"\x00") + attr(2, as_path(path))
    if v4:
        attrs += attr(3, ipaddress.ip_address(next_hop).packed)
    if v6:
        hop = ipaddress.ip_address("2001:db8::1").packed
        attrs += attr(
            14,
            struct.pack("!HBB", 2, 1, 16)
            + hop
            + b"\x00"
            + b"".join(nlri(p, path_id) for p in v6),
            0x80,
        )
    if w6:
        attrs += attr(
            15, struct.pack("!HB", 2, 1) + b"".join(nlri(p, path_id) for p in w6), 0x80
        )
    attrs += extra
    body = struct.pack("!H", len(w4)) + w4 + struct.pack("!H", len(attrs)) + attrs
    body += b"".join(nlri(p, path_id) for p in v4)
    return pdu(2, body)


def route_monitoring(header: bytes, update_pdu: bytes) -> bytes:
    return bmp(0, header + update_pdu)


def eor(header: bytes, afi: int = 1) -> bytes:
    if afi == 1:
        return route_monitoring(header, pdu(2, b"\x00\x00\x00\x00"))
    attrs = attr(15, struct.pack("!HB", 2, 1), 0x80)
    body = b"\x00\x00" + struct.pack("!H", len(attrs)) + attrs
    return route_monitoring(header, pdu(2, body))
