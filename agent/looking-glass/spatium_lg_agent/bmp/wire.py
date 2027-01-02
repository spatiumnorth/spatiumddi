"""BMP and BGP UPDATE parsing.

Every function takes bytes from an untrusted peer. A field that does not fit
raises :class:`BMPError`; nothing else is allowed to escape (``parse_message``
converts anything unexpected), so a malformed message can cost at most itself.

Section numbers refer to RFC 7854 unless another RFC is named.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

BMP_VERSION = 3
COMMON_HEADER_LEN = 6
PEER_HEADER_LEN = 42
# A BGP message is at most 65535 bytes (RFC 8654); a Peer Up carries two and
# some TLVs. Anything bigger is not a BMP speaker we want to buffer for.
MAX_MESSAGE_LEN = 1024 * 1024

# Message types (section 4.1).
ROUTE_MONITORING = 0
STATISTICS_REPORT = 1
PEER_DOWN = 2
PEER_UP = 3
INITIATION = 4
TERMINATION = 5
ROUTE_MIRRORING = 6

# Peer types (section 4.2; 3 is RFC 9069 section 4.1).
PEER_GLOBAL = 0
PEER_RD = 1
PEER_LOCAL = 2
PEER_LOC_RIB = 3

_FLAG_V = 0x80  # IPv6 peer address
_FLAG_L = 0x40  # post-policy
_FLAG_A = 0x20  # 2-byte AS_PATH
_FLAG_O = 0x10  # Adj-RIB-Out (RFC 8671 section 4)

AFI_IPV4 = 1
AFI_IPV6 = 2
SAFI_UNICAST = 1
_AF_NAMES = {
    (AFI_IPV4, SAFI_UNICAST): "ipv4-unicast",
    (AFI_IPV6, SAFI_UNICAST): "ipv6-unicast",
}

_BGP_OPEN = 1
_BGP_UPDATE = 2
_BGP_NOTIFICATION = 3
_BGP_HEADER_LEN = 19


class BMPError(ValueError):
    """The bytes do not form what they claim to."""


@dataclass(frozen=True)
class PeerHeader:
    peer_type: int
    flags: int
    distinguisher: str
    address: str
    asn: int
    bgp_id: str

    @property
    def key(self) -> tuple[int, str, str]:
        return (self.peer_type, self.distinguisher, self.address)

    @property
    def view(self) -> str:
        if self.peer_type == PEER_LOC_RIB:
            return "loc_rib"  # RFC 9069 section 4: the L and A flags don't exist
        return "post_policy" if self.flags & _FLAG_L else "pre_policy"

    @property
    def adj_rib_out(self) -> bool:
        return self.peer_type != PEER_LOC_RIB and bool(self.flags & _FLAG_O)

    @property
    def two_byte_as(self) -> bool:
        return self.peer_type != PEER_LOC_RIB and bool(self.flags & _FLAG_A)


@dataclass(frozen=True)
class OpenInfo:
    asn: int
    bgp_id: str
    # (afi, safi) advertised with the multiprotocol capability (RFC 4760).
    families: frozenset[tuple[int, int]]
    # (afi, safi) -> ADD-PATH send/receive value (RFC 7911 section 4).
    add_path: dict[tuple[int, int], int]


@dataclass(frozen=True)
class Attributes:
    next_hop: str | None = None
    as_path: tuple[int, ...] = ()
    med: int | None = None
    local_pref: int | None = None
    communities: tuple[str, ...] = ()
    large_communities: tuple[str, ...] = ()
    ext_communities: tuple[str, ...] = ()


# A route key: (afi, prefix length, path id, prefix address bytes).
Nlri = tuple[int, int, int, bytes]


@dataclass
class Update:
    announced: list[tuple[Nlri, Attributes]] = field(default_factory=list)
    withdrawn: list[Nlri] = field(default_factory=list)
    end_of_rib: int | None = None  # AFI (RFC 4724 section 2)
    unsupported_family: bool = False
    # RFC 7606: a malformed attribute turns the announcements into withdrawals.
    treat_as_withdraw: bool = False


@dataclass
class Message:
    type: int
    peer: PeerHeader | None = None
    body: bytes = b""


class _Reader:
    """A bounds-checked cursor."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining():
            raise BMPError("truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")


def parse_common_header(data: bytes) -> tuple[int, int]:
    """``(message length, type)`` of a 6-byte common header (section 4.1).

    Any failure here loses the framing, so the session has to be dropped.
    """
    if len(data) != COMMON_HEADER_LEN:
        raise BMPError("truncated header")
    version, length, msg_type = struct.unpack("!BIB", data)
    if version != BMP_VERSION:
        raise BMPError(f"unsupported BMP version {version}")
    if not COMMON_HEADER_LEN <= length <= MAX_MESSAGE_LEN:
        raise BMPError(f"message length {length} out of range")
    return length, msg_type


def format_distinguisher(raw: bytes) -> str:
    """An 8-byte peer distinguisher, written as a route distinguisher
    (RFC 4364 section 4.2) when it has that shape. ``""`` for all zeroes."""
    if raw == b"\x00" * 8:
        return ""
    kind = int.from_bytes(raw[:2], "big")
    if kind == 0:
        return f"{int.from_bytes(raw[2:4], 'big')}:{int.from_bytes(raw[4:], 'big')}"
    if kind == 1:
        return f"{ipaddress.IPv4Address(raw[2:6])}:{int.from_bytes(raw[6:], 'big')}"
    if kind == 2:
        return f"{int.from_bytes(raw[2:6], 'big')}:{int.from_bytes(raw[6:], 'big')}"
    return "0x" + raw.hex()


def parse_peer_header(data: bytes) -> PeerHeader:
    r = _Reader(data)
    peer_type = r.u8()
    flags = r.u8()
    distinguisher = format_distinguisher(r.take(8))
    address = r.take(16)
    asn = r.u32()
    bgp_id = str(ipaddress.IPv4Address(r.take(4)))
    r.take(8)  # timestamp
    if peer_type == PEER_LOC_RIB:
        text = "0.0.0.0"  # zero-filled (RFC 9069 section 5.1)
    elif flags & _FLAG_V:
        v6 = ipaddress.IPv6Address(address)
        text = str(v6.ipv4_mapped or v6)
    else:
        text = str(ipaddress.IPv4Address(address[12:]))
    return PeerHeader(peer_type, flags, distinguisher, text, asn, bgp_id)


def parse_message(msg_type: int, payload: bytes) -> Message:
    """Split a message's payload into its per-peer header and body.

    Types without a per-peer header keep the whole payload in ``body``.
    """
    if msg_type in (
        ROUTE_MONITORING,
        STATISTICS_REPORT,
        PEER_DOWN,
        PEER_UP,
        ROUTE_MIRRORING,
    ):
        if len(payload) < PEER_HEADER_LEN:
            raise BMPError("truncated per-peer header")
        return Message(
            msg_type,
            parse_peer_header(payload[:PEER_HEADER_LEN]),
            payload[PEER_HEADER_LEN:],
        )
    return Message(msg_type, None, payload)


def parse_tlvs(data: bytes, limit: int = 64) -> list[tuple[int, bytes]]:
    """Information TLVs (section 4.4)."""
    r = _Reader(data)
    out: list[tuple[int, bytes]] = []
    while r.remaining() and len(out) < limit:
        kind = r.u16()
        out.append((kind, r.take(r.u16())))
    return out


def text(value: bytes, limit: int = 255) -> str:
    """A router-supplied string, made safe to store and show."""
    decoded = value[: limit * 4].decode("utf-8", "replace")
    return "".join(c for c in decoded if c.isprintable())[:limit]


def _bgp_pdu(r: _Reader, expected: int) -> bytes:
    """Read one BGP message of type ``expected`` and return its body."""
    header = r.take(_BGP_HEADER_LEN)
    length = int.from_bytes(header[16:18], "big")
    if length < _BGP_HEADER_LEN:
        raise BMPError("BGP length too small")
    if header[18] != expected:
        raise BMPError(f"expected BGP type {expected}, got {header[18]}")
    return r.take(length - _BGP_HEADER_LEN)


def parse_open(body: bytes) -> OpenInfo:
    """A BGP OPEN body: ASN and the capabilities that change how UPDATEs read."""
    r = _Reader(body)
    r.u8()  # version
    asn = r.u16()
    r.u16()  # hold time
    bgp_id = str(ipaddress.IPv4Address(r.take(4)))
    opt_len = r.u8()
    wide = False
    if opt_len == 255 and r.remaining() >= 3 and r.data[r.pos] == 255:
        # Extended optional parameters (RFC 9072 section 2).
        r.u8()
        opt_len = r.u16()
        wide = True
    params = _Reader(r.take(opt_len))
    families: set[tuple[int, int]] = set()
    add_path: dict[tuple[int, int], int] = {}
    while params.remaining():
        kind = params.u8()
        value = _Reader(params.take(params.u16() if wide else params.u8()))
        if kind != 2:  # Capabilities (RFC 5492)
            continue
        while value.remaining():
            code = value.u8()
            cap = _Reader(value.take(value.u8()))
            if code == 1 and cap.remaining() >= 4:
                afi = cap.u16()
                cap.u8()
                families.add((afi, cap.u8()))
            elif code == 65 and cap.remaining() >= 4:
                asn = cap.u32()  # RFC 6793
            elif code == 69:
                while cap.remaining() >= 4:
                    afi = cap.u16()
                    safi = cap.u8()
                    add_path[(afi, safi)] = cap.u8()
    return OpenInfo(asn, bgp_id, frozenset(families), add_path)


@dataclass
class PeerUp:
    local_address: str
    sent: OpenInfo
    received: OpenInfo
    vrf_name: str | None

    def add_path_families(self, peer_type: int) -> frozenset[int]:
        """AFIs whose NLRI carry a path id in this peer's route monitoring."""
        out = set()
        for key in set(self.sent.add_path) | set(self.received.add_path):
            afi, safi = key
            if safi != SAFI_UNICAST:
                continue
            if peer_type == PEER_LOC_RIB:
                # Presence is enough (RFC 9069 section 5.2).
                out.add(afi)
            elif (
                self.received.add_path.get(key, 0) & 2
                and self.sent.add_path.get(key, 0) & 1
            ):
                # The neighbour sends and the router receives (RFC 7911
                # section 5): that is the direction of an Adj-RIB-In.
                out.add(afi)
        return frozenset(out)

    def address_families(self) -> list[str]:
        both = self.sent.families & self.received.families
        if not both:
            return ["ipv4-unicast"]  # no multiprotocol capability means IPv4
        return sorted(name for key, name in _AF_NAMES.items() if key in both)


def parse_peer_up(peer: PeerHeader, body: bytes) -> PeerUp:
    """Peer Up (section 4.10, RFC 9069 section 5.2)."""
    r = _Reader(body)
    local = r.take(16)
    r.u16()  # local port
    r.u16()  # remote port
    sent = parse_open(_bgp_pdu(r, _BGP_OPEN))
    received = parse_open(_bgp_pdu(r, _BGP_OPEN))
    vrf_name = None
    for kind, value in parse_tlvs(r.take(r.remaining())):
        if kind == 3 and vrf_name is None:  # VRF/Table Name (RFC 9069 section 5.2.1)
            vrf_name = text(value)
    address = (
        str(ipaddress.IPv6Address(local))
        if peer.flags & _FLAG_V and peer.peer_type != PEER_LOC_RIB
        else str(ipaddress.IPv4Address(local[12:]))
    )
    return PeerUp(address, sent, received, vrf_name)


_CEASE = {
    1: "maximum prefixes reached",
    2: "administrative shutdown",
    3: "peer de-configured",
    4: "administrative reset",
    5: "connection rejected",
    6: "other configuration change",
    7: "connection collision",
    8: "out of resources",
    9: "hard reset",
}
_NOTIFICATION_CODES = {
    1: "message header error",
    2: "OPEN message error",
    3: "UPDATE message error",
    4: "hold timer expired",
    5: "state machine error",
    6: "cease",
}


def _notification_text(body: bytes) -> str:
    r = _Reader(body)
    try:
        inner = _Reader(_bgp_pdu(r, _BGP_NOTIFICATION))
        code, sub = inner.u8(), inner.u8()
    except BMPError:
        return "NOTIFICATION"
    detail = _NOTIFICATION_CODES.get(code, f"code {code}")
    if code == 6 and sub in _CEASE:
        detail = f"cease, {_CEASE[sub]}"
    return f"NOTIFICATION {code}/{sub} ({detail})"


def parse_peer_down(body: bytes) -> tuple[int, str]:
    """``(reason code, words)`` of a Peer Down (section 4.9, RFC 9069 5.3)."""
    r = _Reader(body)
    reason = r.u8()
    rest = r.take(r.remaining())
    if reason == 1:
        return reason, "router closed the session: " + _notification_text(rest)
    if reason == 2:
        event = int.from_bytes(rest[:2], "big") if len(rest) >= 2 else 0
        return reason, f"router closed the session (FSM event {event})"
    if reason == 3:
        return reason, "neighbour closed the session: " + _notification_text(rest)
    if reason == 4:
        return reason, "neighbour closed the session without a NOTIFICATION"
    if reason == 5:
        return reason, "no longer monitored"
    if reason == 6:
        return reason, "table closed by the router"
    return reason, f"peer down (reason {reason})"


def _parse_nlri(data: bytes, afi: int, add_path: bool) -> list[Nlri]:
    width = 32 if afi == AFI_IPV4 else 128
    size = width // 8
    out: list[Nlri] = []
    pos, end = 0, len(data)
    while pos < end:
        path_id = 0
        if add_path:
            if end - pos < 4:
                raise BMPError("truncated path id")
            path_id = int.from_bytes(data[pos : pos + 4], "big")
            pos += 4
            if pos >= end:
                raise BMPError("truncated NLRI")
        length = data[pos]
        pos += 1
        nbytes = (length + 7) // 8
        if length > width or nbytes > end - pos:
            raise BMPError("bad prefix length")
        value = int.from_bytes(data[pos : pos + nbytes], "big") << 8 * (size - nbytes)
        pos += nbytes
        # Bits past the prefix length are irrelevant (RFC 4271 section 4.3).
        if length < width:
            value = value >> (width - length) << (width - length)
        out.append((afi, length, path_id, value.to_bytes(size, "big")))
    return out


def _as_path(data: bytes, asn_size: int) -> tuple[int, ...]:
    r = _Reader(data)
    out: list[int] = []
    while r.remaining():
        kind = r.u8()
        if kind not in (1, 2, 3, 4):
            raise BMPError("bad AS_PATH segment type")
        for _ in range(r.u8()):
            asn = int.from_bytes(r.take(asn_size), "big")
            out.append(asn)
        if len(out) > 4096:
            raise BMPError("AS_PATH too long")
    return tuple(out)


def _next_hop(value: bytes) -> str:
    if len(value) == 4:
        return str(ipaddress.IPv4Address(value))
    if len(value) in (16, 32):  # global, or global + link-local
        v6 = ipaddress.IPv6Address(value[:16])
        return str(v6.ipv4_mapped or v6)
    raise BMPError("bad next hop length")


def _ext_community(raw: bytes) -> str:
    """RFC 4360 / RFC 5668. Route targets and origins are written readably."""
    kind, sub = raw[0] & 0xBF, raw[1]
    label = {2: "target", 3: "origin"}.get(sub)
    if label:
        if kind == 0:
            return f"{label}:{int.from_bytes(raw[2:4], 'big')}:{int.from_bytes(raw[4:], 'big')}"
        if kind == 1:
            return f"{label}:{ipaddress.IPv4Address(raw[2:6])}:{int.from_bytes(raw[6:], 'big')}"
        if kind == 2:
            return f"{label}:{int.from_bytes(raw[2:6], 'big')}:{int.from_bytes(raw[6:], 'big')}"
    return "0x" + raw.hex()


def parse_update(body: bytes, *, add_path: frozenset[int], two_byte_as: bool) -> Update:
    """A BGP UPDATE body (RFC 4271 section 4.3, RFC 4760, RFC 7606).

    Only IPv4 and IPv6 unicast are kept. A structural error raises; a bad
    attribute value marks the update treat-as-withdraw.
    """
    r = _Reader(body)
    withdrawn_raw = r.take(r.u16())
    attrs_raw = r.take(r.u16())
    nlri_raw = r.take(r.remaining())
    update = Update()
    if not withdrawn_raw and not attrs_raw and not nlri_raw:
        update.end_of_rib = AFI_IPV4
        return update
    update.withdrawn = _parse_nlri(withdrawn_raw, AFI_IPV4, AFI_IPV4 in add_path)

    values: dict[int, bytes] = {}
    a = _Reader(attrs_raw)
    while a.remaining():
        flags = a.u8()
        kind = a.u8()
        value = a.take(a.u16() if flags & 0x10 else a.u8())
        # RFC 7606 section 3 (g): all but the first occurrence are ignored.
        values.setdefault(kind, value)

    mp_nlri: list[Nlri] = []
    mp_next_hop: str | None = None
    if 15 in values:  # MP_UNREACH_NLRI
        u = _Reader(values[15])
        afi, safi = u.u16(), u.u8()
        if (afi, safi) in _AF_NAMES:
            rest = u.take(u.remaining())
            if not rest and len(values) == 1 and not nlri_raw and not withdrawn_raw:
                update.end_of_rib = afi
            update.withdrawn += _parse_nlri(rest, afi, afi in add_path)
        else:
            update.unsupported_family = True
    if 14 in values:  # MP_REACH_NLRI
        m = _Reader(values[14])
        afi, safi = m.u16(), m.u8()
        if (afi, safi) in _AF_NAMES:
            mp_next_hop = _next_hop(m.take(m.u8()))
            m.u8()  # reserved
            mp_nlri = _parse_nlri(m.take(m.remaining()), afi, afi in add_path)
        else:
            update.unsupported_family = True

    plain = _parse_nlri(nlri_raw, AFI_IPV4, AFI_IPV4 in add_path)
    if not plain and not mp_nlri:
        return update
    try:
        attributes = _attributes(values, two_byte_as)
    except BMPError:
        update.treat_as_withdraw = True
        update.withdrawn += plain + mp_nlri
        return update
    if plain:
        hop = attributes.next_hop or "0.0.0.0"
        shared = _with_next_hop(attributes, hop)
        update.announced += [(n, shared) for n in plain]
    if mp_nlri:
        shared = _with_next_hop(attributes, mp_next_hop or "0.0.0.0")
        update.announced += [(n, shared) for n in mp_nlri]
    return update


def _with_next_hop(a: Attributes, next_hop: str) -> Attributes:
    if a.next_hop == next_hop:
        return a
    return Attributes(
        next_hop,
        a.as_path,
        a.med,
        a.local_pref,
        a.communities,
        a.large_communities,
        a.ext_communities,
    )


def _u32_value(value: bytes) -> int:
    if len(value) != 4:
        raise BMPError("bad attribute length")
    return int.from_bytes(value, "big")


def _attributes(values: dict[int, bytes], two_byte_as: bool) -> Attributes:
    as_path = _as_path(values.get(2, b""), 2 if two_byte_as else 4)
    if two_byte_as and 17 in values:
        # RFC 6793 section 4.2.3: AS4_PATH replaces the tail of AS_PATH.
        as4 = _as_path(values[17], 4)
        if len(as4) <= len(as_path):
            as_path = as_path[: len(as_path) - len(as4)] + as4
    next_hop = _next_hop(values[3]) if 3 in values else None
    communities: tuple[str, ...] = ()
    if raw := values.get(8):
        if len(raw) % 4:
            raise BMPError("bad COMMUNITIES length")
        communities = tuple(
            f"{int.from_bytes(raw[i : i + 2], 'big')}:{int.from_bytes(raw[i + 2 : i + 4], 'big')}"
            for i in range(0, len(raw), 4)
        )
    ext: tuple[str, ...] = ()
    if raw := values.get(16):
        if len(raw) % 8:
            raise BMPError("bad extended communities length")
        ext = tuple(_ext_community(raw[i : i + 8]) for i in range(0, len(raw), 8))
    large: tuple[str, ...] = ()
    if raw := values.get(32):
        if len(raw) % 12:
            raise BMPError("bad large communities length")
        large = tuple(
            "{}:{}:{}".format(*struct.unpack("!III", raw[i : i + 12]))
            for i in range(0, len(raw), 12)
        )
    return Attributes(
        next_hop=next_hop,
        as_path=as_path,
        med=_u32_value(values[4]) if 4 in values else None,
        local_pref=_u32_value(values[5]) if 5 in values else None,
        communities=communities,
        large_communities=large,
        ext_communities=ext,
    )


def parse_route_monitoring(
    body: bytes, *, add_path: frozenset[int], two_byte_as: bool
) -> Update:
    r = _Reader(body)
    pdu = _bgp_pdu(r, _BGP_UPDATE)
    return parse_update(pdu, add_path=add_path, two_byte_as=two_byte_as)


def parse_initiation(body: bytes) -> tuple[str | None, str | None]:
    """``(sysName, sysDescr)`` (section 4.3)."""
    name = descr = None
    for kind, value in parse_tlvs(body):
        if kind == 2:
            name = text(value)
        elif kind == 1:
            descr = text(value, 1000)
    return name, descr


_TERMINATION = {
    0: "administratively closed",
    1: "unspecified reason",
    2: "out of resources",
    3: "redundant connection",
    4: "permanently closed",
}


def parse_termination(body: bytes) -> str:
    """Why the router ends the session (section 4.5)."""
    for kind, value in parse_tlvs(body):
        if kind == 1 and len(value) == 2:
            code = int.from_bytes(value, "big")
            return _TERMINATION.get(code, f"reason {code}")
    return "no reason given"
