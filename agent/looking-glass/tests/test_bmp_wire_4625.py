"""#4625 — the BMP parser, including hostile input."""

from __future__ import annotations

import random
import struct

import pytest

from spatium_lg_agent.bmp import wire
from spatium_lg_agent.bmp.rib import Budget, CapExceeded, RouterRib, format_prefix

from . import bmp_build as b

VIEWS = frozenset({"pre_policy", "post_policy", "loc_rib"})


def feed(rib: RouterRib, message: bytes) -> None:
    length, kind = wire.parse_common_header(message[:6])
    assert length == len(message)
    parsed = wire.parse_message(kind, message[6:])
    if kind == wire.ROUTE_MONITORING:
        rib.route_monitoring(parsed.peer, parsed.body)
    elif kind == wire.PEER_UP:
        rib.peer_up(parsed.peer, wire.parse_peer_up(parsed.peer, parsed.body))
    elif kind == wire.PEER_DOWN:
        rib.peer_down(parsed.peer, *wire.parse_peer_down(parsed.body))


def new_rib(views=VIEWS, max_routes=1000) -> RouterRib:
    return RouterRib(views, max_routes, Budget())


def tables(rib: RouterRib, view: str) -> dict[str, tuple]:
    (nb,) = rib.neighbours.values()
    return {
        format_prefix(k): (v.next_hop, v.as_path)
        for k, v in nb.tables[view].routes.items()
    }


def test_pre_and_post_policy_are_kept_apart():
    rib = new_rib()
    pre, post = b.peer_header(), b.peer_header(flags=0x40)
    feed(rib, b.peer_up(pre))
    feed(rib, b.route_monitoring(pre, b.update(["10.0.0.0/24", "10.0.1.0/24"])))
    feed(rib, b.route_monitoring(post, b.update(["10.0.0.0/24"])))

    assert set(tables(rib, "pre_policy")) == {"10.0.0.0/24", "10.0.1.0/24"}
    assert set(tables(rib, "post_policy")) == {"10.0.0.0/24"}
    assert rib.route_count == 3


def test_ipv6_withdraw_and_end_of_rib():
    rib = new_rib()
    head = b.peer_header("2001:db8::9", flags=0x40)
    feed(rib, b.peer_up(head))
    feed(rib, b.route_monitoring(head, b.update(["2001:db8:1::/48", "10.1.0.0/16"])))
    assert tables(rib, "post_policy") == {
        "2001:db8:1::/48": ("2001:db8::1", (64500, 65010)),
        "10.1.0.0/16": ("192.0.2.1", (64500, 65010)),
    }
    feed(
        rib,
        b.route_monitoring(head, b.update(withdraw=["2001:db8:1::/48", "10.1.0.0/16"])),
    )
    assert tables(rib, "post_policy") == {}
    feed(rib, b.eor(head, 1))
    feed(rib, b.eor(head, 2))
    (nb,) = rib.neighbours.values()
    assert nb.tables["post_policy"].eor == {1, 2}


def test_loc_rib_vrf_name_and_distinguisher():
    rib = new_rib()
    dist = struct.pack("!HHI", 0, 65000, 7)
    head = b.peer_header("0.0.0.0", peer_type=3, dist=dist)
    name = struct.pack("!HH", 3, 4) + b"blue"
    feed(rib, b.peer_up(head, tlvs=name))
    feed(rib, b.route_monitoring(head, b.update(["10.2.0.0/16"])))
    (nb,) = rib.neighbours.values()
    assert nb.key == (3, "65000:7", "0.0.0.0")
    assert nb.vrf_name == "blue"
    assert list(nb.tables) == ["loc_rib"]


def test_add_path_keeps_both_paths():
    rib = new_rib()
    head = b.peer_header(flags=0x40)
    # Router (sent) can receive, neighbour (received) sends.
    feed(
        rib,
        b.peer_up(head, sent=b.open_msg(add_path=1), received=b.open_msg(add_path=2)),
    )
    feed(rib, b.route_monitoring(head, b.update(["10.0.0.0/24"], path_id=1)))
    feed(
        rib,
        b.route_monitoring(
            head, b.update(["10.0.0.0/24"], path_id=2, next_hop="192.0.2.2")
        ),
    )
    (nb,) = rib.neighbours.values()
    assert sorted(k[2] for k in nb.tables["post_policy"].routes) == [1, 2]


def test_two_byte_as_path_merges_as4_path():
    extra = b.attr(17, b.as_path([200000, 300000]), 0xC0)
    update = b.update(["10.0.0.0/24"], path=(), extra=extra)
    body = update[19:]
    # Rewrite AS_PATH as 2-byte: 64500, AS_TRANS, AS_TRANS.
    short = b.attr(2, b.as_path([64500, 23456, 23456], size=2))
    body = body.replace(b.attr(2, b.as_path(())), short)
    attr_len = (
        int.from_bytes(body[2:4], "big") + len(short) - len(b.attr(2, b.as_path(())))
    )
    body = body[:2] + struct.pack("!H", attr_len) + body[4:]
    parsed = wire.parse_update(body, add_path=frozenset(), two_byte_as=True)
    assert parsed.announced[0][1].as_path == (64500, 200000, 300000)


def test_communities_and_route_targets():
    extra = (
        b.attr(8, struct.pack("!HH", 65000, 100), 0xC0)
        + b.attr(16, bytes([0, 2]) + struct.pack("!HI", 65001, 200), 0xC0)
        + b.attr(32, struct.pack("!III", 200000, 1, 2), 0xC0)
        + b.attr(4, struct.pack("!I", 5))
        + b.attr(5, struct.pack("!I", 300))
    )
    parsed = wire.parse_update(
        b.update(["10.0.0.0/24"], extra=extra)[19:],
        add_path=frozenset(),
        two_byte_as=False,
    )
    attrs = parsed.announced[0][1]
    assert attrs.communities == ("65000:100",)
    assert attrs.ext_communities == ("target:65001:200",)
    assert attrs.large_communities == ("200000:1:2",)
    assert (attrs.med, attrs.local_pref) == (5, 300)


def test_malformed_attribute_is_treat_as_withdraw():
    rib = new_rib()
    head = b.peer_header(flags=0x40)
    feed(rib, b.peer_up(head))
    feed(rib, b.route_monitoring(head, b.update(["10.0.0.0/24"])))
    bad = b.attr(4, b"\x01")  # MED must be 4 bytes
    feed(rib, b.route_monitoring(head, b.update(["10.0.0.0/24"], extra=bad)))
    assert tables(rib, "post_policy") == {}
    assert rib.stats["treat_as_withdraw"] == 1


def test_adj_rib_out_and_disabled_views_are_dropped():
    rib = new_rib(views=frozenset({"post_policy"}))
    head = b.peer_header(flags=0x40)
    feed(rib, b.peer_up(head))
    feed(rib, b.route_monitoring(b.peer_header(flags=0x50), b.update(["10.0.0.0/24"])))
    feed(rib, b.route_monitoring(b.peer_header(), b.update(["10.0.1.0/24"])))
    assert rib.route_count == 0
    assert rib.stats == {"adj_rib_out_ignored": 1, "view_not_enabled": 1}


def test_peer_down_withdraws_everything_and_says_why():
    rib = new_rib()
    head = b.peer_header(flags=0x40)
    feed(rib, b.peer_up(head))
    feed(rib, b.route_monitoring(head, b.update(["10.0.0.0/24"])))
    feed(rib, b.peer_down(head, 3, b.pdu(3, bytes([6, 2]))))
    (nb,) = rib.neighbours.values()
    assert not nb.up and nb.tables == {} and rib.route_count == 0
    assert "administrative shutdown" in nb.down_reason


def test_path_limit():
    rib = new_rib(max_routes=2)
    head = b.peer_header(flags=0x40)
    feed(rib, b.peer_up(head))
    with pytest.raises(CapExceeded):
        feed(
            rib,
            b.route_monitoring(head, b.update([f"10.0.{i}.0/24" for i in range(3)])),
        )
    rib.clear()
    assert rib.budget.used == 0


@pytest.mark.parametrize(
    "header",
    [
        struct.pack("!BIB", 2, 100, 0),  # wrong version
        struct.pack("!BIB", 3, 5, 0),  # shorter than itself
        struct.pack("!BIB", 3, 2**31, 0),  # huge
        b"\x03\x00",  # truncated
    ],
)
def test_bad_common_header(header):
    with pytest.raises(wire.BMPError):
        wire.parse_common_header(header)


def _corpus() -> list[bytes]:
    head = b.peer_header(flags=0x40)
    v6 = b.peer_header("2001:db8::9")
    return [
        b.initiation(),
        b.peer_up(head, sent=b.open_msg(add_path=3), received=b.open_msg(add_path=3)),
        b.peer_up(v6),
        b.peer_down(head, 1, b.pdu(3, bytes([6, 2]))),
        b.route_monitoring(head, b.update(["10.0.0.0/24", "2001:db8::/32"])),
        b.route_monitoring(v6, b.update(withdraw=["10.0.0.0/8", "2001:db8::/32"])),
        b.eor(head, 2),
    ]


def test_fuzz_only_ever_raises_bmp_error():
    """Truncations, bit flips and noise: the parser may refuse, never crash."""
    rng = random.Random(4625)
    corpus = _corpus()
    rib = new_rib(max_routes=10**9)
    for _ in range(40_000):
        message = bytearray(rng.choice(corpus))
        payload = message[6:]
        kind = message[5]
        how = rng.randrange(4)
        if how == 0:
            payload = payload[: rng.randrange(len(payload) + 1)]
        elif how == 1:
            for _ in range(rng.randrange(1, 8)):
                payload[rng.randrange(len(payload))] = rng.randrange(256)
        elif how == 2:
            at = rng.randrange(len(payload))
            payload[at:at] = rng.randbytes(rng.randrange(1, 40))
        else:
            payload = bytearray(rng.randbytes(rng.randrange(200)))
            kind = rng.randrange(8)
        try:
            parsed = wire.parse_message(kind, bytes(payload))
            if kind == wire.INITIATION:
                wire.parse_initiation(parsed.body)
            elif kind == wire.TERMINATION:
                wire.parse_termination(parsed.body)
            elif kind == wire.ROUTE_MONITORING:
                rib.route_monitoring(parsed.peer, parsed.body)
            elif kind == wire.PEER_UP:
                rib.peer_up(parsed.peer, wire.parse_peer_up(parsed.peer, parsed.body))
            elif kind == wire.PEER_DOWN:
                rib.peer_down(parsed.peer, *wire.parse_peer_down(parsed.body))
        except wire.BMPError:
            pass
