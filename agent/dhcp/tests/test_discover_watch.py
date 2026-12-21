"""DISCOVER-rate watch (#4737): the window arithmetic and the packet parser.

The sniffer itself needs CAP_NET_RAW and is not run here; the window and the
parser are the logic worth pinning.
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime

import pytest

from spatium_dhcp_agent import discover_watch as dw
from spatium_dhcp_agent.discover_watch import DiscoverWindow, parse_discover

NOW = datetime(2026, 11, 27, 9, 0, tzinfo=UTC)


def test_only_sources_above_the_floors_are_shipped() -> None:
    w = DiscoverWindow(client_floor=5, relay_floor=3)
    for _ in range(4):
        w.add("aa:aa:aa:aa:aa:01", None)  # below the client floor
    for _ in range(6):
        w.add("aa:aa:aa:aa:aa:02", "10.0.0.1")
    body = w.payload(60, NOW)
    assert body is not None
    assert [c["mac"] for c in body["clients"]] == ["aa:aa:aa:aa:aa:02"]
    assert body["clients"][0] == {
        "mac": "aa:aa:aa:aa:aa:02",
        "discovers": 6,
        "giaddr": "10.0.0.1",
    }
    # One MAC through the relay: under the relay floor of 3.
    assert body["relays"] == []
    assert body["window_seconds"] == 60
    assert body["window_end"] == NOW.isoformat()


def test_a_relay_is_counted_in_distinct_macs() -> None:
    w = DiscoverWindow(client_floor=1000, relay_floor=3)
    for i in range(10):
        w.add(f"aa:aa:aa:aa:00:{i:02x}", "10.9.9.1")
    w.add("aa:aa:aa:aa:00:00", "10.9.9.1")  # a repeat is not a new MAC
    body = w.payload(60, NOW)
    assert body is not None and body["clients"] == []
    assert body["relays"] == [
        {"giaddr": "10.9.9.1", "discovers": 11, "distinct_macs": 10}
    ]


def test_a_quiet_window_ships_nothing_and_reset_clears_it() -> None:
    w = DiscoverWindow()
    assert w.payload(60, NOW) is None
    for _ in range(50):
        w.add("aa:aa:aa:aa:aa:01", None)
    assert w.payload(60, NOW) is not None
    w.reset()
    assert w.payload(60, NOW) is None


def test_memory_is_bounded_under_a_mac_rotating_flood(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dw, "MAX_MACS", 100)
    monkeypatch.setattr(dw, "MAX_RELAY_MACS", 50)
    w = DiscoverWindow(client_floor=1, relay_floor=1)
    for i in range(10_000):
        w.add(f"02:00:00:00:{i >> 8:02x}:{i & 255:02x}", "10.1.1.1")
    assert len(w.per_mac) == 100
    assert len(w.relay_macs["10.1.1.1"]) == 50
    # Still counted in the relay's total.
    assert w.relay_discovers["10.1.1.1"] == 10_000
    # A MAC already tracked keeps counting past the cap.
    first = next(iter(w.per_mac))
    w.add(first, None)
    assert w.per_mac[first] == 2


def test_payload_respects_the_server_side_caps() -> None:
    w = DiscoverWindow(client_floor=1, relay_floor=1)
    for i in range(dw.MAX_CLIENTS + 50):
        w.add(f"02:00:00:01:{i >> 8:02x}:{i & 255:02x}", f"10.2.{i >> 8}.{i & 255}")
    body = w.payload(60, NOW)
    assert body is not None
    assert len(body["clients"]) == dw.MAX_CLIENTS
    assert len(body["relays"]) == dw.MAX_RELAYS


scapy = pytest.importorskip("scapy")
from scapy.layers.dhcp import BOOTP, DHCP


def _pkt(msg_type: int, giaddr: str = "0.0.0.0") -> BOOTP:
    mac = b"\x52\x54\x00\xab\xcd\xef"
    return BOOTP(chaddr=mac + b"\x00" * 10, giaddr=giaddr) / DHCP(
        options=[("message-type", msg_type), "end"]
    )


def test_parse_discover_direct_and_relayed() -> None:
    assert parse_discover(_pkt(1)) == ("52:54:00:ab:cd:ef", None)
    assert parse_discover(_pkt(1, "10.0.5.1")) == ("52:54:00:ab:cd:ef", "10.0.5.1")


def test_parse_ignores_everything_but_a_discover() -> None:
    for t in (2, 3, 4, 5, 6, 7, 8):
        assert parse_discover(_pkt(t)) is None


def test_any_names_the_interfaces_instead_of_asking_scapy_for_all(monkeypatch) -> None:
    # iface=None makes scapy 2.8 type every frame Raw, so the watch sees nothing.
    monkeypatch.setattr(dw.os, "listdir", lambda _p: ["lo", "eth1", "eth0"])
    assert dw.sniff_interfaces("any") == ["eth0", "eth1"]
    assert dw.sniff_interfaces("br0") == "br0"


def test_any_with_no_interfaces_falls_back_to_scapy_default(monkeypatch) -> None:
    monkeypatch.setattr(dw.os, "listdir", lambda _p: ["lo"])
    assert dw.sniff_interfaces("any") is None

    def boom(_p: str) -> list[str]:
        raise OSError("no /sys")

    monkeypatch.setattr(dw.os, "listdir", boom)
    assert dw.sniff_interfaces("any") is None


def test_sniffer_loads_the_layers_before_it_opens_its_socket(monkeypatch) -> None:
    import sys
    import types

    order: list[str] = []
    seen: dict = {}

    class FakeSniffer:
        def __init__(self, **kw) -> None:
            order.append("sniffer")
            seen.update(kw)

        def start(self) -> None:
            # A real sniffer's thread outlives start() once its socket is open.
            self.thread = threading.Thread(target=release.wait, daemon=True)
            self.thread.start()

    release = threading.Event()
    monkeypatch.setattr(dw, "SNIFFER_SETTLE_SECONDS", 0.1)
    mod = types.ModuleType("scapy.sendrecv")
    mod.AsyncSniffer = FakeSniffer  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "scapy", types.ModuleType("scapy"))
    monkeypatch.setitem(sys.modules, "scapy.sendrecv", mod)
    monkeypatch.setattr(dw, "_load_layers", lambda: order.append("layers"))
    monkeypatch.setattr(dw.os, "listdir", lambda _p: ["lo", "eth0"])
    monkeypatch.delenv("DHCP_DISCOVER_WATCH_IFACE", raising=False)
    monkeypatch.delenv("DHCP_FINGERPRINT_IFACE", raising=False)
    shipper = dw.DiscoverWatchShipper(object(), ["tok"])  # type: ignore[arg-type]
    assert shipper._start_sniffer() is True
    assert order == ["layers", "sniffer"]
    assert seen["iface"] == ["eth0"]
    assert seen["filter"] == "udp and dst port 67"
    release.set()


def test_load_layers_registers_ethernet_for_a_fresh_interpreter() -> None:
    # The mechanism, in a clean process: scapy.sendrecv alone leaves no link
    # layer registered; _load_layers() registers Ethernet (type 1) and DHCP.
    import subprocess
    import sys

    code = (
        "from scapy.sendrecv import AsyncSniffer\n"
        "from scapy.config import conf\n"
        "before = 1 in conf.l2types\n"
        "from spatium_dhcp_agent.discover_watch import _load_layers\n"
        "_load_layers()\n"
        "print(before, 1 in conf.l2types)\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout.split()
    assert out == ["False", "True"]


@pytest.mark.parametrize("sport", [68, 67, 40000])
def test_a_relay_may_forward_from_any_source_port(sport: int) -> None:
    """RFC 8357: a relay's source port is not 67/68 (#5707).

    Dissected from the wire bytes, as the sniffer does after ``_load_layers``.
    """
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    dw._load_layers()
    wire = bytes(
        Ether()
        / IP(src="10.0.5.1", dst="10.0.5.2")
        / UDP(sport=sport, dport=67)
        / _pkt(1, "10.0.5.1")
    )
    assert parse_discover(Ether(wire)) == ("52:54:00:ab:cd:ef", "10.0.5.1")


def _wire(sport: int, payload: bytes, *, v6: bool = False) -> bytes:
    from scapy.layers.inet import IP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether

    ip = (
        IPv6(src="fe80::1", dst="ff02::1:2")
        if v6
        else IP(src="10.0.5.1", dst="10.0.5.2")
    )
    return bytes(Ether() / ip / UDP(sport=sport, dport=547 if v6 else 67) / payload)


def test_non_bootp_garbage_to_port_67_is_ignored() -> None:
    from scapy.layers.l2 import Ether

    dw._load_layers()
    for junk in (b"", b"\x00", b"not dhcp at all" * 40, bytes(range(256)) * 2):
        assert parse_discover(Ether(_wire(40000, junk))) is None


def test_dhcpv6_is_not_decoded_as_bootp() -> None:
    from scapy.layers.dhcp import BOOTP
    from scapy.layers.l2 import Ether

    dw._load_layers()
    pkt = Ether(_wire(40000, bytes(_pkt(1, "10.0.5.1")), v6=True))
    assert not pkt.haslayer(BOOTP)
    assert parse_discover(pkt) is None


def test_binding_is_idempotent_and_shared_with_the_fingerprint_sniffer() -> None:
    """The fingerprint sniffer opens via scapy_sniff.load_layers, not discover_watch's.

    The relayed DISCOVER is attributed to ``chaddr``, not the relay's Ethernet source.
    """
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    from spatium_dhcp_agent.dhcp_fingerprint import parse_dhcp_packet
    from spatium_dhcp_agent.scapy_sniff import load_layers

    load_layers()
    load_layers()
    wire = bytes(
        Ether(src="02:00:00:00:00:99")
        / IP(src="10.0.5.1", dst="10.0.5.2")
        / UDP(sport=40000, dport=67)
        / _pkt(1, "10.0.5.1")
    )
    pkt = Ether(wire)
    assert pkt[UDP].payload.name == "BOOTP"
    assert parse_discover(pkt) == ("52:54:00:ab:cd:ef", "10.0.5.1")
    obs = parse_dhcp_packet(pkt)
    # _pkt carries no option 55/60, so the fingerprint parser drops it; what
    # matters is that it is dissected as BOOTP and keyed on chaddr, never on
    # the relay's source MAC.
    assert obs is None or obs.mac_address == "52:54:00:ab:cd:ef"
