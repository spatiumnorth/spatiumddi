"""#6154 -- an interface that goes down and comes back, or appears after the
start, is listened on without a restart."""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest
from structlog.testing import capture_logs

from spatium_dhcp_agent import iface_watch as iw
from spatium_dhcp_agent import scapy_sniff as ss
from spatium_dhcp_agent import sync as sync_mod
from spatium_dhcp_agent.kea_ctrl import KeaCommandUnsupported, send_command

# Taken before the autouse fixture in conftest replaces it.
_open_listen_socket = ss.open_listen_socket


class _Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


# ── the sniffers' socket, on real interfaces ──────────────────────────


def _ip(*args: str) -> None:
    subprocess.run(["ip", *args], check=True, capture_output=True)


def _can_make_links() -> bool:
    if os.geteuid() != 0 or not shutil.which("ip"):
        return False
    try:
        _ip("link", "add", "t6154p", "type", "veth", "peer", "name", "t6154q")
        _ip("link", "del", "t6154p")
    except subprocess.CalledProcessError:
        return False
    return True


def _pair(n: int) -> None:
    _ip("link", "add", f"t6154a{n}", "type", "veth", "peer", "name", f"t6154b{n}")
    _ip("link", "set", f"t6154a{n}", "up")
    _ip("link", "set", f"t6154b{n}", "up")


def _hears(sock: Any, n: int, end: str = "b") -> bool:
    """Send a DISCOVER into the pair and see whether the socket reads it."""
    from scapy.all import BOOTP, DHCP, IP, UDP, Ether

    mac = f"02:00:00:00:61:{n:02x}"
    frame = (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=bytes.fromhex(mac.replace(":", "")))
        / DHCP(options=[("message-type", "discover"), "end"])
    )
    # Not scapy's ``sendp``: it remembers ifindexes across a recreate.
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as out:
        out.bind((f"t6154{end}{n}", 0))
        out.send(bytes(frame))
    while sock.select([sock], 1.0):
        packet = sock.recv()
        if packet is not None and packet.src == mac:
            return True
    return False


@pytest.mark.skipif(not _can_make_links(), reason="needs CAP_NET_ADMIN and ip(8)")
def test_the_socket_keeps_hearing_interfaces_that_bounce_and_appear() -> None:
    ss.load_layers()
    _pair(1)
    sock = _open_listen_socket("any", "udp and dst port 67")
    try:
        assert _hears(sock, 1)
        _ip("link", "set", "t6154a1", "down")
        _ip("link", "set", "t6154a1", "up")
        assert _hears(sock, 1), "down and up"
        _ip("link", "del", "t6154a1")
        _pair(1)
        assert _hears(sock, 1), "removed and recreated"
        _pair(2)
        assert _hears(sock, 2), "appeared after the start"
        sock.follow(ss.interface_names())
        flags = subprocess.run(
            ["ip", "-d", "link", "show", "t6154a2"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "promiscuity 1" in flags
    finally:
        sock.close()
        for n in (1, 2):
            subprocess.run(
                ["ip", "link", "del", f"t6154a{n}"], capture_output=True, check=False
            )


def _queued(sock: Any) -> int:
    """Frames the kernel let through the filter since the last call."""
    return struct.unpack("II", sock.ins.getsockopt(263, 6, 8))[0]


@pytest.mark.skipif(not _can_make_links(), reason="needs CAP_NET_ADMIN and ip(8)")
def test_a_named_interface_is_held_by_the_kernel_filter() -> None:
    """A flood on another interface must not reach this socket's queue, and the
    filter follows the name to a new index."""
    ss.load_layers()
    _pair(1)
    _pair(2)
    sock = _open_listen_socket("t6154a1", "udp and dst port 67")
    try:
        _queued(sock)
        assert not _hears(sock, 2)
        assert _queued(sock) == 0, "another interface's frame was queued"
        assert _hears(sock, 1)
        _ip("link", "del", "t6154a1")
        _pair(1)
        sock.follow(ss.interface_names())
        assert _hears(sock, 1), "removed and recreated"
        _queued(sock)
        assert not _hears(sock, 2)
        assert _queued(sock) == 0
    finally:
        sock.close()
        for n in (1, 2):
            subprocess.run(
                ["ip", "link", "del", f"t6154a{n}"], capture_output=True, check=False
            )


@pytest.mark.skipif(not _can_make_links(), reason="needs CAP_NET_ADMIN and ip(8)")
def test_inbound_only_leaves_out_frames_going_out() -> None:
    ss.load_layers()
    _pair(1)
    both = _open_listen_socket("t6154a1", "udp and dst port 67")
    inbound = _open_listen_socket("t6154a1", "udp and dst port 67", True)
    try:
        # Sent out of a1 itself, as a bridge floods a broadcast.
        assert _hears(both, 1, end="a")
        assert not _hears(inbound, 1, end="a")
        assert _hears(inbound, 1)
    finally:
        both.close()
        inbound.close()
        subprocess.run(
            ["ip", "link", "del", "t6154a1"], capture_output=True, check=False
        )


def test_hears_one_name_or_every_interface_but_loopback() -> None:
    assert ss.hears("any", "eth0") and not ss.hears("any", "lo")
    assert ss.hears("br0", "br0") and not ss.hears("br0", "eth0")


# ── the log ───────────────────────────────────────────────────────────


class _Sock:
    closed = False

    def __init__(self, wanted: str) -> None:
        self.wanted = wanted

    def follow(self, names: dict[str, int]) -> None:
        pass


def _follower(monkeypatch, wanted: str = "any", sockets: int = 2):
    up = {"eth0": True, "eth1": True, "veth12": True}
    monkeypatch.setattr(
        ss, "interface_names", lambda: {n: i for i, n in enumerate(up, 2)}
    )
    monkeypatch.setattr(ss, "interface_is_usable", lambda n: up.get(n, False))
    clock = _Clock()
    follower = ss.InterfaceFollower(clock=clock)
    socks = [_Sock(wanted) for _ in range(sockets)]
    for sock in socks:
        follower._sockets.add(sock)
    return follower, up, clock, socks


def _run(follower, clock, seconds: float) -> None:
    for _ in range(int(seconds / 5)):
        follower.tick()
        clock.now += 5


def test_a_lost_interface_is_logged_once_however_it_flaps(monkeypatch) -> None:
    follower, up, clock, _socks = _follower(monkeypatch)
    with capture_logs() as logs:
        _run(follower, clock, 10)
        for _ in range(6):
            up["eth1"] = up["veth12"] = False
            _run(follower, clock, 10)
            up["eth1"] = up["veth12"] = True
            _run(follower, clock, 10)
        _run(follower, clock, 60)
        up["eth2"] = True
        _run(follower, clock, 10)
    assert [(e["event"], e["iface"]) for e in logs] == [
        ("dhcp_listen_interface_lost", "eth1"),
        ("dhcp_listen_interface_back", "eth1"),
        ("dhcp_listen_interface_added", "eth2"),
    ]


def test_a_named_interface_that_is_not_there_is_logged_once(monkeypatch) -> None:
    follower, _up, clock, _socks = _follower(monkeypatch, wanted="eth9")
    with capture_logs() as logs:
        _run(follower, clock, 120)
    assert [(e["event"], e["iface"]) for e in logs] == [
        ("dhcp_listen_interface_lost", "eth9")
    ]


# ── Kea: interfaces it skipped as down ────────────────────────────────


class _Kea:
    def __init__(self, tmp_path: Path) -> None:
        self.usable: set[tuple[str, int]] = {("eth0", 2)}
        self.skipped: set[str] = set()
        self.added: list[str] = []
        self.asked = 0
        self.takes = True
        self.clock = _Clock()
        config = tmp_path / "kea-dhcp4.conf"
        config.write_text('{"Dhcp4": {"interfaces-config": {"interfaces": ["*"]}}}')
        self.watcher = iw.SkippedSocketWatcher(
            {"dhcp4": (tmp_path / "ctrl", config)},
            self.add,
            usable=lambda _daemon: frozenset(self.usable),
            skipped=self.ask,
            clock=self.clock,
        )

    def ask(self, _socket: Path) -> set[str]:
        self.asked += 1
        return set(self.skipped)

    def add(self, _daemon: str, name: str) -> bool:
        self.added.append(name)
        if self.takes:
            self.skipped.discard(name)
        return self.takes

    def run(self, seconds: float) -> None:
        for _ in range(int(seconds / 5)):
            self.watcher.check()
            self.clock.now += 5


def test_a_skipped_interface_is_added_once_when_it_is_back(tmp_path) -> None:
    kea = _Kea(tmp_path)
    kea.skipped = {"eth1"}
    kea.run(300)
    assert kea.added == [], "never usable"
    kea.usable.add(("eth1", 3))
    kea.run(60)
    assert kea.added == ["eth1"]
    for _ in range(5):
        kea.usable.discard(("eth1", 3))
        kea.run(20)
        kea.usable.add(("eth1", 3))
        kea.run(20)
    assert kea.added == ["eth1"], "a link with a socket may flap"


def test_a_link_flapping_faster_than_the_debounce_is_left_alone(tmp_path) -> None:
    kea = _Kea(tmp_path)
    kea.skipped = {"eth1"}
    for _ in range(20):
        kea.usable.add(("eth1", 3))
        kea.run(5)
        kea.usable.discard(("eth1", 3))
        kea.run(5)
    assert kea.added == []


def test_an_interface_kea_keeps_refusing_is_retried_ever_more_slowly(tmp_path) -> None:
    kea = _Kea(tmp_path)
    kea.takes = False
    kea.skipped = {"eth1"}
    kea.usable.add(("eth1", 3))
    kea.run(3600)
    assert len(kea.added) <= 20


def test_kea_is_not_asked_on_every_poll(tmp_path) -> None:
    kea = _Kea(tmp_path)
    kea.run(600)
    assert kea.asked <= 11


def test_the_idle_v6_server_is_not_asked(tmp_path) -> None:
    config = tmp_path / "kea-dhcp6.conf"
    config.write_text('{"Dhcp6": {"interfaces-config": {"interfaces": []}}}')
    assert iw.serves_interfaces(config) is False


def test_skipped_interfaces_reads_kea_status(monkeypatch) -> None:
    errors = [
        "the interface eth1 is down",
        "the interface eth2 is not running",
        (
            "Failed to open socket on interface eth3, reason: failed to bind"
            " fallback socket to address 192.0.2.1, port 67, reason: Address in"
            " use - is another DHCP server running?"
        ),
        "the interface veth0 has no usable IPv4 addresses configured",
    ]
    monkeypatch.setattr(
        iw,
        "send_command",
        lambda *_a, **_k: {"arguments": {"sockets": {"errors": errors}}},
    )
    assert iw.skipped_interfaces(Path("/x")) == {"eth1", "eth2", "eth3"}


def _loop(agent_cfg) -> Any:
    loop = sync_mod.SyncLoop.__new__(sync_mod.SyncLoop)
    loop.cfg = agent_cfg
    loop._apply_lock = threading.RLock()
    loop._live = object()
    return loop


@pytest.mark.parametrize(
    "listed",
    [["*"], ["eth0", "eth1"], ["eth0/192.0.2.1", "eth1/198.51.100.1"]],
    ids=["wildcard", "names", "addresses"],
)
def test_add_interface_sends_the_daemon_its_own_list(
    monkeypatch, agent_cfg, listed
) -> None:
    """Never the interface's name: under ``"*"`` it would change the running
    config, and beside an ``eth1/address`` entry Kea refuses it."""
    sent: list[tuple[str, Any]] = []

    def send(_socket: Path, command: str, arguments: Any = None, **_k: Any) -> dict:
        sent.append((command, arguments))
        config = {"Dhcp4": {"interfaces-config": {"interfaces": listed}}}
        return {"result": 0, "arguments": config}

    monkeypatch.setattr(sync_mod, "send_command", send)
    loop = _loop(agent_cfg)
    loop._live = None
    assert loop.add_interface("dhcp4", "eth1") is None
    assert sent == []
    loop._live = object()
    assert loop.add_interface("dhcp4", "eth1") is True
    assert sent == [
        ("config-get", None),
        ("interface-add", {"interfaces": listed}),
        ("status-get", None),
    ]


def test_a_kea_without_interface_add_is_asked_once(tmp_path) -> None:
    kea = _Kea(tmp_path)
    kea.skipped = {"eth1", "eth2"}
    kea.usable |= {("eth1", 3), ("eth2", 4)}

    def add(_daemon: str, name: str) -> bool:
        kea.added.append(name)
        raise KeaCommandUnsupported("result=2 'interface-add' command not supported")

    kea.watcher._add = add
    with capture_logs() as logs:
        kea.run(3600)
    assert kea.added == ["eth1"]
    assert [e["event"] for e in logs] == ["kea_interface_add_unsupported"]


def test_kea_answering_not_supported_is_told_apart(tmp_path) -> None:
    path = tmp_path / "ctrl"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        server.listen()

        def answer() -> None:
            conn, _ = server.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(b'{"result": 2, "text": "command not supported."}')

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        with pytest.raises(KeaCommandUnsupported):
            send_command(path, "interface-add", {"interfaces": ["*"]})
        thread.join(5)


def test_a_removed_interface_is_forgotten_after_an_hour(monkeypatch) -> None:
    follower, up, clock, _socks = _follower(monkeypatch)
    _run(follower, clock, 10)
    for n in range(20):
        up[f"br-{n}"] = True
        _run(follower, clock, 10)
        del up[f"br-{n}"]
        _run(follower, clock, 10)
    assert len(follower._known) == 22
    _run(follower, clock, ss.FORGET_AFTER_SECONDS + 10)
    assert follower._known == {"eth0", "eth1"} and not follower._lost


# ── Retries that go on for days, and an add that opens nothing ────────


def test_retries_go_on_after_days_of_refusals(tmp_path) -> None:
    """2 ** 1024 does not fit a float: the count is reached in under four days
    of a socket Kea cannot open (#6274)."""
    kea = _Kea(tmp_path)
    kea.takes = False
    kea.skipped = {"eth1"}
    kea.usable.add(("eth1", 3))
    kea.watcher._waiting[("dhcp4", "eth1")] = (kea.clock.now, 5000)
    kea.clock.now += iw.MAX_RETRY_SECONDS
    kea.watcher.check()
    assert kea.added == ["eth1"]


def test_reload_retries_go_on_after_days_of_refusals(tmp_path) -> None:
    clock = _Clock()
    snaps = [frozenset({("eth0", 2, "192.0.2.1")})]
    reloads: list[str] = []
    watcher = iw.InterfaceAddressWatcher(
        tmp_path / "conf",
        lambda reason: reloads.append(reason) or False,
        snapshot=lambda: snaps[-1],
        clock=clock,
    )
    watcher.check()
    snaps.append(frozenset({("eth0", 2, "192.0.2.2")}))
    watcher.check()
    watcher._failures = 5000
    clock.now += iw.MAX_RETRY_SECONDS
    watcher.check()
    assert len(reloads) == 1


def test_a_waiting_socket_is_not_asked_about_on_every_poll(tmp_path) -> None:
    """Kea logs every command: a socket that never opens must not cost a
    ``status-get`` at each poll."""
    kea = _Kea(tmp_path)
    kea.takes = False
    kea.skipped = {"eth1"}
    kea.usable.add(("eth1", 3))
    kea.run(3600)
    assert kea.asked <= 75


def test_nothing_live_yet_is_not_logged_as_added(tmp_path) -> None:
    kea = _Kea(tmp_path)
    kea.skipped = {"eth1"}
    kea.usable.add(("eth1", 3))
    kea.watcher._add = lambda _daemon, name: kea.added.append(name)
    with capture_logs() as logs:
        kea.run(60)
    assert kea.added, "asked again while nothing is live"
    assert logs == []


def test_an_add_that_opens_nothing_is_not_claimed(
    monkeypatch, tmp_path, agent_cfg
) -> None:
    """Kea answers ``interface-add`` with success when the socket could not be
    opened; only ``status-get`` says so. It is retried until it opens."""
    held, listed = True, True
    sent: list[str] = []
    fault = "Failed to open socket on interface eth1, reason: Address in use"

    def send(_socket: Path, command: str, arguments: Any = None, **_k: Any) -> dict:
        nonlocal listed
        sent.append(command)
        if command == "interface-add":
            listed = held  # Kea's list is what its last open said
        if command == "status-get":
            errors = [fault] if listed else []
            return {"result": 0, "arguments": {"sockets": {"errors": errors}}}
        config = {"Dhcp4": {"interfaces-config": {"interfaces": ["*"]}}}
        return {"result": 0, "arguments": config}

    monkeypatch.setattr(sync_mod, "send_command", send)
    monkeypatch.setattr(iw, "send_command", send)
    config = tmp_path / "kea-dhcp4.conf"
    config.write_text('{"Dhcp4": {"interfaces-config": {"interfaces": ["*"]}}}')
    clock = _Clock()
    watcher = iw.SkippedSocketWatcher(
        {"dhcp4": (tmp_path / "ctrl", config)},
        _loop(agent_cfg).add_interface,
        usable=lambda _daemon: frozenset({("eth1", 3)}),
        clock=clock,
    )

    def run(seconds: float) -> None:
        for _ in range(int(seconds / 5)):
            watcher.check()
            clock.now += 5

    with capture_logs() as logs:
        run(60)
    events = [e["event"] for e in logs]
    assert events and set(events) == {"dhcp_interface_socket_not_added"}
    assert "config-reload" not in sent

    held = False
    with capture_logs() as logs:
        run(600)
    assert [e["event"] for e in logs] == ["dhcp_interface_socket_added"]
    assert sent.count("interface-add") == len(events) + 1
