"""#6154 -- an interface Kea skipped as down or without carrier gets its
socket once the link is there, without a reload (#6274)."""

from __future__ import annotations

import socket
import threading
from pathlib import Path
from typing import Any

import pytest
from structlog.testing import capture_logs

from spatium_dhcp_agent import iface_watch as iw
from spatium_dhcp_agent import sync as sync_mod
from spatium_dhcp_agent.kea_ctrl import KeaCommandUnsupported, send_command


class _Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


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
