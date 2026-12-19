"""Kea re-opens its DHCPv4 sockets when a served interface's address changes (#4428).

Kea binds a socket per interface address at load time and never again, so an
interface added or re-addressed after the last reload stayed deaf (or kept a
socket on its old address) until an unrelated config change reloaded Kea.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from spatium_dhcp_agent import iface_watch
from spatium_dhcp_agent import sync as sync_mod
from spatium_dhcp_agent.cache import ensure_layout, save_config
from spatium_dhcp_agent.config import AgentConfig
from spatium_dhcp_agent.iface_watch import InterfaceAddressWatcher, interface_snapshot
from spatium_dhcp_agent.sync import SyncLoop


class _Host:
    """A scripted interface set and a clock the test advances."""

    def __init__(self) -> None:
        self.snap: Any = frozenset({("eth0", 2, "10.0.0.2")})
        self.now = 0.0
        self.reloads: list[str] = []
        self.answer: bool | None = True

    def watcher(self) -> InterfaceAddressWatcher:
        def reopen(reason: str) -> bool | None:
            self.reloads.append(reason)
            return self.answer

        return InterfaceAddressWatcher(
            Path("/unused"),
            reopen,
            snapshot=lambda: self.snap,
            debounce=10.0,
            clock=lambda: self.now,
        )


def test_an_unchanged_address_set_never_reloads() -> None:
    h = _Host()
    w = h.watcher()
    for t in range(0, 60, 5):
        h.now = t
        assert w.check() is False
    assert h.reloads == []


def test_a_changed_address_reloads_once_after_it_settles() -> None:
    h = _Host()
    w = h.watcher()
    w.check()  # baseline
    h.snap = frozenset({("eth0", 2, "10.0.0.2"), ("eth1", 3, "172.30.50.10")})
    h.now = 5
    assert w.check() is False  # seen, still settling
    h.now = 10
    assert w.check() is False
    h.now = 16
    assert w.check() is True
    assert h.reloads == ["interface_addresses_changed"]
    h.now = 40
    assert w.check() is False  # nothing further to do
    assert h.reloads == ["interface_addresses_changed"]


def test_a_flapping_address_is_debounced_into_the_settled_state() -> None:
    h = _Host()
    w = h.watcher()
    w.check()
    a = frozenset({("eth0", 2, "10.0.0.2"), ("eth1", 3, "172.30.50.10")})
    b = frozenset({("eth0", 2, "10.0.0.2"), ("eth1", 3, "172.30.50.11")})
    for t, s in ((5, a), (9, b), (13, a), (17, b)):
        h.now, h.snap = t, s
        assert w.check() is False  # every flip restarts the window
    h.now = 28
    assert w.check() is True
    assert len(h.reloads) == 1


def test_returning_to_the_original_set_cancels_a_pending_reload() -> None:
    h = _Host()
    w = h.watcher()
    base = h.snap
    w.check()
    h.snap = frozenset({("eth1", 3, "172.30.50.10")})
    h.now = 5
    w.check()
    h.snap = base
    h.now = 30
    assert w.check() is False
    assert h.reloads == []


def test_a_reload_kea_did_not_take_is_retried_after_another_window() -> None:
    h = _Host()
    w = h.watcher()
    w.check()
    h.snap = frozenset({("eth0", 2, "10.0.0.9")})
    h.now = 5
    w.check()
    h.answer = False
    h.now = 16
    assert w.check() is False
    assert len(h.reloads) == 1
    h.now = 20  # inside the new window: no second attempt yet
    assert w.check() is False
    assert len(h.reloads) == 1
    h.answer = True
    h.now = 27
    assert w.check() is True
    assert len(h.reloads) == 2


def test_no_dhcp4_config_means_nothing_to_watch() -> None:
    h = _Host()
    w = h.watcher()
    h.snap = None
    h.now = 100
    assert w.check() is False
    assert h.reloads == []


def _write_kea(path: Path, interfaces: list[str]) -> None:
    path.write_text(json.dumps({"Dhcp4": {"interfaces-config": {"interfaces": interfaces}}}))


def test_the_snapshot_covers_only_the_interfaces_the_config_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        iface_watch.socket,
        "if_nameindex",
        lambda: [(1, "lo"), (2, "eth0"), (3, "eth1")],
    )
    monkeypatch.setattr(iface_watch, "_ipv4_addresses", lambda: {"eth0": ("10.0.0.2",)})
    conf = tmp_path / "kea.conf"
    _write_kea(conf, ["eth1"])
    assert interface_snapshot(conf) == frozenset()
    _write_kea(conf, ["*"])
    assert interface_snapshot(conf) == frozenset({("eth0", 2, "10.0.0.2")})
    # eth1 gaining an address is a different snapshot.
    monkeypatch.setattr(
        iface_watch, "_ipv4_addresses", lambda: {"eth0": ("10.0.0.2",), "eth1": ("10.9.0.1",)}
    )
    assert interface_snapshot(conf) != frozenset({("eth0", 2, "10.0.0.2")})
    assert interface_snapshot(tmp_path / "absent") is None


def _bundle(tag: str) -> dict[str, Any]:
    return {
        "etag": tag,
        "scopes": [
            {
                "subnet_cidr": "192.0.2.0/24",
                "lease_time": 3600,
                "address_family": "ipv4",
                "pools": [],
                "statics": [],
            }
        ],
    }


def test_reopen_sockets_reloads_the_unchanged_document(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    reloads: list[Path] = []
    monkeypatch.setattr(sync_mod, "config_check", lambda daemon, path: None)
    monkeypatch.setattr(sync_mod, "config_reload", lambda s: reloads.append(s) or {"result": 0})
    monkeypatch.setattr(sync_mod, "config_hash_get", lambda s: "same-hash")
    ensure_layout(agent_cfg.state_dir)
    loop = SyncLoop(agent_cfg, token_ref=[""], heartbeat=_Heartbeat())
    assert loop.reopen_sockets("x") is None  # nothing live yet
    bundle = _bundle("A")
    save_config(agent_cfg.state_dir, bundle, "A")
    assert loop._apply_with_revert(bundle, "A")
    loop._current_etag = "A"
    reloads.clear()
    # The document is unchanged, so a plain re-apply would skip the reload.
    assert loop.reopen_sockets("interface_addresses_changed") is True
    assert reloads == [agent_cfg.kea_control_socket]


class _Heartbeat:
    def __init__(self) -> None:
        from spatium_dhcp_agent.config_apply import ApplyStatus

        self.daemon_status: dict[str, Any] = {}
        self.pending_acks: list[dict[str, Any]] = []
        self.config_apply = ApplyStatus()


def test_a_reload_kea_keeps_refusing_is_retried_at_growing_intervals() -> None:
    h = _Host()
    w = h.watcher()
    w.check()
    h.snap = frozenset({("eth0", 2, "10.0.0.9")})
    h.now = 5
    w.check()
    h.answer = False
    h.now = 16
    w.check()  # attempt 1
    h.now = 27
    w.check()  # attempt 2, after one window
    assert len(h.reloads) == 2
    h.now = 40  # 13 s later: the wait is now 20 s
    w.check()
    assert len(h.reloads) == 2
    h.now = 48
    w.check()  # attempt 3
    assert len(h.reloads) == 3


def _served_eth0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(iface_watch.socket, "if_nameindex", lambda: [(2, "eth0")])
    conf = tmp_path / "kea.conf"
    _write_kea(conf, ["eth0"])
    return conf


def test_adding_and_removing_a_secondary_address_reloads_kea(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#5072: a second address on a served NIC, and its removal, each reload Kea once.

    The address read is replaced at the ``getifaddrs`` boundary and the watcher
    runs on the real ``interface_snapshot``, so this fails at an assertion (not
    an import) against a watcher that compares only the primary address.
    """
    conf = _served_eth0(tmp_path, monkeypatch)
    entries = [("eth0", "10.0.0.2")]
    monkeypatch.setattr(iface_watch, "_getifaddrs_ipv4", lambda: list(entries), raising=False)
    now = [0.0]
    reloads: list[str] = []
    w = InterfaceAddressWatcher(
        conf,
        lambda reason: reloads.append(reason) is None,
        debounce=10.0,
        clock=lambda: now[0],
    )
    w.check()  # baseline: one address
    entries.append(("eth0", "10.0.0.3"))
    now[0] = 5
    assert w.check() is False  # settling
    now[0] = 20
    assert w.check() is True
    assert reloads == ["interface_addresses_changed"]
    entries.remove(("eth0", "10.0.0.3"))
    now[0] = 25
    w.check()
    now[0] = 40
    assert w.check() is True
    assert len(reloads) == 2
    now[0] = 100
    assert w.check() is False  # settled: no further reloads
    assert len(reloads) == 2


def test_a_labelled_alias_counts_as_an_address_of_its_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``ip addr add ... label eth0:1`` is reported by getifaddrs as ``eth0:1``;
    Kea serves it on eth0, so the snapshot must too."""
    conf = _served_eth0(tmp_path, monkeypatch)
    monkeypatch.setattr(
        iface_watch,
        "_getifaddrs_ipv4",
        lambda: [("eth0", "10.0.0.2"), ("eth0:1", "10.0.0.3")],
        raising=False,
    )
    assert interface_snapshot(conf) == frozenset({("eth0", 2, "10.0.0.2"), ("eth0", 2, "10.0.0.3")})


def test_the_getifaddrs_binding_reads_the_real_loopback() -> None:
    """The ctypes binding itself, against the running kernel and libc (the
    agent image is musl, CI is glibc)."""
    assert ("lo", "127.0.0.1") in iface_watch._getifaddrs_ipv4()


def _watcher_on(conf: Path, now: list[float], reloads: list[str]) -> InterfaceAddressWatcher:
    return InterfaceAddressWatcher(
        conf,
        lambda reason: reloads.append(reason) is None,
        debounce=10.0,
        clock=lambda: now[0],
    )


def _settle(w: InterfaceAddressWatcher, now: list[float]) -> bool:
    """Poll across the debounce window; True if any poll reloaded Kea."""
    fired = False
    for _ in range(5):
        now[0] += 5
        fired = w.check() or fired
    return fired


def test_an_addressless_veth_coming_and_going_never_reloads_kea(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#5585: with interfaces ["*"] a pod veth (no IPv4) appearing or vanishing
    must not reload Kea (a reload restarts HA on a hot-standby pair)."""
    conf = tmp_path / "kea.conf"
    _write_kea(conf, ["*"])
    ifaces = [(1, "lo"), (2, "eth0")]
    monkeypatch.setattr(iface_watch.socket, "if_nameindex", lambda: list(ifaces))
    monkeypatch.setattr(iface_watch, "_getifaddrs_ipv4", lambda: [("eth0", "10.0.0.2")])
    now = [0.0]
    reloads: list[str] = []
    w = _watcher_on(conf, now, reloads)
    w.check()
    ifaces.append((9, "veth1a2b3c"))
    assert _settle(w, now) is False
    ifaces.remove((9, "veth1a2b3c"))
    assert _settle(w, now) is False
    assert reloads == []


def test_an_interface_outside_the_explicit_list_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "kea.conf"
    _write_kea(conf, ["eth0"])
    ifaces = [(2, "eth0"), (3, "eth1")]
    addrs = [("eth0", "10.0.0.2")]
    monkeypatch.setattr(iface_watch.socket, "if_nameindex", lambda: list(ifaces))
    monkeypatch.setattr(iface_watch, "_getifaddrs_ipv4", lambda: list(addrs))
    now = [0.0]
    reloads: list[str] = []
    w = _watcher_on(conf, now, reloads)
    w.check()
    addrs.append(("eth1", "10.9.0.1"))  # not served
    assert _settle(w, now) is False
    assert reloads == []


def test_a_served_nics_address_change_reloads_kea(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = _served_eth0(tmp_path, monkeypatch)
    addrs = [("eth0", "10.0.0.2")]
    monkeypatch.setattr(iface_watch, "_getifaddrs_ipv4", lambda: list(addrs))
    now = [0.0]
    reloads: list[str] = []
    w = _watcher_on(conf, now, reloads)
    w.check()
    addrs[:] = [("eth0", "10.0.0.9")]
    assert _settle(w, now) is True
    assert len(reloads) == 1


def test_an_interface_recreated_with_the_same_address_reloads_kea(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kea's socket is bound to the old ifindex, so a recreated interface with
    an unchanged name and address still needs a reload."""
    conf = tmp_path / "kea.conf"
    _write_kea(conf, ["eth1"])
    ifaces = [(3, "eth1")]
    monkeypatch.setattr(iface_watch.socket, "if_nameindex", lambda: list(ifaces))
    monkeypatch.setattr(iface_watch, "_getifaddrs_ipv4", lambda: [("eth1", "10.9.0.1")])
    now = [0.0]
    reloads: list[str] = []
    w = _watcher_on(conf, now, reloads)
    w.check()
    ifaces[:] = [(7, "eth1")]
    assert _settle(w, now) is True
    assert len(reloads) == 1


def test_the_change_log_lists_differ_when_a_reload_fires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from structlog.testing import capture_logs

    conf = _served_eth0(tmp_path, monkeypatch)
    addrs = [("eth0", "10.0.0.2")]
    monkeypatch.setattr(iface_watch, "_getifaddrs_ipv4", lambda: list(addrs))
    now = [0.0]
    w = _watcher_on(conf, now, [])
    w.check()
    addrs.append(("eth0", "10.0.0.3"))
    with capture_logs() as logs:
        _settle(w, now)
    ev = next(e for e in logs if e["event"] == "dhcp_interface_addresses_changed")
    assert ev["before"] == ["eth0/10.0.0.2"]
    assert ev["after"] == ["eth0/10.0.0.2", "eth0/10.0.0.3"]
