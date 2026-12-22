"""#5001 -- the fingerprint / MAC-sighting / RA sniffers must load scapy's
layers before their socket opens, or every frame decodes as ``Raw``."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import types
from typing import Any

import pytest
from structlog.testing import capture_logs

from spatium_dhcp_agent import (
    dhcp_fingerprint,
    discover_watch,
    mac_sighting,
    ra_sniffer,
)
from spatium_dhcp_agent import scapy_sniff as ss


def _interfaces(monkeypatch, *names: str, down: tuple[str, ...] = ()) -> None:
    monkeypatch.setattr(ss.socket, "if_nameindex", lambda: list(enumerate(names, 1)))
    monkeypatch.setattr(ss, "interface_is_up", lambda n: n not in down, raising=False)


def test_any_names_the_interfaces(monkeypatch) -> None:
    _interfaces(monkeypatch, "lo", "eth1", "eth0")
    assert ss.sniff_interfaces("any") == ["eth0", "eth1"]
    assert ss.sniff_interfaces("br0") == "br0"


def test_any_with_no_interfaces_falls_back_to_scapy_default(monkeypatch) -> None:
    _interfaces(monkeypatch, "lo")
    assert ss.sniff_interfaces("any") is None

    def boom() -> list[tuple[int, str]]:
        raise OSError("no netlink")

    monkeypatch.setattr(ss.socket, "if_nameindex", boom)
    assert ss.sniff_interfaces("any") is None


def test_a_file_in_sys_class_net_is_not_an_interface(monkeypatch) -> None:
    """#6146 -- the bonding driver puts the file ``bonding_masters`` in
    ``/sys/class/net``; one unopenable name ends the whole sniffer."""
    real_listdir = os.listdir

    def listdir(path: Any = ".") -> list[str]:
        if str(path) == "/sys/class/net":
            return ["bond0", "bonding_masters", "eth0", "lo"]
        return real_listdir(path)

    monkeypatch.setattr(os, "listdir", listdir)
    _interfaces(monkeypatch, "lo", "eth0", "bond0")
    assert ss.sniff_interfaces("any") == ["bond0", "eth0"]
    assert discover_watch.sniff_interfaces("any") == ["bond0", "eth0"]


def test_a_down_interface_is_not_opened(monkeypatch) -> None:
    """#6146 -- a down interface's socket fails with "Network is down", which
    ends the whole sniffer, the interfaces that are up included."""
    _interfaces(monkeypatch, "lo", "eth0", "eth1", "tunl0", down=("eth1", "tunl0"))
    assert ss.sniff_interfaces("any") == ["eth0"]
    # A name the operator gives is used as given.
    assert ss.sniff_interfaces("eth1") == "eth1"


def test_interface_is_up_asks_the_kernel() -> None:
    assert ss.interface_is_up("lo") is True
    assert ss.interface_is_up("nosuch-if0") is False


def test_load_layers_registers_ethernet_in_a_fresh_interpreter() -> None:
    # The mechanism, in a clean process: scapy.sendrecv alone leaves no link
    # layer registered; load_layers() registers Ethernet (type 1) and DHCP.
    code = (
        "import scapy.sendrecv\n"
        "from scapy.config import conf\n"
        "before = conf.l2types.num2layer.get(1)\n"
        "from spatium_dhcp_agent.scapy_sniff import load_layers\n"
        "load_layers()\n"
        "after = conf.l2types.num2layer.get(1)\n"
        "print(before is None, after is not None)\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout.split()
    assert out == ["True", "True"]


_SNIFFERS = [
    (dhcp_fingerprint.DhcpFingerprintShipper, "dhcp_fingerprint_sniffer"),
    (mac_sighting.MacSightingShipper, "mac_sighting_sniffer"),
    (ra_sniffer.RASnifferShipper, "ra_sniffer"),
]


class _ThreadedSniffer:
    """scapy's ``AsyncSniffer``: ``start()`` always returns, the socket opens in
    its thread, and a failed open only ends that thread."""

    error: Exception | None = None
    dies = threading.Event()

    def __init__(self, **_kw: Any) -> None:
        self.exception: Exception | None = None
        self.thread: threading.Thread | None = None

    def _run(self) -> None:
        type(self).dies.wait(timeout=10.0)
        self.exception = type(self).error

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        pass


def _shipper(monkeypatch, cls, error: Exception | None) -> Any:
    import scapy.sendrecv

    _ThreadedSniffer.error = error
    _ThreadedSniffer.dies = threading.Event()
    monkeypatch.setattr(scapy.sendrecv, "AsyncSniffer", _ThreadedSniffer)
    mod = sys.modules[cls.__module__]
    monkeypatch.setattr(mod, "SNIFFER_SETTLE_SECONDS", 0.3, raising=False)
    cfg = types.SimpleNamespace(control_plane_url="http://cp.invalid")
    return cls(cfg, ["tok"], iface="eth9")  # type: ignore[arg-type]


@pytest.mark.parametrize("cls,prefix", _SNIFFERS)
def test_a_sniffer_that_cannot_open_its_socket_is_not_called_started(
    monkeypatch, cls, prefix
) -> None:
    shipper = _shipper(monkeypatch, cls, ValueError("Interface 'x' not found !"))
    _ThreadedSniffer.dies.set()
    with capture_logs() as logs:
        assert shipper._start_sniffer() is False
    assert f"{prefix}_started" not in [e["event"] for e in logs]
    (entry,) = [e for e in logs if e["event"].endswith("_start_failed")]
    assert "not found" in entry["error"]
    assert entry["missing_capability"] is None


@pytest.mark.parametrize("cls,prefix", _SNIFFERS)
def test_a_sniffer_that_dies_after_it_started_is_reported_once(
    monkeypatch, cls, prefix
) -> None:
    shipper = _shipper(monkeypatch, cls, PermissionError(1, "Operation not permitted"))
    with capture_logs() as logs:
        t = threading.Thread(target=shipper.run, daemon=True)
        t.start()
        for _ in range(100):
            if any(e["event"] == f"{prefix}_started" for e in logs):
                break
            time.sleep(0.05)
        _ThreadedSniffer.dies.set()
        for _ in range(100):
            if any(e["event"].endswith("_died") for e in logs):
                break
            time.sleep(0.05)
        time.sleep(1.2)  # one more turn of the loop
        shipper.stop()
        t.join(timeout=5.0)
    died = [e for e in logs if e["event"].endswith("_died")]
    assert [e["missing_capability"] for e in died] == ["CAP_NET_RAW"]


@pytest.mark.parametrize(
    "cls,env",
    [
        (dhcp_fingerprint.DhcpFingerprintShipper, "DHCP_FINGERPRINT_IFACE"),
        (mac_sighting.MacSightingShipper, "DHCP_MAC_SIGHTING_IFACE"),
        (ra_sniffer.RASnifferShipper, "DHCP_RA_SNIFFER_IFACE"),
    ],
)
def test_each_sniffer_loads_layers_before_opening_its_socket(
    monkeypatch, cls, env
) -> None:
    order: list[str] = []
    seen: dict[str, Any] = {}

    class FakeSniffer:
        def __init__(self, **kw: Any) -> None:
            order.append("sniffer")
            seen.update(kw)

        def start(self) -> None:
            # A real sniffer's thread outlives start() once its socket is open.
            self.thread = threading.Thread(target=release.wait, daemon=True)
            self.thread.start()

    release = threading.Event()
    mod = types.ModuleType("scapy.sendrecv")
    mod.AsyncSniffer = FakeSniffer  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "scapy", types.ModuleType("scapy"))
    monkeypatch.setitem(sys.modules, "scapy.sendrecv", mod)
    mod_under_test = sys.modules[cls.__module__]
    monkeypatch.setattr(mod_under_test, "load_layers", lambda: order.append("layers"))
    monkeypatch.setattr(mod_under_test, "SNIFFER_SETTLE_SECONDS", 0.1, raising=False)
    _interfaces(monkeypatch, "lo", "eth0")
    monkeypatch.delenv(env, raising=False)
    monkeypatch.delenv("DHCP_FINGERPRINT_IFACE", raising=False)
    shipper = cls(object(), ["tok"])  # type: ignore[arg-type]
    assert shipper._start_sniffer() is True
    assert order == ["layers", "sniffer"]
    assert seen["iface"] == ["eth0"]
    release.set()
