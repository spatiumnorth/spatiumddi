"""Kea answers nobody until the agent has applied a configuration (#6308).

The container starts Kea on the image's own config, and the agent applies the
real one moments later. That config used to listen on every interface with no
subnet, so Kea refused a client renewing in between with a DHCPNAK and the
client dropped its address.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from spatium_dhcp_agent import iface_watch
from spatium_dhcp_agent.iface_watch import InterfaceAddressWatcher, interface_snapshot
from spatium_dhcp_agent.intake import kea_intake_config

IMAGE_DIR = Path(__file__).resolve().parents[1] / "images" / "kea"


@pytest.mark.parametrize(
    ("name", "family"), [("kea-dhcp4.conf", "Dhcp4"), ("kea-dhcp6.conf", "Dhcp6")]
)
def test_the_image_config_listens_on_no_interface(name: str, family: str) -> None:
    doc = json.loads((IMAGE_DIR / name).read_text())[family]
    # An empty list, spelled out: the daemon opens no DHCP socket.
    assert doc["interfaces-config"]["interfaces"] == []


def test_the_agent_reads_the_image_config_as_listening_nowhere() -> None:
    """Not as ``*``: that would count every request on the wire as one Kea
    lost from its queue, on a server still waiting for its first config."""
    got = kea_intake_config(IMAGE_DIR / "kea-dhcp4.conf")
    assert got is not None
    assert got.interfaces == ()


def test_the_first_real_config_does_not_reload_kea_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first apply opens Kea's sockets itself. The address watcher must not
    read it as an address change and reload a second time, which would restart
    the HA state machine."""
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    monkeypatch.setattr(iface_watch, "_ipv4_addresses", lambda: {"eth0": ("10.0.0.2",)})
    conf = tmp_path / "kea-dhcp4.conf"
    conf.write_text((IMAGE_DIR / "kea-dhcp4.conf").read_text())
    reloads: list[str] = []
    now = [0.0]

    def reopen(reason: str) -> bool:
        reloads.append(reason)
        return True

    watcher = InterfaceAddressWatcher(conf, reopen, debounce=10.0, clock=lambda: now[0])
    assert interface_snapshot(conf) is None
    watcher.check()
    conf.write_text(json.dumps({"Dhcp4": {"interfaces-config": {"interfaces": ["*"]}}}))
    for t in (5, 10, 20, 40):
        now[0] = t
        watcher.check()
    assert reloads == []


def test_an_address_that_arrives_with_the_first_config_is_not_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It may be newer than Kea's load of that config, and then Kea has no
    socket on it until something reloads. Taking it into the baseline would
    mean nothing ever does."""
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    addresses: dict[str, tuple[str, ...]] = {}
    monkeypatch.setattr(iface_watch, "_ipv4_addresses", lambda: addresses)
    conf = tmp_path / "kea-dhcp4.conf"
    conf.write_text((IMAGE_DIR / "kea-dhcp4.conf").read_text())
    reloads: list[str] = []
    now = [0.0]

    def reopen(reason: str) -> bool:
        reloads.append(reason)
        return True

    watcher = InterfaceAddressWatcher(conf, reopen, debounce=10.0, clock=lambda: now[0])
    watcher.check()
    conf.write_text(json.dumps({"Dhcp4": {"interfaces-config": {"interfaces": ["eth0"]}}}))
    addresses["eth0"] = ("10.0.0.2",)
    for t in (5, 10, 20, 40, 80):
        now[0] = t
        watcher.check()
    assert reloads == ["interface_addresses_changed"]
