"""#7209 — an HA partner's name that does not resolve must not stop this server.

Kea takes address literals only and refuses the whole configuration, scopes
included, for a URL with a name in it. A partner that is off has no name in
Docker's DNS or behind a headless Service.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from spatium_dhcp_agent import peer_resolve as peer_resolve_mod
from spatium_dhcp_agent import sync as sync_mod
from spatium_dhcp_agent.cache import ensure_layout, save_config
from spatium_dhcp_agent.config import AgentConfig
from spatium_dhcp_agent.config_apply import ApplyStatus
from spatium_dhcp_agent.peer_resolve import PeerResolveWatcher
from spatium_dhcp_agent.render_kea import render
from spatium_dhcp_agent.sync import SyncLoop

ME, PARTNER = "dhcp-kea", "dhcp-kea-2"
OWN = "172.18.0.5"


class _Net:
    """DNS and this host's interfaces, as the agent sees them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.names: dict[str, list[str]] = {}
        self.local = [OWN]
        monkeypatch.setattr("socket.gethostbyname", self._one)
        monkeypatch.setattr("socket.gethostbyname_ex", self._all)
        try:
            from spatium_dhcp_agent import ha_peers
        except ImportError:  # the code from before the fix
            return
        monkeypatch.setattr(ha_peers, "local_addresses", lambda: list(self.local))
        monkeypatch.setattr(ha_peers, "_source_address", lambda _d: self.local[0])

    def _all(self, host: str) -> tuple[str, list[str], list[str]]:
        if not self.names.get(host):
            raise OSError("Name or service not known")
        return host, [], list(self.names[host])

    def _one(self, host: str) -> str:
        return self._all(host)[2][0]


@pytest.fixture
def net(monkeypatch: pytest.MonkeyPatch) -> _Net:
    return _Net(monkeypatch)


def _failover(me: str = f"http://{ME}:8000/", partner: str = f"http://{PARTNER}:8000/"):
    return {
        "mode": "hot-standby",
        "this_server_name": ME,
        "peers": [
            {"name": ME, "url": me, "role": "primary"},
            {"name": PARTNER, "url": partner, "role": "standby"},
        ],
    }


def _bundle() -> dict[str, Any]:
    return {"etag": "e1", "failover": _failover(), "scopes": []}


def _urls(doc: dict[str, Any]) -> dict[str, str]:
    for hook in doc["Dhcp4"]["hooks-libraries"]:
        if hook["library"].endswith("libdhcp_ha.so"):
            peers = hook["parameters"]["high-availability"][0]["peers"]
            return {p["name"]: p["url"] for p in peers}
    raise AssertionError("no HA hook")


def test_partner_without_a_name_gets_an_address_that_never_answers(net: _Net) -> None:
    net.names = {ME: [OWN]}
    assert _urls(render({"failover": _failover()}))[PARTNER] == "http://192.0.2.1:8000/"


@pytest.mark.parametrize("own_answers", [[], ["127.0.1.1"], ["172.18.0.9"]])
def test_own_listener_takes_its_interface_address(
    net: _Net, own_answers: list[str]
) -> None:
    """No name yet, a loopback address, or the address of the pod before."""
    net.names = {ME: own_answers, PARTNER: ["172.18.0.6"]}
    assert _urls(render({"failover": _failover()})) == {
        ME: f"http://{OWN}:8000/",
        PARTNER: "http://172.18.0.6:8000/",
    }


def _loop(agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch) -> SyncLoop:
    class _HB:
        daemon_status: dict[str, Any] = {}
        pending_acks: list[dict[str, Any]] = []
        config_apply = ApplyStatus()

    monkeypatch.setattr(sync_mod, "config_check", lambda daemon, path: None)
    monkeypatch.setattr(sync_mod, "config_reload", lambda s: {"result": 0})
    ensure_layout(agent_cfg.state_dir)
    return SyncLoop(agent_cfg, token_ref=[""], heartbeat=_HB())


def _start(loop: SyncLoop) -> None:
    save_config(loop.cfg.state_dir, _bundle(), "e1")
    assert loop._apply_with_revert(_bundle(), "e1")


def _file_urls(cfg: AgentConfig) -> dict[str, str]:
    return _urls(json.loads(cfg.kea_config_path.read_text()))


def test_the_last_known_address_outlives_an_agent_restart(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, net: _Net
) -> None:
    net.names = {ME: [OWN], PARTNER: ["172.18.0.6"]}
    _start(_loop(agent_cfg, monkeypatch))
    net.names = {ME: [OWN]}
    _start(_loop(agent_cfg, monkeypatch))
    assert _file_urls(agent_cfg)[PARTNER] == "http://172.18.0.6:8000/"


def test_the_last_known_address_is_not_used_once_it_is_our_own(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, net: _Net
) -> None:
    """Docker gave the partner's old address to this container."""
    net.names = {ME: [OWN], PARTNER: ["172.18.0.6"]}
    _start(_loop(agent_cfg, monkeypatch))
    net.names, net.local = {}, ["172.18.0.6"]
    _start(_loop(agent_cfg, monkeypatch))
    assert _file_urls(agent_cfg) == {
        ME: "http://172.18.0.6:8000/",
        PARTNER: "http://192.0.2.1:8000/",
    }


def _watcher(loop: SyncLoop) -> PeerResolveWatcher:
    """Wired as the supervisor wires it."""
    watcher = PeerResolveWatcher(
        config_path=loop.cfg.kea_config_path,
        cache_path=loop.cfg.state_dir / "ha-peers.json",
    )
    watcher.set_apply_fn(
        lambda _b, reload_kea=True: loop.peer_addresses_changed()
    )
    loop.peer_watcher = watcher
    return watcher


def test_a_name_that_resolves_for_the_first_time_is_written(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, net: _Net
) -> None:
    net.names = {ME: [OWN]}
    loop = _loop(agent_cfg, monkeypatch)
    watcher = _watcher(loop)
    _start(loop)
    assert _file_urls(agent_cfg)[PARTNER] == "http://192.0.2.1:8000/"
    net.names[PARTNER] = ["172.18.0.6"]
    watcher._tick_once()
    assert _file_urls(agent_cfg)[PARTNER] == "http://172.18.0.6:8000/"


def test_the_watcher_compares_with_keas_file(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, net: _Net
) -> None:
    """The name came back between the render and the watcher's first look."""
    net.names = {ME: [OWN]}
    loop = _loop(agent_cfg, monkeypatch)
    watcher = _watcher(loop)
    loop.peer_watcher = None
    _start(loop)
    net.names[PARTNER] = ["172.18.0.6"]
    watcher.set_bundle(_bundle())
    watcher._tick_once()
    assert _file_urls(agent_cfg)[PARTNER] == "http://172.18.0.6:8000/"


def test_a_refused_bundle_is_tried_again_when_the_addresses_change(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, net: _Net
) -> None:
    net.names = {ME: [OWN]}
    loop = _loop(agent_cfg, monkeypatch)
    watcher = _watcher(loop)
    _start(loop)
    loop._quarantine.record("e2", "refused")
    assert loop._quarantine.blocks("e2")
    watcher._tick_once()
    assert loop._quarantine.blocks("e2")  # nothing moved: the backoff stands
    net.names[PARTNER] = ["172.18.0.6"]
    watcher._tick_once()
    assert loop._quarantine.retry_due()


def test_a_refused_re_render_is_not_repeated_every_tick(
    tmp_path: Path, net: _Net, monkeypatch: pytest.MonkeyPatch
) -> None:
    net.names = {ME: [OWN]}
    cfg = tmp_path / "kea-dhcp4.conf"
    cfg.write_text(json.dumps(render({"failover": _failover()})))
    calls: list[int] = []

    def refuse(_b: Any, reload_kea: bool = True) -> bool:
        calls.append(1)
        return False

    watcher = PeerResolveWatcher(apply_fn=refuse, config_path=cfg)
    watcher.set_bundle(_bundle())
    net.names[PARTNER] = ["172.18.0.6"]
    watcher._tick_once()
    watcher._tick_once()
    assert calls == [1]
    now = peer_resolve_mod.time.monotonic()
    monkeypatch.setattr(
        peer_resolve_mod.time,
        "monotonic",
        lambda: now + peer_resolve_mod.REFUSED_RETRY_SECONDS + 1,
    )
    watcher._tick_once()
    assert calls == [1, 1]


def _restarted(tmp_path: Path, own_url: str) -> Path:
    """Kea's file as written before a restart that changed this server's address."""
    ensure_layout(tmp_path)
    save_config(tmp_path, {"failover": _failover(me=own_url)}, "e1")
    peers = [
        {"name": ME, "url": "http://172.18.0.2:8000/"},
        {"name": PARTNER, "url": "http://172.18.0.6:8000/"},
    ]
    ha = {"this-server-name": ME, "peers": peers}
    hook = {"library": "libdhcp_ha.so", "parameters": {"high-availability": [ha]}}
    kea = tmp_path / "kea-dhcp4.conf"
    kea.write_text(json.dumps({"Dhcp4": {"hooks-libraries": [hook]}}))
    return kea


def test_the_own_address_in_keas_file_is_mended_before_kea_starts(
    net: _Net, tmp_path: Path
) -> None:
    from spatium_dhcp_agent.ha_peers import mend_own_address

    net.names[ME] = [OWN]
    kea = _restarted(tmp_path, f"http://{ME}:8000/")
    kea.chmod(0o640)
    assert mend_own_address(kea, tmp_path) is True
    assert kea.stat().st_mode & 0o777 == 0o640
    assert _urls(json.loads(kea.read_text())) == {
        ME: f"http://{OWN}:8000/",
        PARTNER: "http://172.18.0.6:8000/",
    }
    assert mend_own_address(kea, tmp_path) is False


def test_a_typed_address_and_an_idle_file_are_left_alone(
    net: _Net, tmp_path: Path
) -> None:
    from spatium_dhcp_agent.ha_peers import mend_own_address

    kea = _restarted(tmp_path, "http://172.18.0.2:8000/")
    before = kea.read_text()
    assert mend_own_address(kea, tmp_path) is False
    assert kea.read_text() == before
    kea.write_text('// idle\n{"Dhcp4": {}}')
    assert mend_own_address(kea, tmp_path) is False
    assert mend_own_address(tmp_path / "absent", tmp_path) is False


def test_the_entrypoint_mends_before_it_starts_kea() -> None:
    text = (Path(__file__).parents[1] / "images/kea/entrypoint.sh").read_text()
    assert 0 < text.find("-m spatium_dhcp_agent.ha_peers") < text.find("supervise_kea &")
