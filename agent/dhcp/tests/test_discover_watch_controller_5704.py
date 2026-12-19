"""The control plane starts and stops the DISCOVER watch (#5704).

Before, only ``DHCP_DISCOVER_WATCH_ENABLED=1`` in the agent's own environment
turned the watch on, and nothing in the product set it. The watch now follows
the bundle's ``discover_watch`` flag, with the variable as an override.
"""

from __future__ import annotations

import threading
from typing import Any

import pytest

from spatium_dhcp_agent import discover_watch as dw
from spatium_dhcp_agent import sync as sync_mod
from spatium_dhcp_agent.cache import ensure_layout, save_config
from spatium_dhcp_agent.config import AgentConfig
from spatium_dhcp_agent.config_apply import ApplyStatus
from spatium_dhcp_agent.heartbeat import HeartbeatClient
from spatium_dhcp_agent.sync import SyncLoop


class _FakeShipper:
    """Stands in for the scapy-backed shipper: no sniffer, no CAP_NET_RAW."""

    fail = False
    started = 0

    def __init__(self, cfg: Any, token_ref: Any, spool: Any = None) -> None:
        self.sniffing = False
        self.sniffer_failed = False
        self._stop = threading.Event()

    def run(self) -> None:
        type(self).started += 1
        if type(self).fail:
            self.sniffer_failed = True
        else:
            self.sniffing = True
        self._stop.wait()
        self.sniffing = False

    def stop(self) -> None:
        self._stop.set()


@pytest.fixture(autouse=True)
def _fake(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(dw.ENV_VAR, raising=False)
    _FakeShipper.fail = False
    _FakeShipper.started = 0
    monkeypatch.setattr(dw, "DiscoverWatchShipper", _FakeShipper)


def _settle(c: dw.DiscoverWatchController) -> None:
    t = c._thread
    if t is not None:
        for _ in range(200):
            if c._shipper is not None and (
                c._shipper.sniffing or c._shipper.sniffer_failed
            ):
                break
            t.join(0.01)


def _ctl(agent_cfg: AgentConfig) -> dw.DiscoverWatchController:
    return dw.DiscoverWatchController(agent_cfg, [""])


def test_bundle_flag_starts_and_stops_the_watch(agent_cfg: AgentConfig) -> None:
    c = _ctl(agent_cfg)
    c.apply(None)
    assert c.state() == "off"
    c.apply(True)
    _settle(c)
    assert c.state() == "running"
    c.apply(True)  # idempotent: no second sniffer
    assert _FakeShipper.started == 1
    c.apply(False)
    assert c.state() == "off"
    assert c._thread is None
    c.apply(True)
    _settle(c)
    assert c.state() == "running"
    c.stop()


@pytest.mark.parametrize(
    ("env", "flag", "expected"),
    [
        ("1", False, "running"),  # forced on
        ("1", None, "running"),
        ("0", True, "off"),  # forced off
        ("", True, "running"),  # empty = unset = follow the bundle
        ("", False, "off"),
        (None, True, "running"),
        (None, None, "off"),  # older control plane, no env: as before
    ],
)
def test_env_override_precedence(
    agent_cfg: AgentConfig,
    monkeypatch: pytest.MonkeyPatch,
    env: str | None,
    flag: bool | None,
    expected: str,
) -> None:
    if env is not None:
        monkeypatch.setenv(dw.ENV_VAR, env)
    c = _ctl(agent_cfg)
    c.apply(flag)
    _settle(c)
    assert c.state() == expected
    c.stop()


def test_a_sniffer_that_cannot_open_is_reported_not_fatal(
    agent_cfg: AgentConfig,
) -> None:
    _FakeShipper.fail = True
    c = _ctl(agent_cfg)
    c.apply(True)
    _settle(c)
    assert c.state() == "failed"
    # The next bundle retries it.
    _FakeShipper.fail = False
    c.apply(True)
    _settle(c)
    assert c.state() == "running"
    c.stop()


def test_bundle_flag_reads_envelope_and_flat_shapes() -> None:
    assert dw.bundle_flag({"bundle": {"discover_watch": True}}) is True
    assert dw.bundle_flag({"bundle": {"discover_watch": False}}) is False
    assert dw.bundle_flag({"discover_watch": True}) is True
    assert dw.bundle_flag({"bundle": {}}) is None  # older control plane
    assert dw.bundle_flag({"bundle": {"discover_watch": "yes"}}) is None


class _FakeHeartbeat:
    def __init__(self) -> None:
        self.daemon_status: dict[str, Any] = {}
        self.pending_acks: list[dict[str, Any]] = []
        self.config_apply = ApplyStatus()


def test_cached_bundle_restores_the_watch_offline(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sync_mod, "config_check", lambda daemon, path: None)
    monkeypatch.setattr(sync_mod, "config_reload", lambda s: {"result": 0})
    ensure_layout(agent_cfg.state_dir)
    save_config(
        agent_cfg.state_dir,
        {"etag": "e1", "bundle": {"discover_watch": True, "scopes": []}},
        "e1",
    )
    c = _ctl(agent_cfg)
    SyncLoop(agent_cfg, [""], _FakeHeartbeat(), on_bundle=c.on_bundle)
    _settle(c)
    assert c.seen_bundle
    assert c.state() == "running"
    c.stop()


def test_heartbeat_reports_the_state_and_drops_it_for_an_old_control_plane(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    hb = HeartbeatClient(agent_cfg, [""])
    hb.discover_watch_state = lambda: "running"
    monkeypatch.setattr(hb, "_kea_version", lambda: None)
    sent: list[dict[str, Any]] = []

    class _Resp:
        def __init__(self, code: int, text: str = "") -> None:
            self.status_code = code
            self.text = text

        def json(self) -> dict[str, Any]:
            return {}

    class _Client:
        def __enter__(self) -> _Client:
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def post(self, url: str, json: dict[str, Any], headers: Any) -> _Resp:
            sent.append(dict(json))
            if "discover_watch" in json:
                return _Resp(422, '{"detail":"discover_watch extra forbidden"}')
            return _Resp(200)

    monkeypatch.setattr(hb, "_client", lambda timeout=15.0: _Client())
    hb.send_once()
    assert sent[0]["discover_watch"] == "running"
    assert "discover_watch" not in sent[1]
    sent.clear()
    hb.send_once()
    assert "discover_watch" not in sent[0]
