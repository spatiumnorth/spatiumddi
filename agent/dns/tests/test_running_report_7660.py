"""The agent says which bundle it RUNS, as soon as an apply is over (#7660).

A record change of a group with views is ``applied`` on the control plane only
from this report, so it must name the bundle loaded (never one only fetched)
and must not wait for the next heartbeat interval.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from spatium_dns_agent import features
from spatium_dns_agent import sync as sync_mod
from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.drivers.base import DriverBase, HeldZone
from spatium_dns_agent.heartbeat import HeartbeatClient
from spatium_dns_agent.sync import SyncLoop


class _Driver(DriverBase):
    def __init__(self, state_dir: Path):
        super().__init__(state_dir)
        self.fail = False
        self.hold: tuple[HeldZone, ...] = ()

    def render(self, bundle: dict[str, Any]) -> None:
        return None

    def validate(self) -> None:
        if self.fail:
            raise RuntimeError("named-checkconf: nope")

    def swap_and_reload(self) -> None:
        self.held_back = self.hold

    def apply_record_op(self, op: dict[str, Any]) -> None:
        return None

    def start_daemon(self) -> None:
        return None

    def daemon_running(self) -> bool:
        return True


class _ControlPlane:
    """Answers the config poll and records heartbeat ``config`` blocks."""

    def __init__(self) -> None:
        self.etag = "v1"
        self.beats: list[dict[str, Any]] = []
        self.beat = threading.Event()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            self.beats.append(json.loads(request.content)["config"])
            self.beat.set()
            return httpx.Response(200, json={})
        if request.url.path.endswith("/config"):
            if request.headers.get("If-None-Match") == self.etag:
                return httpx.Response(304)
            return httpx.Response(
                200,
                json={
                    "etag": self.etag,
                    "structural_etag": "s" + self.etag,
                    "zones": [],
                    "views": [{"name": "default"}],
                },
            )
        return httpx.Response(200, json={})


@pytest.fixture
def cp(monkeypatch: pytest.MonkeyPatch) -> _ControlPlane:
    plane = _ControlPlane()
    real = httpx.Client

    def client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs.pop("verify", None)
        return real(*args, transport=httpx.MockTransport(plane), **kwargs)

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.setattr(sync_mod, "push_rendered_config", lambda *a, **k: None)
    return plane


def _agent(cfg: AgentConfig) -> tuple[SyncLoop, HeartbeatClient, _Driver]:
    driver = _Driver(cfg.state_dir)
    beat = HeartbeatClient(cfg, ["tok"])
    return SyncLoop(cfg, ["tok"], driver, beat), beat, driver


def test_the_agent_says_it_reports() -> None:
    assert "running-config" in features.headers()[features.FEATURES_HEADER].split(",")


def test_a_load_is_reported_without_waiting_for_the_interval(
    agent_cfg: AgentConfig, cp: _ControlPlane
) -> None:
    loop, beat, _ = _agent(agent_cfg)
    thread = threading.Thread(target=beat.run, daemon=True)
    thread.start()
    try:
        assert cp.beat.wait(5)
        assert cp.beats[-1].get("running_etag", "") == ""
        cp.beat.clear()
        started = time.monotonic()
        loop._poll_once()
        assert cp.beat.wait(10), "no report within 10 s of a load (interval is 30 s)"
        assert time.monotonic() - started < 10
        assert cp.beats[-1]["running_etag"] == "v1"
        assert cp.beats[-1]["unserved_zones"] == []
    finally:
        beat.stop()
        thread.join(5)


def test_a_failed_load_reports_the_bundle_still_running(
    agent_cfg: AgentConfig, cp: _ControlPlane
) -> None:
    loop, beat, driver = _agent(agent_cfg)
    loop._poll_once()
    driver.fail = True
    cp.etag = "v2"
    loop._poll_once()
    beat.send_once()
    assert cp.beats[-1]["running_etag"] == "v1"
    assert cp.beats[-1]["failed_etag"] == "v2"


def test_a_first_load_that_fails_runs_nothing(
    agent_cfg: AgentConfig, cp: _ControlPlane
) -> None:
    loop, beat, driver = _agent(agent_cfg)
    driver.fail = True
    loop._poll_once()
    beat.send_once()
    assert cp.beats[-1]["running_etag"] == ""
    assert cp.beats[-1]["failed_etag"] == "v1"


def test_a_held_back_zone_is_named(agent_cfg: AgentConfig, cp: _ControlPlane) -> None:
    loop, beat, driver = _agent(agent_cfg)
    driver.hold = (
        HeldZone("bad.test", "inner", "no NS", True),
        HeldZone("bad.test", "default", "no NS", True),
        HeldZone("signed.test", None, "ttl", True, unsigned=True),
    )
    loop._poll_once()
    beat.send_once()
    assert cp.beats[-1]["running_etag"] == "v1"
    assert cp.beats[-1]["unserved_zones"] == [
        {"zone": "bad.test", "view": "default"},
        {"zone": "bad.test", "view": "inner"},
    ]
