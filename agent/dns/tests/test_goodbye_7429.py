"""#7429: a stopping agent says so, once and briefly.

The control plane lets an appliance's new DNS engine in at once only after the
old engine's agent has said goodbye.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import pytest

from spatium_dns_agent import supervisor
from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.heartbeat import HeartbeatClient
from spatium_dns_agent.instance import AGENT_INSTANCE, AGENT_INSTANCE_HEADER

from .test_supervisor_deferred_start import supervised  # noqa: F401


def _client(
    cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, answer: Any
) -> tuple[HeartbeatClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return answer(request)

    heartbeat = HeartbeatClient(cfg, ["tok"])
    monkeypatch.setattr(
        heartbeat,
        "_client",
        lambda timeout=15.0: httpx.Client(
            base_url="http://cp", transport=httpx.MockTransport(handle)
        ),
    )
    return heartbeat, seen


def test_the_goodbye_names_the_token_and_the_process(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    heartbeat, seen = _client(agent_cfg, monkeypatch, lambda r: httpx.Response(204))

    heartbeat.goodbye()

    (request,) = seen
    assert (request.method, request.url.path) == ("POST", "/api/v1/dns/agents/goodbye")
    assert request.headers["Authorization"] == "Bearer tok"
    assert request.headers[AGENT_INSTANCE_HEADER] == AGENT_INSTANCE


def _unreachable(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("down", request=request)


@pytest.mark.parametrize(
    "answer",
    [lambda r: httpx.Response(404), lambda r: httpx.Response(401), _unreachable],
    ids=["older-control-plane", "stale-token", "unreachable"],
)
def test_a_goodbye_that_fails_changes_nothing(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, answer: Any
) -> None:
    """One request: no retry and, on 401 / 404, no re-registration."""
    heartbeat, seen = _client(agent_cfg, monkeypatch, answer)

    heartbeat.goodbye()

    assert len(seen) == 1


def test_a_requested_stop_says_goodbye(supervised) -> None:  # noqa: F811
    assert supervised.run({2: supervised.sigterm}) == 0

    assert supervised.idles[0].goodbyes == 1


def test_a_daemon_that_died_does_not(supervised) -> None:  # noqa: F811
    drv = supervised.drv

    assert supervised.run({1: drv.launch, 3: drv.die}) == 2

    assert not any(getattr(o, "goodbyes", 0) for o in supervised.idles)


def test_a_control_plane_that_hangs_does_not_hold_the_exit(
    supervised, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setattr(supervisor, "GOODBYE_WAIT_SECONDS", 0.2)
    idle = supervisor.HeartbeatClient  # the fixture's stub factory

    def hanging(*a: Any, **kw: Any) -> Any:
        stub = idle(*a, **kw)
        stub.goodbye = lambda: time.sleep(5)
        return stub

    monkeypatch.setattr(supervisor, "HeartbeatClient", hanging)
    started = time.monotonic()

    assert supervised.run({2: supervised.sigterm}) == 0

    assert time.monotonic() - started < 4
