"""#5366 / #5367 — acks are deduplicated, flushed early, and shrink on a timeout.

The dedupe is driven through ``SyncLoop._return_unapplied_ops`` and the rest
through ``HeartbeatClient.send_once`` / ``run``, names the base release
already has, so on the base each test fails on an assertion, not an import."""

from __future__ import annotations

import dataclasses
import threading
import time
from typing import Any, Self

import httpx

from spatium_dns_agent import heartbeat as hb_mod
from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.heartbeat import MAX_ACKS_PER_HEARTBEAT, HeartbeatClient
from spatium_dns_agent.sync import SyncLoop

MIN_BATCH = getattr(hb_mod, "MIN_ACKS_PER_HEARTBEAT", 250)
FLUSH_AT = getattr(hb_mod, "ACK_FLUSH_THRESHOLD", 1000)


class _Client:
    def __init__(self, sent: list[int], *, timeout: bool) -> None:
        self.sent = sent
        self.timeout = timeout

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def post(self, url: str, json: dict[str, Any], headers: dict[str, str]) -> httpx.Response:
        self.sent.append(len(json.get("ops_ack") or []))
        if self.timeout:
            raise httpx.ReadTimeout("slow", request=httpx.Request("POST", url))
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))


def _queue(hb: HeartbeatClient, ack: dict[str, Any]) -> None:
    """How the sync thread queues an ack, on any release."""
    queue = getattr(hb, "queue_ack", None)
    if callable(queue):
        queue(ack)
    else:
        hb.pending_acks.append(ack)


def _returned(hb: HeartbeatClient, ops: list[dict[str, Any]]) -> None:
    """The sync loop's own path: a page it could not apply is acked back."""
    loop = SyncLoop.__new__(SyncLoop)
    loop.heartbeat = hb
    loop._return_unapplied_ops({"pending_record_ops": ops}, "zone check failed")


def test_a_reshipped_op_is_acked_once(agent_cfg: AgentConfig) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    _returned(hb, [{"op_id": "a", "dispatch": 0}])
    _returned(hb, [{"op_id": "a", "dispatch": 0}])  # the same dispatch again
    _returned(hb, [{"op_id": "a", "dispatch": 1}])  # a later dispatch
    assert [(a["op_id"], a.get("dispatch")) for a in hb.pending_acks] == [("a", 0), ("a", 1)]


def test_a_sent_ack_can_be_queued_again(agent_cfg: AgentConfig, monkeypatch) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    sent: list[int] = []
    monkeypatch.setattr(hb, "_client", lambda timeout=15.0: _Client(sent, timeout=False))
    _returned(hb, [{"op_id": "a", "dispatch": 0}])
    hb.send_once()
    assert hb.pending_acks == []
    _returned(hb, [{"op_id": "a", "dispatch": 0}])
    assert len(hb.pending_acks) == 1


def test_a_backlog_of_acks_sends_the_heartbeat_early(agent_cfg: AgentConfig, monkeypatch) -> None:
    """With the interval at an hour, the run loop sends the next heartbeat
    once a backlog is queued, not an hour later."""
    hb = HeartbeatClient(dataclasses.replace(agent_cfg, heartbeat_interval=3600.0), ["tok"])
    sent: list[int] = []
    monkeypatch.setattr(hb, "_client", lambda timeout=15.0: _Client(sent, timeout=False))
    monkeypatch.setattr(hb_mod, "retry_host_register", lambda *a, **k: None)
    t = threading.Thread(target=hb.run, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 5
        while not sent and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sent == [0], "the first heartbeat goes out at once"
        for i in range(FLUSH_AT):
            _queue(hb, {"op_id": str(i), "result": "ok"})
        deadline = time.monotonic() + 8
        while len(sent) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert sent[1:2] == [FLUSH_AT], "the backlog went out early"
    finally:
        hb.stop()
        t.join(timeout=5)


def test_a_timeout_halves_the_batch_and_a_success_restores_it(
    agent_cfg: AgentConfig, monkeypatch
) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    for i in range(MAX_ACKS_PER_HEARTBEAT):
        _queue(hb, {"op_id": str(i), "result": "ok"})
    sent: list[int] = []
    mode = {"timeout": True}
    timeouts: list[float] = []

    def client(timeout: float = 15.0) -> _Client:
        timeouts.append(timeout)
        return _Client(sent, timeout=mode["timeout"])

    monkeypatch.setattr(hb, "_client", client)
    hb.send_once()
    hb.send_once()
    assert sent == [MAX_ACKS_PER_HEARTBEAT, MAX_ACKS_PER_HEARTBEAT // 2]
    assert len(hb.pending_acks) == MAX_ACKS_PER_HEARTBEAT  # nothing dropped
    assert timeouts[0] > 15.0, "a heartbeat carrying acks waits longer than a bare ping"
    for _ in range(10):
        hb.send_once()
    assert sent[-1] == MIN_BATCH, "halved down to the floor, never below"
    mode["timeout"] = False
    while hb.pending_acks:
        hb.send_once()
    # Back to full batches: a fresh backlog goes out MAX at a time.
    for i in range(MAX_ACKS_PER_HEARTBEAT + 1):
        _queue(hb, {"op_id": f"n{i}", "result": "ok"})
    hb.send_once()
    assert sent[-1] == MAX_ACKS_PER_HEARTBEAT
    assert len(hb.pending_acks) == 1
