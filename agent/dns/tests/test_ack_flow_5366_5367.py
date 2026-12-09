"""#5366 / #5367 — acks are deduplicated, flushed early, and shrink on a timeout."""

from __future__ import annotations

from typing import Any, Self

import httpx

from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.heartbeat import (
    ACK_FLUSH_THRESHOLD,
    HEARTBEAT_ACK_TIMEOUT,
    MAX_ACKS_PER_HEARTBEAT,
    MIN_ACKS_PER_HEARTBEAT,
    HeartbeatClient,
)


class _Client:
    def __init__(self, sent: list[int], *, timeout: bool) -> None:
        self.sent = sent
        self.timeout = timeout

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def post(self, url: str, json: dict[str, Any], headers: dict[str, str]) -> httpx.Response:
        self.sent.append(len(json["ops_ack"]))
        if self.timeout:
            raise httpx.ReadTimeout("slow", request=httpx.Request("POST", url))
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))


def test_the_same_ack_is_queued_once(agent_cfg: AgentConfig) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    hb.queue_ack({"op_id": "a", "result": "ok", "dispatch": 0})
    hb.queue_ack({"op_id": "a", "result": "ok", "dispatch": 0})
    hb.queue_ack({"op_id": "a", "result": "ok", "dispatch": 1})  # a later dispatch
    assert len(hb.pending_acks) == 2


def test_a_sent_ack_can_be_queued_again(agent_cfg: AgentConfig, monkeypatch) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    sent: list[int] = []
    monkeypatch.setattr(hb, "_client", lambda timeout=15.0: _Client(sent, timeout=False))
    hb.queue_ack({"op_id": "a", "result": "ok"})
    hb.send_once()
    assert hb.pending_acks == []
    hb.queue_ack({"op_id": "a", "result": "ok"})
    assert len(hb.pending_acks) == 1


def test_a_backlog_of_acks_asks_for_an_early_heartbeat(agent_cfg: AgentConfig) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    for i in range(ACK_FLUSH_THRESHOLD - 1):
        hb.queue_ack({"op_id": str(i), "result": "ok"})
    assert not hb._flush.is_set()
    hb.queue_ack({"op_id": "last", "result": "ok"})
    assert hb._flush.is_set()


def test_a_timeout_halves_the_batch_and_a_success_restores_it(
    agent_cfg: AgentConfig, monkeypatch
) -> None:
    hb = HeartbeatClient(agent_cfg, ["tok"])
    for i in range(MAX_ACKS_PER_HEARTBEAT):
        hb.queue_ack({"op_id": str(i), "result": "ok"})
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
    assert timeouts[0] == HEARTBEAT_ACK_TIMEOUT
    for _ in range(10):
        hb.send_once()
    assert min(sent) >= MIN_ACKS_PER_HEARTBEAT
    mode["timeout"] = False
    while hb.pending_acks:
        hb.send_once()
    assert hb._ack_batch == MAX_ACKS_PER_HEARTBEAT
