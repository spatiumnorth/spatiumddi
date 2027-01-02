"""#7107 — ``required`` asks for no more copies than there are.

The block was rendered from the number of instances the Cluster asks for. After
a restore onto one rebuilt node with ``required`` saved, the promote of a second
node wrote it minutes before that node's copy existed: no commit could end, so
nobody could sign in until the copy streamed. The same went for a second
replica asked for while a copy was away.
"""

from __future__ import annotations

import json

import pytest
import yaml

from spatium_supervisor import k8s_api

from .test_heartbeat_node_loss_3020 import seed  # noqa: F401  (the seed-tick fixture)


class _Values:
    """The spatium-control HelmChartConfig, kept from one heartbeat to the next."""

    def __init__(self, monkeypatch) -> None:
        self.doc = "{}"
        monkeypatch.setattr(k8s_api, "_request", self._request)

    def _request(self, method, path, body=None, content_type=None):
        if "/helmchartconfigs" in path:
            if method != "GET":
                self.doc = json.loads(body)["spec"]["valuesContent"]
            return 200, json.dumps({"spec": {"valuesContent": self.doc}}).encode()
        if "/helmcharts/" in path:
            return 200, json.dumps({"spec": {"valuesContent": "{}"}}).encode()
        return 404, b""

    def heartbeat(
        self,
        instances: int,
        ready: int | None,
        number: int,
        durability="required",
        streaming: int | None = None,
    ):
        """(number, durability) in the values afterwards, None without a block."""
        cfg = {"enabled": True, "method": "any", "number": number, "data_durability": durability}
        _, error = k8s_api.apply_control_plane_overrides(
            instances,
            "",
            cnpg_instances=instances,
            cnpg_ready=ready,
            cnpg_streaming=streaming,
            postgres_synchronous=cfg,
        )
        assert error is None
        block = yaml.safe_load(self.doc)["postgresql"]["cnpg"].get("synchronous") or {}
        return (block["number"], block["dataDurability"]) if block.get("enabled") else None


@pytest.fixture
def values(monkeypatch) -> _Values:
    return _Values(monkeypatch)


def test_a_promote_from_one_node_waits_for_the_copy(values) -> None:
    assert values.heartbeat(1, 1, 1) is None
    assert values.heartbeat(2, 1, 1) is None  # the second instance is asked for
    assert values.heartbeat(2, 1, 1) is None
    assert values.heartbeat(2, 2, 1) == (1, "required")


def test_a_second_replica_is_asked_for_when_it_is_there(values) -> None:
    assert values.heartbeat(3, 1, 2) is None
    assert values.heartbeat(3, 2, 2) == (1, "required")
    assert values.heartbeat(3, 2, 2) == (1, "required")
    assert values.heartbeat(3, 3, 2) == (2, "required")


def test_what_is_in_force_stays_while_a_copy_is_away(values) -> None:
    assert values.heartbeat(3, 3, 2) == (2, "required")
    for ready in (2, 1, 0, None):
        assert values.heartbeat(3, ready, 2) == (2, "required")


def test_a_ready_copy_that_does_not_stream_is_not_asked_for(values) -> None:
    """CloudNativePG counts a copy that stopped as Ready for another 20 seconds, and
    one that runs without replicating for good."""
    assert values.heartbeat(3, 3, 2, streaming=0) is None
    assert values.heartbeat(3, 3, 2, streaming=1) == (1, "required")
    assert values.heartbeat(3, 3, 2, streaming=2) == (2, "required")
    assert values.heartbeat(3, 3, 2, streaming=0) == (2, "required")  # in force, so it stays


def test_a_copy_that_streams_but_is_not_ready_is_not_asked_for(values) -> None:
    assert values.heartbeat(3, 1, 2, streaming=2) is None
    assert values.heartbeat(3, 2, 2, streaming=2) == (1, "required")


def test_a_smaller_number_and_a_shrink_do_not_wait(values) -> None:
    assert values.heartbeat(5, 5, 3) == (3, "required")
    assert values.heartbeat(5, 1, 2) == (2, "required")
    assert values.heartbeat(2, 1, 2) == (1, "required")
    assert values.heartbeat(1, 1, 2) is None


@pytest.mark.parametrize("ready", [None, 0])
def test_a_count_that_is_not_known_is_no_copy(values, ready) -> None:
    assert values.heartbeat(3, ready, 1) is None


def test_preferred_does_not_wait(values) -> None:
    """CloudNativePG asks there for no more copies than are healthy."""
    assert values.heartbeat(2, 1, 1, "preferred", streaming=0) == (1, "preferred")
    assert values.heartbeat(3, 1, 2, "preferred") == (2, "preferred")


def test_from_preferred_to_required(values) -> None:
    assert values.heartbeat(3, 1, 2, "preferred") == (2, "preferred")
    assert values.heartbeat(3, 1, 2) == (2, "preferred")  # stays as it is without a copy
    assert values.heartbeat(3, 2, 2) == (1, "required")
    assert values.heartbeat(3, 3, 2) == (2, "required")


def test_a_block_that_was_switched_off_waits_like_a_new_one(values) -> None:
    assert values.heartbeat(2, 2, 1) == (1, "required")
    assert values.heartbeat(1, 1, 1) is None
    assert values.heartbeat(2, 1, 1) is None
    assert values.heartbeat(2, 2, 1) == (1, "required")


@pytest.mark.parametrize("told", [{}, {"postgres_streaming_replicas": 1}])
def test_the_heartbeat_hands_on_how_many_there_are(seed, monkeypatch, told) -> None:  # noqa: F811
    """A control plane of an earlier release does not say how many stream."""
    got: list = []
    scale = k8s_api.CnpgScale(current=2, ready=1, reported=2)
    monkeypatch.setattr(k8s_api, "patch_cnpg_instances", lambda *a, **k: scale)
    monkeypatch.setattr(
        k8s_api,
        "apply_control_plane_overrides",
        lambda *a, **k: got.append((k["cnpg_ready"], k["cnpg_streaming"])) or (False, None),
    )
    seed.answer.update(control_plane_size=2, **told)
    assert seed.tick() is True
    assert got == [(1, told.get("postgres_streaming_replicas"))]
