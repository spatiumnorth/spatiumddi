"""#6514: the seed says on its own Node which members the control plane wants beside it.

A node that Fleet's Replace removed joins again only when it finds its own address
there (``spatium-etcd-evict --member-removed`` on the appliance). So the list must be
the control plane's, and it must be there before the node is removed from the cluster.
"""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from spatium_supervisor import appliance_state as st
from spatium_supervisor import firewall_peer_audit
from spatium_supervisor import heartbeat as hb
from spatium_supervisor import k8s_api

from .test_heartbeat_node_loss_3020 import seed  # noqa: F401  (a fixture)

SEED, M2 = "ddipg-seed", "ddipg-member-2"
MEMBER_1, MEMBER_2 = "192.168.122.163/32", "192.168.122.202/32"

_publish_cluster_peers = k8s_api.publish_cluster_peers  # the seed fixture stubs it


class _Kube:
    """The writes a tick sends, in order. ``status`` answers a PATCH."""

    def __init__(self) -> None:
        self.status = 200
        self.writes: list[tuple] = []

    def __call__(self, method, path, body=None, content_type=None, timeout=None):
        if method == "GET":  # other features' reads
            return 404, b"{}"
        if method == "PATCH":
            assert content_type == "application/merge-patch+json"
            self.writes.append((method, path, json.loads(body)))
            return self.status, b"{}"
        self.writes.append((method, path))
        return 200, b"{}"


def _said(peers: str) -> tuple:
    patch = {"metadata": {"annotations": {"spatium.io/cluster-peers": peers}}}
    return "PATCH", f"/api/v1/nodes/{SEED}", patch


DELETED = ("DELETE", f"/api/v1/nodes/{M2}")


@pytest.fixture
def kube(seed, monkeypatch: pytest.MonkeyPatch) -> _Kube:  # noqa: F811
    api = _Kube()
    monkeypatch.setenv("NODE_NAME", SEED)
    monkeypatch.setattr(k8s_api, "_request", api)
    monkeypatch.setattr(k8s_api, "publish_cluster_peers", _publish_cluster_peers)
    return api


def test_the_list_is_there_before_the_node_is_evicted(seed, kube) -> None:  # noqa: F811
    seed.answer.update(cluster_peer_cidrs=[MEMBER_1], evict_node_names=[M2])
    assert seed.tick() is True
    assert kube.writes == [_said(MEMBER_1), DELETED]


def test_a_promoted_node_is_on_it_with_the_next_answer(seed, kube) -> None:  # noqa: F811
    seed.tick()
    seed.answer.update(cluster_peer_cidrs=[MEMBER_1, MEMBER_2])
    seed.tick()
    # An empty list is said too: a Node without one is a seed that does not say.
    assert kube.writes == [_said(""), _said(f"{MEMBER_1},{MEMBER_2}")]


def test_nobody_is_evicted_while_the_list_can_be_old(
    seed, kube, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    asked: list[list[str]] = []

    def tick(names, wanted=()):
        asked.append(sorted(names))
        return [], {}

    monkeypatch.setattr(hb, "_etcd_evictions", types.SimpleNamespace(tick=tick))
    seed.answer.update(cluster_peer_cidrs=[MEMBER_1], evict_node_names=[M2])
    kube.status = 500
    seed.tick()
    assert (kube.writes, asked) == ([_said(MEMBER_1)], [[]])
    kube.status = 200
    seed.tick()
    assert (kube.writes[1:], asked) == ([_said(MEMBER_1), DELETED], [[], [M2]])
    # The node is off the list by now, so a later failure stops nothing.
    kube.status = 500
    seed.tick()
    assert (kube.writes[3:], asked) == ([_said(MEMBER_1)], [[], [M2], [M2]])


def test_it_is_not_the_list_the_firewall_recovers_from_live_membership(
    seed, kube, monkeypatch: pytest.MonkeyPatch, tmp_path: Path  # noqa: F811
) -> None:
    """In the answer that evicts the last other member the control plane names no peer,
    and the node is still a live one. The firewall keeps its ports open to it (#593)."""
    monkeypatch.setattr(st, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(st, "read_node_ips", lambda: ["192.168.122.51"])
    monkeypatch.setattr(hb, "_run_role_lifecycle", lambda *a, **k: None)
    monkeypatch.setattr(hb, "_NFT_TRIGGER_PATH", tmp_path / "firewall-pending")
    monkeypatch.setattr(hb, "_NFT_APPLIED_HASH_PATH", tmp_path / "firewall-applied-hash")
    monkeypatch.setattr(firewall_peer_audit, "local_node_is_etcd_member", lambda: True)
    monkeypatch.setattr(firewall_peer_audit, "observed_peer_cidrs", lambda ips: [MEMBER_2])
    seed.answer.update(control_plane_size=1, cluster_peer_cidrs=[], evict_node_names=[M2])
    seed.tick()
    assert "192.168.122.202" in (tmp_path / "firewall-pending").read_text()
    assert kube.writes == [_said(""), DELETED]
