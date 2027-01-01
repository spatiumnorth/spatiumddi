"""#6269: the database of a restored install gets back to the one copy it can run.

A three-node backup restored onto one node by an earlier release leaves the Cluster
asking for two or three instances: one runs, and the next one waits for a node that
does not exist, with its Job, its Pending pod and an unbound claim. CloudNativePG
takes a smaller spec but removes none of that, and the seed puts the scale-down off
while an instance is not ready.

The restore now tells the seed, as a demote's cleanup does. An install whose rows
no longer hold a role (nothing left to tell) is one node whose primary is Ready,
and that is enough by itself. The model of #6609 stands in for the cluster.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

import pytest

from spatium_supervisor import k8s_api
from spatium_supervisor.heartbeat import _DemoteShrink

from .test_postgres_lost_copy_6562 import CLUSTER, NODES, NS, _name
from .test_postgres_second_copy_6609 import (  # noqa: F401
    Cluster,
    world,  # a fixture
)

SEED = NODES[1]
GONE = [NODES[2], NODES[3]]


def _stuck(world: Cluster, monkeypatch: pytest.MonkeyPatch, *, instances: int) -> None:  # noqa: F811
    """One node, the primary on it, and a second copy that no node can take."""
    for copy in (2, 3):
        del world.objects[f"{NS}/persistentvolumeclaims/{_name(copy)}"]
        del world.objects[f"{NS}/pods/{_name(copy)}"]
        del world.objects[f"/api/v1/persistentvolumes/pv-{copy}"]
    for node in GONE:
        del world.objects[f"/api/v1/nodes/{node}"]
    world.holds = {1: 1}
    world.objects[CLUSTER]["spec"]["instances"] = instances
    request = world.request

    def with_the_size_patch(method: str, path: str, *, body: bytes | None = None, **kw: Any):
        if method == "PATCH" and unquote(path) == CLUSTER:
            world.objects[CLUSTER]["spec"].update(json.loads(body or b"{}")["spec"])
            return 200, b"{}"
        return request(method, path, body=body, **kw)

    monkeypatch.setattr(k8s_api, "_request", with_the_size_patch)
    world.operator()
    assert world.jobs().keys() == {2}
    assert [p["status"]["phase"] for p in world._pods()].count("Pending") == 1


def _status(world: Cluster) -> None:  # noqa: F811
    world.objects[CLUSTER]["status"] |= {
        "readyInstances": len(world.running()),
        "instances": len(world.claims()),
    }


def _seed_tick(world: Cluster, **kw: Any) -> k8s_api.CnpgScale:  # noqa: F811
    _status(world)
    return k8s_api.patch_cnpg_instances(kw.pop("size", 1), **kw)


def _settled(world: Cluster) -> bool:  # noqa: F811
    return (
        world.objects[CLUSTER]["spec"]["instances"] == 1
        and list(world.claims()) == [1]
        and not world.jobs()
        and [p["status"]["phase"] for p in world._pods()] == ["Running"]
    )


@pytest.mark.parametrize("instances", [2, 3])
def test_after_the_restore_said_who_is_gone(
    world: Cluster, monkeypatch: pytest.MonkeyPatch, instances: int  # noqa: F811
) -> None:
    _stuck(world, monkeypatch, instances=instances)
    shrink = _DemoteShrink()
    allow = shrink.allow(GONE, 1)  # demote_evict_node_names
    assert _seed_tick(world, shrink_past_unready=allow).scaled
    world.run(180)
    assert _settled(world)


@pytest.mark.parametrize("instances", [2, 3])
def test_with_nobody_left_to_say(
    world: Cluster, monkeypatch: pytest.MonkeyPatch, instances: int  # noqa: F811
) -> None:
    _stuck(world, monkeypatch, instances=instances)
    # The lost-copy pass of 1.1.2 ran first and set the claim aside, as it does.
    world.run(180)
    assert not world.jobs() and len(world.claims()) == 2
    assert _seed_tick(world).scaled
    world.run(180)
    assert _settled(world)


def _a_second_node(world: Cluster) -> None:  # noqa: F811
    """A member that is only rebooting or cut off."""
    world.arrives(GONE[0])
    world._node(GONE[0], "Unknown")


def _primary_not_ready(world: Cluster) -> None:  # noqa: F811
    world.pods()[1]["status"]["conditions"] = [{"type": "Ready", "status": "False"}]


def _switchover(world: Cluster) -> None:  # noqa: F811
    world.objects[CLUSTER]["status"]["targetPrimary"] = _name(2)


def _nodes_unreadable(world: Cluster) -> None:  # noqa: F811
    world.fails = "GET /api/v1/nodes"


def _a_node_joining(world: Cluster) -> None:  # noqa: F811
    """A second node that is up, before the control plane counts it."""
    world.arrives(GONE[0])


def _primary_on_another_node(world: Cluster) -> None:  # noqa: F811
    """The one Node left is not the one the primary's pod names."""
    world.pods()[1]["spec"]["nodeName"] = GONE[0]


def _no_primary_pod(world: Cluster) -> None:  # noqa: F811
    del world.objects[f"{NS}/pods/{_name(1)}"]


@pytest.mark.parametrize(
    "change",
    [
        _a_second_node,
        _a_node_joining,
        _primary_not_ready,
        _primary_on_another_node,
        _no_primary_pod,
        _switchover,
        _nodes_unreadable,
    ],
)
def test_nothing_is_dropped_on_a_doubt(
    world: Cluster, monkeypatch: pytest.MonkeyPatch, change: Any  # noqa: F811
) -> None:
    _stuck(world, monkeypatch, instances=2)
    _status(world)
    change(world)
    status = dict(world.objects[CLUSTER]["status"])
    status["readyInstances"] = 1
    world.objects[CLUSTER]["status"] = status
    scale = k8s_api.patch_cnpg_instances(1)
    assert scale.deferred and world.objects[CLUSTER]["spec"]["instances"] == 2


@pytest.mark.parametrize(
    "kw",
    [{"size": 2}, {"scale_down": False, "hold_reason": "a Replace is in flight"}],
    ids=["more-than-one-wanted", "replace-held"],
)
def test_only_down_to_one_and_never_under_a_hold(
    world: Cluster, monkeypatch: pytest.MonkeyPatch, kw: dict  # noqa: F811
) -> None:
    _stuck(world, monkeypatch, instances=3)
    scale = _seed_tick(world, **kw)
    assert scale.deferred and world.objects[CLUSTER]["spec"]["instances"] == 3


def test_a_required_standby_that_no_node_can_run_is_taken_off(
    world: Cluster, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """CloudNativePG refuses one instance beside ``synchronous.number: 1``."""
    _stuck(world, monkeypatch, instances=2)
    world.objects[CLUSTER]["spec"]["postgresql"] = {
        "synchronous": {"method": "any", "number": 1, "dataDurability": "required"}
    }
    assert _seed_tick(world).scaled
    spec = world.objects[CLUSTER]["spec"]
    assert spec["instances"] == 1 and spec["postgresql"]["synchronous"] is None
