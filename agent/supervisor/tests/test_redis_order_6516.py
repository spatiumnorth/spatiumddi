"""#6516: two Redis copies on one node, and the second one took the node at a
reboot. The first one's data is there, Redis starts its copies in order, and
neither gets anywhere without a hand. Seen on the backup of a larger control
plane restored onto one node, at the reboot of its next upgrade.

What must hold as well: a Redis that can start by itself is left alone, and a
volume is never touched.
"""

from __future__ import annotations

import json
import pathlib
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

import pytest

from spatium_supervisor import appliance_state, k8s_api, redis_order

NOW = datetime(2026, 12, 25, 18, 0, tzinfo=UTC)
NS = "/api/v1/namespaces/spatium"
REDIS = "spatium-control-spatiumddi-redis"


def _stamp(seconds_ago: float) -> str:
    return (NOW - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pod(ordinal: int, node: str = "", *, waits: float = 300) -> dict:
    name = f"{REDIS}-{ordinal}"
    scheduled = {"type": "PodScheduled", "status": "True" if node else "False"}
    return {
        "metadata": {"name": name, "uid": f"uid-{ordinal}", "resourceVersion": f"70{ordinal}"},
        "spec": {
            "volumes": [
                {"name": "config", "emptyDir": {}},
                {"name": "data", "persistentVolumeClaim": {"claimName": f"data-{name}"}},
            ]
        }
        | ({"nodeName": node} if node else {}),
        "status": {"conditions": [scheduled | {"lastTransitionTime": _stamp(waits)}]},
    }


def _node(name: str, ready: str = "True") -> dict:
    return {
        "metadata": {"name": name, "labels": {"kubernetes.io/hostname": name}},
        "status": {
            "conditions": [
                {"type": "MemoryPressure", "status": "False"},
                {"type": "Ready", "status": ready},
            ]
        },
    }


class World:
    """The part of the kube API the step uses: redis-1 has the only node, which
    holds the volume of redis-0 too."""

    def __init__(self) -> None:
        self.nodes = [_node("seed")]
        self.pods = [_pod(1, "seed"), _pod(0)]
        self.volumes = {f"data-{REDIS}-0": "seed", f"data-{REDIS}-1": "seed"}
        self.reads: list[str] = []
        self.deleted: list[tuple[str, dict]] = []
        self.down = ""

    def request(self, method: str, path: str, *, body: bytes | None = None, **_: Any):
        path = unquote(path)
        if self.down and self.down in path:
            return 503, b"etcdserver: no leader"
        if method == "DELETE":
            self.deleted.append((path, json.loads(body or b"{}")))
            return 200, b"{}"
        assert method == "GET", f"unexpected {method} {path}"
        self.reads.append(path)
        if path == "/api/v1/nodes":
            return 200, json.dumps({"items": self.nodes}).encode()
        if path.startswith(f"{NS}/pods?labelSelector="):
            assert path.endswith(
                "app.kubernetes.io/instance=spatium-control,app.kubernetes.io/component=redis"
            )
            return 200, json.dumps({"items": self.pods}).encode()
        if path.startswith(f"{NS}/persistentvolumeclaims/"):
            claim = path.rpartition("/")[2]
            assert claim, "a claim without a name"
            if claim not in self.volumes:
                return 404, b"{}"
            return 200, json.dumps({"spec": {"volumeName": f"pv-{claim}"}}).encode()
        if path.startswith("/api/v1/persistentvolumes/pv-"):
            host = self.volumes[path.rpartition("/")[2].removeprefix("pv-")]
            term = {
                "matchExpressions": [
                    {"key": "kubernetes.io/hostname", "operator": "In", "values": [host]}
                ]
            }
            affinity = {"required": {"nodeSelectorTerms": [term]}}
            return 200, json.dumps({"spec": {"nodeAffinity": affinity}}).encode()
        raise AssertionError(f"unexpected {method} {path}")


class Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, dict]] = []

    def warning(self, event: str, **fields: Any) -> None:
        self.lines.append((event, fields))


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    world = World()
    monkeypatch.setattr(k8s_api, "_request", world.request)
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(redis_order, "_failure_logged", "")
    return world


def _pass() -> list[tuple[str, dict]]:
    log = Log()
    redis_order.give_waiting_copies_a_node(log, NOW)
    return log.lines


@pytest.mark.parametrize("copies", [2, 3])
def test_the_first_copy_gets_its_node_back(world: World, copies: int) -> None:
    world.pods += [_pod(ordinal) for ordinal in range(2, copies)]
    [(event, fields)] = _pass()
    assert event == "supervisor.redis.first_copy_gets_its_node"
    assert (fields["removed"], fields["waiting"]) == (f"{REDIS}-1", f"{REDIS}-0")
    [(path, options)] = world.deleted
    assert path == f"{NS}/pods/{REDIS}-1"
    # Only the pod that was read.
    assert options["preconditions"] == {"uid": "uid-1", "resourceVersion": "701"}


@pytest.mark.parametrize(
    "change",
    [
        "it runs",
        "just now",
        "a clock that is ahead",
        "it goes",
        "the later one goes",
        "each on its own node",
        "it waits for something else",
        "volume elsewhere",
        "no volume yet",
        "node not ready",
        "no volumes at all",
    ],
)
def test_redis_is_left_alone(world: World, change: str) -> None:
    if change == "it runs":
        world.pods = [_pod(0, "seed"), _pod(1)]
    elif change == "just now":
        world.pods[1] = _pod(0, waits=redis_order.WAITS_S - 1)
    elif change == "a clock that is ahead":
        world.pods[1] = _pod(0, waits=-7200)
    elif change == "it goes":
        world.pods[1]["metadata"]["deletionTimestamp"] = _stamp(5)
    elif change == "the later one goes":
        world.pods[0]["metadata"]["deletionTimestamp"] = _stamp(5)
    elif change == "each on its own node":
        # And the first one's is away: its copy waits for it.
        world.nodes = [_node("seed", "Unknown"), _node("member-1")]
        world.pods[0] = _pod(1, "member-1")
    elif change == "it waits for something else":
        # Memory, say: its own node is there, and the later copy is not on it.
        world.nodes = [_node("seed"), _node("member-1")]
        world.pods[0] = _pod(1, "member-1")
    elif change == "volume elsewhere":
        world.volumes[f"data-{REDIS}-0"] = "member-2"
    elif change == "no volume yet":
        world.volumes = {}
    elif change == "node not ready":
        world.nodes = [_node("seed", "Unknown")]
    else:
        world.pods[1]["spec"]["volumes"] = []
    assert _pass() == []
    assert world.deleted == []


def test_a_redis_that_runs_costs_one_read(world: World) -> None:
    world.pods = [_pod(0, "seed"), _pod(1, "member-1"), _pod(2, "member-2")]
    assert _pass() == []
    assert len(world.reads) == 1


@pytest.mark.parametrize("which", ["kind", "member"])
def test_only_on_a_control_plane_appliance(
    world: World, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    if which == "kind":
        monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "kubernetes")
    else:
        monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: False)
    assert _pass() == []
    assert world.reads == [] and world.deleted == []


@pytest.mark.parametrize("part", ["/pods", "/persistentvolumeclaims/", "/persistentvolumes/"])
def test_a_failed_read_deletes_nothing_and_is_logged_once(world: World, part: str) -> None:
    world.down = part
    assert [event for event, _ in _pass()] == ["supervisor.redis.copy_order_check_failed"]
    assert _pass() == []
    assert world.deleted == []
    world.down = ""
    assert [event for event, _ in _pass()] == ["supervisor.redis.first_copy_gets_its_node"]
    world.down = part
    assert len(_pass()) == 1


_ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_the_main_loop_runs_it_without_a_heartbeat() -> None:
    src = (_ROOT / "agent/supervisor/spatium_supervisor/__main__.py").read_text()
    loop = src[src.index("while not stop:") :]
    assert loop.index("redis_order.give_waiting_copies_a_node(log)") < loop.index("heartbeat_once(")


def test_the_chart_labels_the_pods_so() -> None:
    chart = (_ROOT / "charts/spatiumddi/templates/redis-sentinel.yaml").read_text()
    assert '$cmp := "redis"' in chart
    # And the appliance calls the release so.
    firstboot = "appliance/mkosi.extra/usr/local/bin/spatiumddi-firstboot"
    assert "name: spatium-control\n" in (_ROOT / firstboot).read_text()
