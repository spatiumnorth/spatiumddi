"""#6563: with a node lost, a change of the agents' chart reached no live agent.

``Cluster`` is a DaemonSet with its controller as Kubernetes 1.36 runs it
(``pkg/controller/daemon``: ``rollingUpdate``, ``manage`` and the status numbers),
one tick a second, and the supervisor looks every 30 s. What must hold in every
case: two DNS or DHCP servers that work never stop at the same time.
"""

from __future__ import annotations

import json
import pathlib
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

import pytest

from spatium_supervisor import appliance_state, k8s_api, lost_agent_pods

START = datetime(2026, 12, 25, 18, 0, tzinfo=UTC)
MARKED_AFTER_S = 40  # Kubernetes calls a silent node NotReady
STOPS_S = 40  # a DNS agent takes 25 to 60 s
STARTS_S = 15
MIN_READY_S = 15
SEED, ONE, TWO = "seed", "member-1", "member-2"


class Cluster:
    def __init__(self, *nodes: str) -> None:
        self.t = 0
        self.nodes = {name: {"ready": True, "since": -86400, "dark": None} for name in nodes}
        self.without_role: set[str] = set()
        self.template, self.generation = "a", 1
        self.pods: dict[str, dict] = {}
        self.controller = True
        self.broken = ""  # a template whose pods never get ready
        self.made = 0
        self.out: set[str] = set()  # nodes whose working server was stopped, not back yet
        self.removed: list[tuple[int, str]] = []  # by the supervisor
        self.reads: list[str] = []
        self.down = ""
        for name in nodes:
            self._make(name, ready=True)

    # The cluster.

    def _make(self, node: str, ready: bool = False) -> None:
        self.made += 1
        self.pods[f"dns-bind9-{self.made}"] = {
            "node": node,
            "template": self.template,
            "made": self.t,
            "ready": ready,
            "since": -86400 if ready else self.t,
            "deleted": None,
        }

    def change(self, to: str) -> None:
        self.template, self.generation = to, self.generation + 1

    def lose(self, node: str) -> None:
        self.nodes[node]["dark"] = self.t

    def back(self, node: str) -> None:
        self.nodes[node] |= {"dark": None, "ready": True, "since": self.t}
        for name, pod in list(self.pods.items()):
            if pod["node"] == node and pod["deleted"] is not None:
                del self.pods[name]
            elif pod["node"] == node:
                pod |= {"ready": True, "since": self.t}

    def tick(self) -> None:
        self.t += 1
        for name, node in self.nodes.items():
            dark = node["dark"]
            if node["ready"] and dark is not None and self.t - dark >= MARKED_AFTER_S:
                node |= {"ready": False, "since": self.t}
                for pod in self.pods.values():
                    if pod["node"] == name:
                        pod |= {"ready": False, "since": self.t}
        for name, pod in list(self.pods.items()):
            if self.nodes[pod["node"]]["dark"] is not None:
                continue
            if pod["deleted"] is not None:
                if self.t - pod["deleted"] >= STOPS_S:
                    del self.pods[name]
            elif pod["ready"] or pod["template"] == self.broken:
                continue
            elif self.t - pod["made"] >= STARTS_S:
                pod |= {"ready": True, "since": self.t}
                self.out.discard(pod["node"])
        if self.controller:
            self._controller()

    def _to_serve(self) -> set[str]:
        """The nodes that should have a pod. One that is not Ready carries a NoSchedule
        taint, which the pods of a DaemonSet do not tolerate."""
        return {n for n, node in self.nodes.items() if node["ready"]} - self.without_role

    def _controller(self) -> None:
        for node in self._to_serve() - {pod["node"] for pod in self.pods.values()}:
            self._make(node)
        missing, must, may = 0, [], []
        for node in sorted({pod["node"] for pod in self.pods.values()}):
            kept = [
                (name, pod)
                for name, pod in self.pods.items()
                if pod["node"] == node and pod["deleted"] is None
            ]
            if not kept:
                missing += 1
                continue
            name, pod = kept[0]
            if not (pod["ready"] and self.t - pod["since"] >= MIN_READY_S):
                missing += 1
                if pod["template"] != self.template:
                    must.append(name)
            elif pod["template"] != self.template:
                may.append(name)
        for name in must + may[: max(0, 1 - missing)]:
            pod = self.pods[name]
            pod["deleted"] = self.t
            if pod["ready"]:
                self.out.add(pod["node"])

    def new(self) -> set[str]:
        return {
            p["node"] for p in self.pods.values() if p["template"] == self.template and p["ready"]
        }

    # The part of the kube API the step uses.

    def now(self) -> datetime:
        return START + timedelta(seconds=self.t)

    def _node(self, name: str) -> dict:
        node = self.nodes[name]
        stamp = (START + timedelta(seconds=node["since"])).strftime("%Y-%m-%dT%H:%M:%SZ")
        ready = {"type": "Ready", "status": "True" if node["ready"] else "Unknown"}
        return {
            "metadata": {
                "name": name,
                "labels": {"node-role.kubernetes.io/control-plane": "true"},
            },
            "status": {"conditions": [{"type": "Other"}, ready | {"lastTransitionTime": stamp}]},
        }

    def _pod(self, name: str) -> dict:
        pod = self.pods[name]
        meta = {"name": name, "uid": f"uid-{name}", "ownerReferences": [{"uid": "ds"}]}
        meta["resourceVersion"] = f"{pod['since']}-{pod['deleted']}"
        return {"metadata": meta, "spec": {"nodeName": pod["node"]}}

    def _items(self, kind: str) -> list[dict]:
        if kind == "nodes":
            return [self._node(name) for name in self.nodes]
        if kind == "pods":
            other = {"metadata": {"name": "api-0", "uid": "x"}, "spec": {"nodeName": TWO}}
            homeless = {"metadata": {"name": "api-1", "ownerReferences": [{"uid": "y"}]}}
            return [other, homeless | {"spec": {}}] + [self._pod(name) for name in self.pods]
        assert kind == "daemonsets"
        serve = self._to_serve()
        first = {pod["node"]: pod for pod in reversed(self.pods.values())}
        current = [n for n in serve if n in first and first[n]["template"] == self.template]
        status = {"desiredNumberScheduled": len(serve)}
        status |= {"updatedNumberScheduled": len(current)} if current else {}
        meta = {"name": "dns-bind9", "uid": "ds", "generation": self.generation}
        waits = {"observedGeneration": 1, "desiredNumberScheduled": 2}
        return [
            {"metadata": {"name": "node-exporter", "uid": "y", "generation": 1}, "status": waits},
            {
                "metadata": meta,
                "status": status
                | {"observedGeneration": self.generation if self.controller else 0},
            },
        ]

    def request(self, method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        *_, kind, name = f"{unquote(path)}/".rsplit("/", 2) if method == "GET" else path.split("/")
        if self.down == kind:
            return 500, b"etcdserver: request timed out"
        if method == "GET":
            self.reads.append(kind)
            return 200, json.dumps({"items": self._items(kind)}).encode()
        assert method == "DELETE" and kind == "pods"
        asked, meta = json.loads(kw["body"]), self._pod(name)["metadata"]
        assert asked["preconditions"] == {k: meta[k] for k in ("uid", "resourceVersion")}
        assert asked["gracePeriodSeconds"] == 0
        node = self.pods.pop(name)["node"]
        assert not self.nodes[node]["ready"], f"a pod on {node}, which is there"
        self.removed.append((self.t, node))
        return 200, b"{}"


class Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, dict]] = []

    def warning(self, event: str, **fields: Any) -> None:
        self.lines.append((event, fields))


@pytest.fixture
def use(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Make a cluster of these nodes the one the supervisor of member-1 talks to."""
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(lost_agent_pods, "_failure_logged", "")
    monkeypatch.setenv("NODE_NAME", ONE)  # the first Ready one by name

    def made(*nodes: str) -> Cluster:
        cluster = Cluster(*nodes)
        monkeypatch.setattr(k8s_api, "_request", cluster.request)
        return cluster

    return made


@pytest.fixture
def cluster(use: Any) -> Cluster:
    return use(SEED, ONE, TWO)


def _run(cluster: Cluster, seconds: int, *, step: bool = True) -> Log:
    """Let the time pass. At no moment is more than one working server stopped."""
    log = Log()
    for _ in range(seconds):
        cluster.tick()
        if step and cluster.t % 30 == 0:
            lost_agent_pods.remove_lost_agent_pods(log, cluster.now())
        assert len(cluster.out) <= 1, f"at {cluster.t} s: {cluster.out}"
    return log


def test_kubernetes_alone_replaces_no_live_agent(cluster: Cluster) -> None:
    """The trouble itself, so that the model shows what the appliance showed."""
    cluster.lose(TWO)
    _run(cluster, 600, step=False)
    cluster.change("b")
    _run(cluster, 3600, step=False)
    assert cluster.new() == set()


@pytest.mark.parametrize("lost_for", [600, 60, 0])
def test_a_change_reaches_the_live_agents(cluster: Cluster, lost_for: int) -> None:
    cluster.lose(TWO)
    _run(cluster, lost_for)
    cluster.change("b")
    log = _run(cluster, 600)
    assert cluster.new() == {SEED, ONE}
    assert [node for _, node in cluster.removed] == [TWO]
    [(event, said)] = log.lines
    assert event == "supervisor.agents.lost_pod_removed"
    assert (said["agent"], said["node"]) == ("dns-bind9", TWO)
    # The next change needs no help, and the node gets its pod when it is back.
    cluster.change("c")
    _run(cluster, 300)
    assert cluster.new() == {SEED, ONE}
    cluster.back(TWO)
    _run(cluster, 300)
    assert cluster.new() == {SEED, ONE, TWO}
    assert len(cluster.removed) == 1


def test_a_node_lost_after_it_got_the_change(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its pod is a new one then, which Kubernetes never marks for deletion. It
    counts all the same."""
    monkeypatch.setenv("NODE_NAME", TWO)  # the first Ready one without member-1
    cluster.change("b")
    while cluster.new() != {ONE}:
        _run(cluster, 1)
    cluster.lose(ONE)
    _run(cluster, 300)
    assert cluster.new() == {TWO} and cluster.removed == []
    _run(cluster, 200)
    assert cluster.new() == {SEED, TWO}
    assert [node for _, node in cluster.removed] == [ONE]


def test_the_node_may_come_back_at_any_moment(use: Any) -> None:
    for moment in range(300):
        cluster = use(SEED, ONE, TWO)
        cluster.lose(TWO)
        _run(cluster, 400)
        cluster.change("b")
        _run(cluster, moment)
        cluster.back(TWO)
        _run(cluster, 400)
        assert cluster.new() == {SEED, ONE, TWO}, moment


def test_a_healthy_rollout_is_left_alone(cluster: Cluster) -> None:
    cluster.change("b")
    _run(cluster, 600)
    assert cluster.new() == {SEED, ONE, TWO}
    assert set(cluster.reads) == {"nodes"} and cluster.removed == []


def test_a_node_that_reboots_in_the_middle_is_waited_for(cluster: Cluster) -> None:
    cluster.change("b")
    _run(cluster, 5)
    cluster.lose(TWO)
    _run(cluster, 300)
    assert cluster.removed == []
    cluster.back(TWO)
    _run(cluster, 600)
    assert cluster.new() == {SEED, ONE, TWO}
    assert cluster.removed == []


def test_a_lost_node_keeps_its_pod_while_nothing_waits(cluster: Cluster) -> None:
    cluster.lose(TWO)
    _run(cluster, 3600)
    assert cluster.removed == [] and "pods" not in cluster.reads


def test_a_new_pod_that_does_not_come_up_stops_the_rollout(cluster: Cluster) -> None:
    cluster.lose(TWO)
    _run(cluster, 600)
    cluster.broken = "b"
    cluster.change("b")
    _run(cluster, 3600)
    assert len(cluster.out) == 1


def test_a_template_kubernetes_has_not_seen_is_waited_for(cluster: Cluster) -> None:
    cluster.lose(TWO)
    _run(cluster, 600)
    cluster.controller = False
    cluster.change("b")
    _run(cluster, 600)
    assert cluster.removed == []


def test_two_of_five_nodes_lost(use: Any) -> None:
    cluster = use(SEED, ONE, TWO, "member-3", "member-4")
    cluster.lose(TWO)
    cluster.lose("member-4")
    _run(cluster, 600)
    cluster.change("b")
    _run(cluster, 600)
    assert cluster.new() == {SEED, ONE, "member-3"}
    assert {node for _, node in cluster.removed} == {TWO, "member-4"}


def test_the_first_ready_node_acts(cluster: Cluster, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NODE_NAME", SEED)
    cluster.lose(TWO)
    _run(cluster, 600)
    cluster.change("b")
    _run(cluster, 300)
    assert cluster.removed == []
    monkeypatch.setenv("NODE_NAME", ONE)
    _run(cluster, 300)
    assert cluster.new() == {SEED, ONE}


@pytest.mark.parametrize("which", ["detect_deployment_kind", "is_control_plane_member"])
def test_only_on_a_control_plane_appliance(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    monkeypatch.setattr(appliance_state, which, lambda: "")
    cluster.lose(TWO)
    cluster.change("b")
    _run(cluster, 600)
    assert cluster.reads == [] and cluster.removed == []


@pytest.mark.parametrize("kind", ["nodes", "daemonsets", "pods"])
def test_a_failed_read_is_logged_once_and_tried_again(cluster: Cluster, kind: str) -> None:
    cluster.lose(TWO)
    _run(cluster, 600)
    cluster.change("b")
    cluster.down = kind
    log = _run(cluster, 300)
    assert [event for event, _ in log.lines] == ["supervisor.agents.lost_pod_check_failed"]
    assert cluster.removed == []
    cluster.down = ""
    _run(cluster, 300)
    assert cluster.new() == {SEED, ONE}


_ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_the_main_loop_runs_it_whatever_became_of_the_heartbeat() -> None:
    src = (_ROOT / "agent/supervisor/spatium_supervisor/__main__.py").read_text()
    loop = src[src.index("while not stop:") :]
    assert loop.index("heartbeat.crashed") < loop.index("            remove_lost_agent_pods(log)")


def test_the_supervisor_may_do_it_and_knows_the_charts_daemonsets() -> None:
    chart = _ROOT / "charts/spatiumddi-appliance/templates"
    rules = (chart / "supervisor-rbac.yaml").read_text()
    for resource, verb in (("daemonsets", "list"), ("pods", "delete")):
        found = [rule for rule in rules.split("- apiGroups") if f'"{resource}"' in rule]
        assert any(f'"{verb}"' in rule[rule.index("verbs") :] for rule in found), resource
    for name in lost_agent_pods.SUPERVISED_SERVICES:
        assert (
            f"kind: DaemonSet\nmetadata:\n  name: {name}\n" in (chart / f"{name}.yaml").read_text()
        )
