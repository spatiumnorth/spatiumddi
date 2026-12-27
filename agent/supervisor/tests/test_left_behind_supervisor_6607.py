"""#6607: a member that was off while the others were upgraded came back without a
supervisor, and Fleet could not upgrade it.

``Cluster`` is the supervisors' DaemonSet with its controller as Kubernetes 1.36 runs it
(``pkg/controller/daemon``: a pod that is not available is replaced at once, of the
others as many as the chart's ``maxUnavailable`` leaves, in no order one can count on),
and of each node its kubelet and the images it has. A look every 30 s, only by a
supervisor that runs and whose release has the step, so that the first upgrade into that
release is shown as it is. ``Cluster.request`` refuses every change that the step must
never make.
"""

from __future__ import annotations

import itertools
import json
import pathlib
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

import pytest
import yaml

from spatium_supervisor import appliance_state, k8s_api, left_behind_supervisor

START = datetime(2026, 12, 26, 0, 20, tzinfo=UTC)
SEED, ONE, TWO = "seed", "member-1", "member-2"
OLDER, OLD, NEW = "1.1.0", "1.1.1", "1.1.2"
NAME = "spatium-supervisor"
SELECTOR = f"?labelSelector=app.kubernetes.io/name={NAME}"
STARTS_S = 15
LISTS_S = 40  # a kubelet may be that late with the list of its images


def _ref(release: str) -> str:
    return f"ghcr.io/spatiumnorth/{NAME}:{release}"


def _release(revision: str) -> str:
    """``1.1.2/restarted`` is another revision of the same image."""
    return revision.partition("/")[0]


class Cluster:
    """Three nodes on the old release, each with a supervisor of it."""

    def __init__(self) -> None:
        self.t = 0
        self.made = 0
        self.has = {node: {OLD} for node in (SEED, ONE, TWO)}  # the images on each node
        self.lists: dict[str, set[str]] = {}  # and those it says it has
        self.off: set[str] = set()
        self.revisions = [OLD]  # the DaemonSet's, the newest last
        self.may_miss = 1  # its maxUnavailable
        self.order = [SEED, ONE, TWO]  # in which the controller comes to the nodes
        self.pods: dict[str, dict] = {}
        self.steps_in = {NEW}  # the releases whose supervisor has the step
        self.reads: list[str] = []
        self.writes: list[str] = []
        self.fails = ""
        self.before_write: Callable[[], None] | None = None
        self.log: list[tuple[str, dict]] = []
        for node in self.has:
            self._make(node)
        self.run(60)

    # What happens to it.

    def upgrade(self, node: str, release: str = NEW, *, cut_after: int | None = None) -> None:
        """The images come in while the node still runs its old release. A clean reboot
        ends its pods for good, a power cut leaves them as they are. The seed changes the
        chart a while after its boot."""
        self.has[node] = {release, *sorted(self.has[node])[-1:]}
        if cut_after is None:
            self.run(120)
            self.off.add(node)
            self.pods = {n: p for n, p in self.pods.items() if p["node"] != node}
        else:
            self.run(cut_after)
            self.switch_off(node)
        self.run(90)
        self.switch_on(node)
        self.run(60)
        if node == SEED:
            self.change(release)
        self.run(300)

    def change(self, revision: str) -> None:
        """The DaemonSet's template. One it had before gets the highest number again. The
        chart counts the nodes that are gone or without the image when it is rendered."""
        self.revisions = [r for r in self.revisions if r != revision] + [revision]
        with_it = {n for n, images in self.lists.items() if _release(revision) in images}
        self.may_miss = 1 + len(self.has.keys() - with_it | self.off)

    def switch_off(self, node: str) -> None:
        self.off.add(node)
        for pod in self.of(node):
            pod |= {"runs": False, "begun": None}

    def switch_on(self, node: str) -> None:
        self.off.discard(node)

    def run(self, seconds: int) -> None:
        for _ in range(seconds):
            self.t += 1
            self._kubelets()
            self._controller()
            if self.t % 30 == 0:
                for node in sorted(self.reporting()):
                    if self.of(node)[0]["image"] in self.steps_in:
                        self.look()

    def look(self) -> None:
        left_behind_supervisor.start_left_behind_supervisors(self, self.now())

    # Kubernetes.

    def _make(self, node: str) -> None:
        self.made += 1
        self.pods[f"{NAME}-{self.made}"] = {
            "node": node,
            "revision": self.revisions[-1],
            "image": _release(self.revisions[-1]),
            "version": 1,
            "made": self.t,
            "begun": None,
            "runs": False,
            "going": False,
        }

    def _kubelets(self) -> None:
        if self.t % LISTS_S == 1:
            self.lists |= {n: set(has) for n, has in self.has.items() if n not in self.off}
        for name, pod in list(self.pods.items()):
            if pod["node"] in self.off:
                continue
            if pod["going"]:
                del self.pods[name]
            elif pod["begun"] is not None:
                pod["runs"] = self.t - pod["begun"] >= STARTS_S
            elif pod["image"] in self.has[pod["node"]]:
                pod["begun"] = self.t

    def _controller(self) -> None:
        for node in self.has.keys() - self.off - {pod["node"] for pod in self.pods.values()}:
            self._make(node)
        missing = sum(not (p["runs"] and not p["going"]) for p in self.pods.values())
        for pod in sorted(self.pods.values(), key=lambda p: self.order.index(p["node"])):
            if pod["revision"] != self.revisions[-1] and not pod["going"]:
                if not pod["runs"]:
                    pod["going"] = True
                elif missing < self.may_miss:
                    pod["going"], missing = True, missing + 1

    def of(self, node: str) -> list[dict]:
        return [pod for pod in self.pods.values() if pod["node"] == node]

    def reporting(self) -> dict[str, str]:
        """The release of the supervisor that runs on each node."""
        return {
            pod["node"]: pod["image"]
            for pod in self.pods.values()
            if pod["runs"] and pod["node"] not in self.off
        }

    # The part of the kube API the step uses.

    def now(self) -> datetime:
        return START + timedelta(seconds=self.t)

    def _pod(self, name: str) -> dict:
        pod = self.pods[name]
        waits = "ErrImageNeverPull" if pod["begun"] is None else "ContainerCreating"
        state = {"running": {}} if pod["runs"] else {"waiting": {"reason": waits}}
        began = (START + timedelta(seconds=pod["made"])).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "metadata": {
                "name": name,
                "uid": f"uid-{name}",
                "resourceVersion": str(pod["version"]),
                "labels": {"controller-revision-hash": f"hash-{pod['revision']}"},
            }
            | ({"deletionTimestamp": began} if pod["going"] else {}),
            "spec": {
                "nodeName": pod["node"],
                "containers": [{"name": NAME, "image": _ref(pod["image"])}],
            },
            "status": {
                "startTime": began,
                "containerStatuses": [{"state": state}],
            },
        }

    def _items(self, kind: str) -> list[dict]:
        if kind == "nodes":
            return [
                {
                    "metadata": {"name": node},
                    "status": {
                        "conditions": [
                            {"type": "MemoryPressure", "status": "False"},
                            {"type": "Ready", "status": "Unknown" if node in self.off else "True"},
                        ],
                        "images": [{"names": ["x@sha256:0", _ref(r)]} for r in sorted(images)],
                    },
                }
                for node, images in self.lists.items()
            ]
        if kind == "pods":
            return [self._pod(name) for name in self.pods]
        assert kind == "controllerrevisions"
        return [
            {
                "metadata": {"labels": {"controller-revision-hash": f"hash-{revision}"}},
                "revision": number,
                "data": {
                    "spec": {
                        "template": {
                            "$patch": "replace",
                            "spec": {
                                "containers": [{"name": NAME, "image": _ref(_release(revision))}]
                            },
                        }
                    }
                },
            }
            for number, revision in enumerate(self.revisions, 1)
        ]

    def request(self, method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        path = unquote(path)
        if self.fails and self.fails in f"{method} {path}":
            return 500, b"etcdserver: request timed out"
        if method == "GET":
            kind = path.removesuffix(SELECTOR).rpartition("/")[2]
            assert (kind == "nodes") != path.endswith(SELECTOR)
            self.reads.append(kind)
            return 200, json.dumps({"items": self._items(kind)}).encode()
        if self.before_write:
            first, self.before_write = self.before_write, None
            first()
        assert path.startswith("/api/v1/namespaces/spatium/pods/")
        name, sent = path.rpartition("/")[2], json.loads(kw["body"])
        pod = self.pods.get(name)
        if pod is None:
            return 404, b"{}"
        assert pod["node"] not in self.off, "a change on a node that is away"
        if method == "PATCH":
            assert kw["content_type"] == "application/strategic-merge-patch+json"
            if sent["metadata"] != {"resourceVersion": str(pod["version"])}:
                return 409, b"the object has been modified"
            [container] = sent["spec"]["containers"]
            assert container.keys() == {"name", "image"} and container["name"] == NAME
            assert pod["begun"] is None, "a pod that has an image it can run"
            pod["image"] = container["image"].rpartition(":")[2]
            pod["version"] += 1
        else:
            assert method == "DELETE" and sent["preconditions"] == {"uid": f"uid-{name}"}
            assert "gracePeriodSeconds" not in sent
            wanted = _release(self.revisions[-1])
            assert pod["image"] != wanted, "a pod that is as it should be"
            assert wanted in self.has[pod["node"]], "the next one could not start"
            if not pod["going"]:
                pod |= {"going": True, "runs": False, "version": pod["version"] + 1}
        self.writes.append(f"{method} {pod['node']}")
        return 200, b"{}"

    # The log of the supervisors.

    def info(self, event: str, **fields: Any) -> None:
        self.log.append((event.removeprefix("supervisor.left_behind."), fields))

    warning = info


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch) -> Cluster:
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(left_behind_supervisor, "_failure_logged", "")
    monkeypatch.setattr(left_behind_supervisor, "_told", set())
    made = Cluster()
    monkeypatch.setattr(k8s_api, "_request", made.request)
    assert made.reporting() == dict.fromkeys((SEED, ONE, TWO), OLD)
    return made


def _upgrade_without(cluster: Cluster, node: str) -> None:
    """The node is switched off, the others are upgraded, and it comes back."""
    cluster.switch_off(node)
    cluster.run(300)
    cluster.upgrade(TWO if node == ONE else ONE)
    cluster.upgrade(SEED)
    cluster.switch_on(node)


def test_without_the_step_it_never_gets_one(cluster: Cluster) -> None:
    """The trouble itself, so that the model shows what the appliance showed."""
    cluster.steps_in = set()
    _upgrade_without(cluster, ONE)
    cluster.run(3600)
    assert cluster.reporting() == {SEED: NEW, TWO: NEW}
    [pod] = cluster.of(ONE)
    assert pod["image"] == NEW and not pod["runs"]


@pytest.mark.parametrize("order", itertools.permutations((SEED, ONE, TWO)))
@pytest.mark.parametrize("node", [ONE, TWO])
def test_it_reports_again_and_can_be_upgraded(
    cluster: Cluster, node: str, order: tuple[str, ...]
) -> None:
    cluster.order = list(order)
    _upgrade_without(cluster, node)
    assert cluster.writes == []
    cluster.run(120)
    assert cluster.reporting()[node] == OLD
    [(event, said)] = cluster.log
    assert event == "older_image_set" and said["node"] == node
    assert (said["image"], said["older_image"]) == (_ref(NEW), _ref(OLD))
    cluster.run(3600)
    assert cluster.writes == [f"PATCH {node}"]
    cluster.upgrade(node)
    assert cluster.reporting() == dict.fromkeys((SEED, ONE, TWO), NEW)


def test_a_power_cut_at_any_moment_of_its_upgrade(cluster: Cluster) -> None:
    """The reboot makes no new pod then: the old one is there with its older image."""
    _upgrade_without(cluster, ONE)
    for cut_after in range(130):
        cluster.has[ONE] = {OLD}
        cluster.pods = {n: p for n, p in cluster.pods.items() if p["node"] != ONE}
        cluster.run(120)
        assert cluster.reporting()[ONE] == OLD, cut_after
        cluster.upgrade(ONE, cut_after=cut_after)
        assert cluster.reporting() == dict.fromkeys((SEED, ONE, TWO), NEW), cut_after


def test_not_before_the_node_is_back(cluster: Cluster) -> None:
    cluster.switch_off(ONE)
    cluster.upgrade(TWO)
    cluster.upgrade(SEED)
    cluster.run(3600)
    assert cluster.writes == [] and cluster.log == []


def test_the_image_of_the_release_before_not_of_an_older_one(cluster: Cluster) -> None:
    """Both slots' images are on a node, and the DaemonSet has a history of ten."""
    cluster.revisions = [OLDER, OLD]
    cluster.has[ONE] = {OLDER, OLD}
    _upgrade_without(cluster, ONE)
    cluster.run(120)
    assert cluster.reporting()[ONE] == OLD


def test_a_node_that_missed_two_releases(cluster: Cluster) -> None:
    cluster.steps_in = {NEW, "1.1.3"}
    cluster.switch_off(ONE)
    for release in (NEW, "1.1.3"):
        cluster.upgrade(TWO, release)
        cluster.upgrade(SEED, release)
    cluster.switch_on(ONE)
    cluster.run(120)
    assert cluster.reporting() == {SEED: "1.1.3", ONE: OLD, TWO: "1.1.3"}


@pytest.mark.parametrize("order", itertools.permutations((SEED, ONE, TWO)))
def test_the_seed_upgraded_first(cluster: Cluster, order: tuple[str, ...]) -> None:
    """No member has the new image then. One that Kubernetes comes to first must not
    keep the seed from its new supervisor: there would be nobody to help."""
    cluster.order = list(order)
    cluster.upgrade(SEED)
    cluster.run(300)
    assert cluster.reporting() == {SEED: NEW, ONE: OLD, TWO: OLD}
    assert sorted(cluster.writes) == [f"PATCH {ONE}", f"PATCH {TWO}"]
    for node in (ONE, TWO):
        cluster.upgrade(node)
    assert cluster.reporting() == dict.fromkeys((SEED, ONE, TWO), NEW)


def test_the_seed_goes_back_to_a_release_the_members_do_not_have(cluster: Cluster) -> None:
    cluster.steps_in = {OLD, NEW}
    for node in (ONE, TWO, SEED):
        cluster.upgrade(node)
        cluster.has[node] = {NEW}
    assert cluster.writes == []
    cluster.has[SEED].add(OLD)
    cluster.change(OLD)
    cluster.run(600)
    assert cluster.reporting() == {SEED: OLD, ONE: NEW, TWO: NEW}


def test_a_restart_from_the_console(cluster: Cluster) -> None:
    """The DaemonSet replaces every pod, and the node gets its older image once more."""
    _upgrade_without(cluster, ONE)
    cluster.run(120)
    cluster.change(f"{NEW}/restarted")
    cluster.run(300)
    assert cluster.reporting() == {SEED: NEW, ONE: OLD, TWO: NEW}
    assert cluster.writes == [f"PATCH {ONE}"] * 2


def test_a_healthy_upgrade_is_left_alone(cluster: Cluster) -> None:
    for node in (ONE, TWO, SEED):
        cluster.upgrade(node)
    assert cluster.reporting() == dict.fromkeys((SEED, ONE, TWO), NEW)
    assert cluster.writes == [] and cluster.log == []
    cluster.reads.clear()
    cluster.look()
    assert cluster.reads == ["pods"]


def test_an_image_that_comes_in_late(cluster: Cluster) -> None:
    """The node has its older image too. Whenever the newest one comes in, that one runs
    in the end, and in the first minute nothing is done."""
    for node in (ONE, TWO, SEED):
        cluster.upgrade(node)
    for late in range(130):
        cluster.has[TWO] = {OLD}
        cluster.run(LISTS_S)
        cluster.pods = {n: p for n, p in cluster.pods.items() if p["node"] != TWO}
        cluster.writes.clear()
        cluster.run(late)
        cluster.has[TWO].add(NEW)
        cluster.run(120)
        assert cluster.reporting()[TWO] == NEW, late
        assert cluster.writes in ([], [f"PATCH {TWO}", f"DELETE {TWO}"]), late
        assert late > 60 or not cluster.writes, late
    assert cluster.writes


def test_a_supervisor_that_runs_is_left_alone_whatever_its_node_lists(cluster: Cluster) -> None:
    """On a release before #6745 a node lists 50 images at most."""
    _upgrade_without(cluster, ONE)
    cluster.run(120)
    cluster.steps_in = set()
    cluster.run(LISTS_S)
    cluster.writes.clear()
    cluster.lists[TWO] = {OLD}
    cluster.look()
    assert cluster.writes == [] and cluster.reporting()[TWO] == NEW


def test_an_image_that_somebody_else_has_set_stays(cluster: Cluster) -> None:
    """A registry mirror's name, say, or one set by hand. Deleting that pod would go on
    for ever."""
    for node in (ONE, TWO, SEED):
        cluster.upgrade(node)
    for node in (ONE, TWO):
        cluster.has[node].add("mirrored")
        cluster.of(node)[0]["image"] = "mirrored"
    cluster.run(600)
    assert cluster.writes == [] and cluster.log == []


def test_a_node_without_any_of_the_images(cluster: Cluster) -> None:
    cluster.switch_off(ONE)
    cluster.has[ONE] = set()
    cluster.upgrade(TWO)
    cluster.upgrade(SEED)
    cluster.switch_on(ONE)
    cluster.run(3600)
    assert cluster.writes == []
    [(event, said)] = cluster.log
    assert (event, said["node"], said["image"]) == ("no_image", ONE, _ref(NEW))


def test_two_supervisors_at_once_set_the_image_once(cluster: Cluster) -> None:
    """Both have read the pod before either changes it."""
    _upgrade_without(cluster, ONE)
    cluster.before_write = cluster.look
    cluster.run(120)
    assert cluster.writes == [f"PATCH {ONE}"] and len(cluster.log) == 1
    assert cluster.reporting()[ONE] == OLD


def test_two_supervisors_at_once_delete_the_pod_once(cluster: Cluster) -> None:
    _upgrade_without(cluster, ONE)
    cluster.run(120)
    before = set(cluster.pods)
    cluster.before_write = cluster.look
    cluster.has[ONE].add(NEW)
    cluster.run(60)
    assert cluster.reporting() == dict.fromkeys((SEED, ONE, TWO), NEW)
    assert len(set(cluster.pods) - before) == 1
    assert [event for event, _ in cluster.log[1:]] == ["pod_renewed"] * 2


@pytest.mark.parametrize("now_has_it", [False, True])
def test_a_pod_that_was_replaced_since_it_was_read(cluster: Cluster, now_has_it: bool) -> None:
    """By the DaemonSet's controller, or by hand: the next one is looked at anew."""
    _upgrade_without(cluster, ONE)
    if now_has_it:
        cluster.run(120)
        cluster.has[ONE].add(NEW)
    cluster.log.clear()

    def replace() -> None:
        cluster.pods = {n: p for n, p in cluster.pods.items() if p["node"] != ONE}
        cluster._make(ONE)

    cluster.before_write = replace
    cluster.run(90)
    assert cluster.before_write is None
    assert "check_failed" not in [event for event, _ in cluster.log]
    cluster.run(120)
    assert cluster.reporting()[ONE] == (NEW if now_has_it else OLD)


@pytest.mark.parametrize("which", ["detect_deployment_kind", "is_control_plane_member"])
def test_only_on_a_control_plane_appliance(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    monkeypatch.setattr(appliance_state, which, lambda: "")
    _upgrade_without(cluster, ONE)
    cluster.run(300)
    assert cluster.reads == [] and cluster.writes == []


@pytest.mark.parametrize("part", ["GET .*pods", "nodes", "controllerrevisions", "PATCH"])
def test_a_failure_is_logged_once_and_tried_again(cluster: Cluster, part: str) -> None:
    _upgrade_without(cluster, ONE)
    cluster.fails = part.replace("GET .*pods", "GET /api/v1/namespaces/spatium/pods")
    cluster.run(300)
    assert [event for event, _ in cluster.log] == ["check_failed"]
    assert cluster.writes == [] and ONE not in cluster.reporting()
    cluster.fails = ""
    cluster.run(60)
    assert cluster.reporting()[ONE] == OLD


_ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_the_main_loop_runs_it_whatever_became_of_the_heartbeat() -> None:
    src = (_ROOT / "agent/supervisor/spatium_supervisor/__main__.py").read_text()
    loop = src[src.index("while not stop:") :]
    assert loop.index("heartbeat.crashed") < loop.index("start_left_behind_supervisors(log)")


def test_the_role_may_do_it_and_the_names_are_the_charts() -> None:
    chart = _ROOT / "charts/spatiumddi-appliance/templates"
    plain = re.sub(
        r"\{\{.*?\}\}", "", (chart / "supervisor-rbac.yaml").read_text(), flags=re.DOTALL
    )
    granted: dict[str, set[str]] = {}
    for doc in yaml.safe_load_all(plain):
        if doc and doc["kind"] in ("Role", "ClusterRole"):
            for rule in doc["rules"]:
                for resource in [] if rule.get("resourceNames") else rule["resources"]:
                    granted.setdefault(resource, set()).update(rule["verbs"])
    assert granted["pods"] >= {"list", "patch", "delete"}
    assert "list" in granted["controllerrevisions"] and "list" in granted["nodes"]
    template = (chart / "supervisor.yaml").read_text()
    assert f"kind: DaemonSet\nmetadata:\n  name: {NAME}\n" in template
    pod = template[template.index("  template:") :]
    assert f"        app.kubernetes.io/name: {NAME}\n" in pod[: pod.index("    spec:")]
    assert f"        - name: {NAME}\n          image: " in pod
