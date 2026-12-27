"""#6562: one member of three is lost, and a live node that reboots never gets its
copy of the database back. After the reboot of the second one there is none left.

The tests run the step against a small model of what surrounds it: the kube API's
objects, and of CloudNativePG 1.30.1 the few rules that make the trouble
(``cluster_controller.go`` and ``cluster_create.go``), so that they show the way out
and not only the requests. ``World.operator`` names each rule.

What must hold as well: no volume is ever given up, the lost copy is not started
while its old pod may still run, and a healthy database is left alone.
"""

from __future__ import annotations

import json
import pathlib
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

import pytest
import yaml

from spatium_supervisor import appliance_state, k8s_api, postgres_lost_copy

DB = "spatium-control-spatiumddi-postgresql"
NS = "/api/v1/namespaces/spatium"
CLUSTER = f"/apis/postgresql.cnpg.io/v1/namespaces/spatium/clusters/{DB}"
JOBS = "/apis/batch/v1/namespaces/spatium/jobs"
START = datetime(2026, 12, 25, 18, 0, tzinfo=UTC)
NODES = {1: "seed", 2: "member-1", 3: "member-2"}
STATUS, SET_ASIDE = "cnpg.io/pvcStatus", "spatiumddi.org/set-aside"


def _name(copy: int) -> str:
    return f"{DB}-{copy}"


class World:
    """Three nodes with a copy each, copy 1 the primary unless said otherwise."""

    def __init__(self, primary: int = 1) -> None:
        self.now = START
        self.version = 100
        self.fails = ""
        self.others = False  # another step of the supervisor deletes, by its own rules
        self.reads: list[str] = []
        self.writes: list[str] = []
        self.objects: dict[str, dict] = {}
        for name in NODES.values():
            self._put(f"/api/v1/nodes/{name}", labels={"kubernetes.io/hostname": name})
            self._node(name, "True")
        self._put(
            CLUSTER,
            spec={"instances": 3},
            status={"currentPrimary": _name(primary), "targetPrimary": _name(primary)},
        )
        for copy, node in NODES.items():
            self._claim(copy, node, "ready")
            self._pod(copy)

    # The kube API.

    def _put(self, path: str, *, labels: dict | None = None, **obj: Any) -> dict:
        self.version += 1
        meta = {"name": path.rpartition("/")[2], "uid": f"uid-{self.version}"}
        meta |= {"resourceVersion": str(self.version), "labels": labels or {}}
        self.objects[path] = {"metadata": meta} | obj
        return self.objects[path]

    def _changed(self, obj: dict) -> None:
        self.version += 1
        obj["metadata"]["resourceVersion"] = str(self.version)

    def _stamp(self) -> str:
        return self.now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def request(self, method: str, path: str, *, body: bytes | None = None, **_: Any):
        path = unquote(path)
        if self.fails and self.fails in f"{method} {path}":
            return (409 if method == "PATCH" else 503), b"etcdserver: no leader"
        if method == "GET":
            self.reads.append(path)
            base, _, selector = path.partition("?labelSelector=")
            if selector:
                assert selector == f"cnpg.io/cluster={DB}"
            if base in self.objects:
                return 200, json.dumps(self.objects[base]).encode()
            if base.rpartition("/")[2] not in ("nodes", "pods", "jobs", "persistentvolumeclaims"):
                return 404, b"{}"
            items = [o for p, o in self.objects.items() if p.rpartition("/")[0] == base]
            return 200, json.dumps({"items": items}).encode()
        sent, obj = json.loads(body or b"{}"), self.objects.get(path)
        if obj is None:
            return 404, b"{}"
        meta = obj["metadata"]
        if method == "PATCH":
            change = sent["metadata"]
            if change.pop("resourceVersion") != meta["resourceVersion"]:
                return 409, b"the object has been modified"
            for key, value in change.items():
                if key == "annotations":
                    merged = (meta.get(key) or {}) | value
                    meta[key] = {k: v for k, v in merged.items() if v is not None}
                else:
                    assert value is None, f"unexpected change of {key}"
                    meta.pop(key, None)
            self._changed(obj)
        else:
            assert method == "DELETE"
            assert self.others or sent["preconditions"]["uid"] == meta["uid"]
            assert "gracePeriodSeconds" not in sent, "nothing is removed by force"
            # A Job's pod on the lost node never goes: a Job that waits for it stays.
            background = sent.get("propagationPolicy") == "Background"
            assert self.others or "/jobs/" not in path or background
            del self.objects[path]
        self.writes.append(f"{method} {path.rpartition('/')[2].removeprefix(DB + '-')}")
        return 200, b"{}"

    # What stands on the nodes.

    def _node(self, name: str, ready: str) -> None:
        cond = {"type": "Ready", "status": ready, "lastTransitionTime": self._stamp()}
        self.objects[f"/api/v1/nodes/{name}"]["status"] = {
            "conditions": [{"type": "MemoryPressure", "status": "False"}, cond]
        }

    def _is_ready(self, name: str) -> bool:
        return self.objects[f"/api/v1/nodes/{name}"]["status"]["conditions"][1]["status"] == "True"

    def _claim(self, copy: int, node: str, status: str) -> dict:
        labels = {"cnpg.io/cluster": DB, "cnpg.io/instanceName": _name(copy)}
        spec = {"volumeName": f"pv-{copy}"} if node else {}
        path = f"{NS}/persistentvolumeclaims/{_name(copy)}"
        claim = self._put(path, labels=labels, spec=spec)
        claim["metadata"]["annotations"] = {STATUS: status}
        if node:
            self._volume(copy, node)
        return claim

    def _volume(self, copy: int, node: str) -> None:
        host = {"key": "kubernetes.io/hostname", "operator": "In", "values": [node]}
        terms = {"nodeSelectorTerms": [{"matchExpressions": [host]}]}
        self._put(
            f"/api/v1/persistentvolumes/pv-{copy}", spec={"nodeAffinity": {"required": terms}}
        )

    def _pod(self, copy: int) -> None:
        """The scheduler: on the node of its volume, if that is Ready and has no
        other copy; else the pod waits."""
        node = self.volume_on(copy)
        placed = self._is_ready(node) and node not in self.running().values()
        ready = {"type": "Ready", "status": str(placed)}
        pod = self._put(
            f"{NS}/pods/{_name(copy)}",
            labels={"cnpg.io/cluster": DB, "cnpg.io/instanceName": _name(copy)},
            spec={"nodeName": node} if placed else {},
            status={"phase": "Running" if placed else "Pending", "conditions": [ready]},
        )
        pod["metadata"]["ownerReferences"] = [{"kind": "Cluster", "name": DB, "controller": True}]

    def volume_on(self, copy: int) -> str:
        pv = self.objects[f"/api/v1/persistentvolumes/pv-{copy}"]
        [term] = pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]
        return term["matchExpressions"][0]["values"][0]

    def claims(self) -> dict[int, dict]:
        base = f"{NS}/persistentvolumeclaims/{DB}-"
        found = {p.removeprefix(base): o for p, o in self.objects.items() if p.startswith(base)}
        return {int(copy): found[copy] for copy in sorted(found)}

    def pods(self) -> dict[int, dict]:
        base = f"{NS}/pods/{DB}-"
        found = {p.removeprefix(base): o for p, o in self.objects.items() if p.startswith(base)}
        return {int(copy): pod for copy, pod in found.items() if copy.isdigit()}

    def running(self) -> dict[int, str]:
        """``{copy: node}`` for every pod that runs on a node that is there."""
        return {
            copy: pod["spec"]["nodeName"]
            for copy, pod in sorted(self.pods().items())
            if pod["status"]["phase"] == "Running" and self._is_ready(pod["spec"]["nodeName"])
        }

    def notes(self, copy: int) -> dict:
        return self.claims()[copy]["metadata"]["annotations"]

    def jobs(self) -> dict[int, dict]:
        found = [(p, o) for p, o in self.objects.items() if p.startswith(f"{JOBS}/")]
        return {int(p.removesuffix("-join").rpartition("-")[2]): job for p, job in found}

    def job(self, copy: int, *, finished: bool) -> None:
        labels = {"cnpg.io/cluster": DB, "cnpg.io/instanceName": _name(copy)}
        done = {"succeeded": 1} if finished else {"active": 1}
        path = f"{JOBS}/{_name(copy)}-join"
        self._put(path, labels=labels | {"cnpg.io/jobRole": "join"}, status=done)

    def made(self, copy: int, node: str) -> None:
        """Its Job has run, there."""
        self._claim(copy, node, "initializing")
        self.job(copy, finished=True)
        self.operator()

    # What happens to them.

    def later(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)

    def lose(self, node: str) -> None:
        self.later(60)
        self._node(node, "Unknown")
        for copy, pod in self.pods().items():
            if pod["spec"].get("nodeName") == node:
                self.mark(copy)

    def mark(self, copy: int) -> None:
        pod = self.pods()[copy]
        pod["metadata"]["deletionTimestamp"] = self._stamp()
        self._changed(pod)

    def reboot(self, node: str, *, leaves: str = "Succeeded") -> None:
        self.later(75)
        self._node(node, "True")
        for pod in self.pods().values():
            if pod["spec"].get("nodeName") == node:
                pod["status"] = {"phase": leaves}
                self._changed(pod)

    def back(self, node: str, *, old_pod_ends: bool = True) -> None:
        self._node(node, "True")
        if old_pod_ends:
            for copy, pod in self.pods().items():
                if pod["spec"].get("nodeName") == node and "deletionTimestamp" in pod["metadata"]:
                    del self.objects[f"{NS}/pods/{_name(copy)}"]

    def operator(self) -> None:
        """CloudNativePG 1.30.1, as often as it still finds something to do."""
        for _ in range(9):
            if not self._reconcile():
                return
        raise AssertionError("the operator does not come to rest")

    def _reconcile(self) -> bool:
        cluster = self.objects[CLUSTER]
        mine = {c: p for c, p in self.pods().items() if p["metadata"].get("ownerReferences")}
        # While a Job is unfinished: nothing at all (runningJobNames).
        if any(not job["status"].get("succeeded") for job in self.jobs().values()):
            return False
        # Pods that have ended are removed (deleteTerminatedPods).
        for copy, pod in mine.items():
            ended = pod["status"]["phase"] in ("Succeeded", "Failed")
            if ended and not pod["metadata"].get("deletionTimestamp"):
                del self.objects[f"{NS}/pods/{_name(copy)}"]
                return True
        # The gate: a pod that is Pending or going holds everything (allInstancesAreActive).
        for pod in mine.values():
            if pod["metadata"].get("deletionTimestamp") or pod["status"]["phase"] == "Pending":
                return False
        # The claim of a finished Job is ready (MarkPVCReadyForCompletedJobs).
        for copy in self.jobs():
            if copy in self.claims():
                self.notes(copy)[STATUS] = "ready"
        # A claim without a pod gets one, the primary's first, then by name; a status
        # it does not know is left alone (findInstancePodToCreate, hasUnknownStatus).
        dangling = [
            c for c in self.claims() if c not in mine and self.notes(c)[STATUS] != "detached"
        ]
        if dangling:
            copy = min(dangling, key=lambda c: (_name(c) != cluster["status"]["currentPrimary"], c))
            if self.notes(copy)[STATUS] != "ready" or copy in self.pods():
                return False
            self._pod(copy)
            return True
        # A copy that is missing is made anew, by a Job (reconcileMissingInstance).
        if len(self.claims()) < cluster["spec"]["instances"]:
            copy = min(set(range(1, 9)) - set(self.claims()))
            self._claim(copy, "", "initializing")
            self.job(copy, finished=False)
        return False


class Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, dict]] = []

    def warning(self, event: str, **fields: Any) -> None:
        self.lines.append((event.removeprefix("supervisor.postgres."), fields))

    info = warning

    @property
    def events(self) -> list[str]:
        return [event for event, _ in self.lines]


@pytest.fixture(params=[1])
def world(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> World:
    world = World(primary=request.param)
    monkeypatch.setattr(k8s_api, "_request", world.request)
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(postgres_lost_copy, "_failure_logged", "")
    return world


def _pass(world: World) -> Log:
    log = Log()
    postgres_lost_copy.let_the_live_copies_start(log, world.now)
    world.operator()
    return log


# The lost copy, and the two live ones in the order their nodes reboot. The operator
# makes the pods by number: with copy 3 lost the missing one comes before it, with
# copy 1 or 2 the lost one comes first.
ORDERS = [
    pytest.param(primary, (lost, *live), id=f"lost{lost}-primary{primary}-reboot{live[0]}{live[1]}")
    for lost in NODES
    for live in ([c for c in NODES if c != lost], [c for c in reversed(NODES) if c != lost])
    for primary in NODES
    if primary != lost
]


@pytest.mark.parametrize(("world", "copies"), ORDERS, indirect=["world"])
def test_every_live_node_gets_its_copy_back(world: World, copies: tuple[int, int, int]) -> None:
    lost, *live = copies
    world.lose(NODES[lost])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    for copy in live:
        world.reboot(NODES[copy])
        world.operator()
        # The defect, or after the first pass: no longer.
        assert (copy in world.running()) == (copy != live[0])
        _pass(world)
        assert sorted(world.running()) == sorted(live)
    # Nothing is given up, and no new copy waits for a node.
    assert sorted(world.claims()) == [1, 2, 3]
    assert world.jobs() == {}
    assert world.notes(lost) == {STATUS: "detached", SET_ASIDE: "ready"}
    # One change of the claim, one of the pod, and no more on later passes.
    assert world.writes == [f"PATCH {lost}", f"PATCH {lost}"]
    assert _pass(world).lines == []


def test_what_it_says(world: World) -> None:
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3], leaves="Failed")
    [(event, fields)] = _pass(world).lines
    assert event == "lost_copy_set_aside"
    assert (fields["copy"], fields["node"]) == (_name(2), "member-1")
    assert fields["waiting"] == [_name(3)]


def _set_aside(world: World) -> None:
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3])
    assert _pass(world).events == ["lost_copy_set_aside"]
    world.writes.clear()


def test_the_copy_goes_on_with_its_own_data_once_its_node_is_back(world: World) -> None:
    _set_aside(world)
    volume = world.claims()[2]["spec"]["volumeName"]
    world.later(86400)
    world.back("member-1")
    assert _pass(world).lines == []
    world.later(postgres_lost_copy.BACK_AFTER_S)
    assert _pass(world).events == ["copy_taken_back"]
    assert world.running() == {1: "seed", 2: "member-1", 3: "member-2"}
    assert world.claims()[2]["spec"]["volumeName"] == volume
    assert world.notes(2) == {STATUS: "ready"}
    assert world.writes == ["PATCH 2"]
    assert _pass(world).lines == []


def test_it_is_not_started_while_the_old_one_may_still_run(world: World) -> None:
    """A node that was only cut off ran its copy all the time."""
    _set_aside(world)
    world.back("member-1", old_pod_ends=False)
    world.later(postgres_lost_copy.BACK_AFTER_S * 10)
    assert _pass(world).lines == []
    assert world.notes(2)[STATUS] == "detached"
    world.back("member-1")
    world.later(postgres_lost_copy.BACK_AFTER_S)
    assert _pass(world).events == ["copy_taken_back"]
    assert sorted(world.running()) == [1, 2, 3]


@pytest.mark.parametrize(
    "told", [{"cnpg.io/reconciliationLoop": "disabled"}, {"cnpg.io/hibernation": "on"}]
)
def test_it_is_not_given_back_while_the_operator_is_told_to_leave_it(
    world: World, told: dict[str, str]
) -> None:
    """Somebody works on the database by hand then."""
    _set_aside(world)
    world.back("member-1")
    world.later(postgres_lost_copy.BACK_AFTER_S * 10)
    world.objects[CLUSTER]["metadata"]["annotations"] = told
    log = Log()
    postgres_lost_copy.let_the_live_copies_start(log, world.now)
    assert (log.lines, world.writes) == ([], [])
    del world.objects[CLUSTER]["metadata"]["annotations"]
    assert _pass(world).events == ["copy_taken_back"]
    assert sorted(world.running()) == [1, 2, 3]


@pytest.mark.parametrize("world", [2], indirect=True)
def test_the_primary_is_never_set_aside(world: World) -> None:
    """Nor the copy that was about to become it."""
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3])
    [(event, fields)] = _pass(world).lines
    assert event == "live_copy_waits" and "is the primary" in fields["error"]
    assert _pass(world).lines == []  # said once
    status = world.objects[CLUSTER]["status"]
    # The operator is about to, and then has made another one the primary.
    status["targetPrimary"] = "pending"
    assert _pass(world).lines == [] and world.writes == []
    status |= {"currentPrimary": _name(1), "targetPrimary": _name(2)}
    assert _pass(world).lines == [] and world.writes == []
    status["targetPrimary"] = _name(1)
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert sorted(world.running()) == [1, 3]


@pytest.mark.parametrize("world", [1, 3], indirect=True)
def test_both_live_nodes_down_at_once(world: World) -> None:
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[1])
    world.reboot(NODES[3], leaves="Failed")
    world.operator()
    assert world.running() == {}
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert sorted(world.running()) == [1, 3]


def test_one_reboot_is_enough_where_a_demote_left_a_dead_node(world: World) -> None:
    """No node has to be lost for it (#6399): the leave of a member failed after its
    reset, so the member is a cluster of its own by now, and here its Node and the pod
    of its copy are left. The seed has the only live copy, and its upgrade is the one
    reboot. The repair of #6441 needs the api, and so the database, to begin."""
    for path in (
        "/api/v1/nodes/member-2",
        f"{NS}/pods/{DB}-3",
        f"{NS}/persistentvolumeclaims/{DB}-3",
    ):
        del world.objects[path]
    cluster = world.objects[CLUSTER]
    cluster["spec"]["instances"] = 2
    world.lose("member-1")
    world.later(86400)
    world.reboot("seed")
    world.operator()
    assert world.running() == {}
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert world.running() == {1: "seed"}

    # The repair takes the Node out and asks for one copy. The claim that is set aside
    # goes with its node like any other, and nothing waits for it.
    del world.objects["/api/v1/nodes/member-1"]
    cluster["spec"]["instances"] = 1
    cluster["status"]["readyInstances"] = 1
    assert _pass(world).lines == []
    world.others = True
    gone = k8s_api.reclaim_stranded_postgres_storage(evicted_nodes={"member-1"})
    assert (gone.reclaimed, gone.error) == ([_name(2)], None)
    assert _pass(world).lines == []
    assert (sorted(world.claims()), world.running(), world.jobs()) == ([1], {1: "seed"}, {})


def test_a_pod_that_is_not_marked_yet_is_left_alone(world: World) -> None:
    """The operator does not wait for that one."""
    world.lose(NODES[2])
    del world.pods()[2]["metadata"]["deletionTimestamp"]
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3])
    _pass(world)
    assert world.writes == ["PATCH 2"]
    world.mark(2)
    assert _pass(world).lines == []  # nobody waits
    world.reboot(NODES[1])
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert world.writes == ["PATCH 2", "PATCH 2"]
    assert sorted(world.running()) == [1, 3]


def test_after_the_pod_was_removed_by_force(world: World) -> None:
    """The first thing people try. The operator makes it again, and it waits."""
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3])
    del world.objects[f"{NS}/pods/{_name(2)}"]
    world.operator()
    assert world.pods()[2]["status"]["phase"] == "Pending"
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert world.writes == ["PATCH 2", "DELETE 2"]
    assert sorted(world.running()) == [1, 3]


@pytest.mark.parametrize("finished", [True, False])
def test_the_copy_jobs_of_the_lost_copy_go_first(world: World, finished: bool) -> None:
    """A finished one has the operator use the claim again, an unfinished one (the
    node was lost while the copy was made) holds up every pod."""
    world.job(2, finished=finished)
    world.job(3, finished=True)
    if not finished:
        world.notes(2)[STATUS] = "initializing"
        del world.objects[f"{NS}/pods/{_name(2)}"]
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3])
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert world.writes[:2] == ["DELETE 2-join", "PATCH 2"]
    assert sorted(world.running()) == [1, 3]
    assert sorted(world.jobs()) == [3]  # of a live copy: the operator's own
    assert world.notes(2)[SET_ASIDE] == ("ready" if finished else "initializing")


def _lose_a_half_made_copy(world: World) -> None:
    """A replacement joins, and its node is lost while its copy is being made. Then a
    live node reboots: that is what sets the lost one aside."""
    del world.objects[f"{NS}/pods/{_name(2)}"]
    world._claim(2, NODES[2], "initializing")
    world.job(2, finished=False)
    world.lose(NODES[2])
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot(NODES[3])
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "initializing"}
    assert (sorted(world.running()), world.jobs()) == ([1, 3], {})
    world.writes.clear()


def test_a_copy_that_was_being_made_is_made_anew(world: World) -> None:
    """Its Job is gone, so nobody would finish it. Given back as it was, it would hold up
    the live copy whose node reboots now, because that one has the higher number."""
    _lose_a_half_made_copy(world)
    world.back(NODES[2])
    assert _pass(world).lines == []
    world.reboot(NODES[3])
    assert _pass(world).events == ["half_made_copy_deleted"]
    assert world.writes == ["DELETE 2"]
    assert sorted(world.running()) == [1, 3]
    assert (world.notes(2), sorted(world.jobs())) == ({STATUS: "initializing"}, [2])
    world.made(2, NODES[2])
    assert world.running() == NODES
    assert _pass(world).lines == []


@pytest.mark.parametrize("because", ["a pod uses it", "no primary", "not Ready", "it goes"])
def test_a_half_made_copy_stays_aside(world: World, because: str) -> None:
    """While it may still be written to, or be a whole one that nobody heard of when the
    primary is away. It holds nobody up meanwhile."""
    _lose_a_half_made_copy(world)
    world.back(NODES[2])
    world.later(postgres_lost_copy.BACK_AFTER_S)
    primary = f"{NS}/pods/{_name(1)}"
    its_job = f"{NS}/pods/{_name(2)}-join-x7k2p"
    before = json.dumps(world.objects[primary])
    if because == "a pod uses it":
        volume = {"persistentVolumeClaim": {"claimName": _name(2)}}
        world._put(its_job, spec={"nodeName": NODES[2], "volumes": [{"name": "x"}, volume]})
    elif because == "no primary":
        del world.objects[primary]
    elif because == "not Ready":
        world.objects[primary]["status"]["conditions"][0]["status"] = "False"
    else:
        world.mark(1)
    log = Log()
    postgres_lost_copy.let_the_live_copies_start(log, world.now)
    assert (log.lines, world.writes) == ([], [])
    world.objects.pop(its_job, None)
    world.objects[primary] = json.loads(before)
    assert _pass(world).events == ["half_made_copy_deleted"]


def test_a_copy_is_whole_once_its_job_has_finished(world: World) -> None:
    """The operator was away, on the lost node, before it could say so on the claim."""
    del world.objects[f"{NS}/pods/{_name(2)}"]
    world.notes(2)[STATUS] = "initializing"
    world.job(2, finished=True)
    _set_aside(world)
    volume = world.claims()[2]["spec"]["volumeName"]
    assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "ready"}
    world.back(NODES[2])
    world.later(postgres_lost_copy.BACK_AFTER_S)
    assert _pass(world).events == ["copy_taken_back"]
    assert world.running() == NODES
    assert world.claims()[2]["spec"]["volumeName"] == volume


def test_a_claim_without_a_status_is_not_taken_for_a_whole_copy(world: World) -> None:
    del world.notes(2)[STATUS]
    _set_aside(world)
    assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "initializing"}


def test_a_note_that_was_left_on_a_copy_in_use_says_nothing(world: World) -> None:
    """Somebody has marked the claim ready by hand, and left the note."""
    world.notes(2)[SET_ASIDE] = "initializing"
    world.later(postgres_lost_copy.BACK_AFTER_S)
    world.reboot(NODES[3])
    assert _pass(world).lines == [] and world.writes == []
    assert world.running() == NODES
    _set_aside(world)
    assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "ready"}


@pytest.mark.parametrize(
    "change",
    [
        "nobody waits",
        "a reboot",
        "not five minutes yet",
        "the live node is not back yet",
        "the live copy is on its way out",
        "the live copy is still being made",
        "the node was taken out of the cluster",
        "every node is there",
        "volumes on no node",
        "no primary yet",
        "hibernated",
        "taken out of the operator's hands",
        "the database is being deleted",
        "the lost copy is being given up already",
        "no database",
    ],
)
def test_the_database_is_left_alone(world: World, change: str) -> None:
    status = world.objects[CLUSTER]["status"]
    if change in ("a reboot", "every node is there"):
        world.reboot("member-2")
    else:
        world.lose("member-1")
        world.later(postgres_lost_copy.LOST_AFTER_S - (76 if change.startswith("not five") else 0))
        if change != "nobody waits":
            world.reboot("member-2")
    if change == "nobody waits":
        world.later(30 * 86400)
    elif change == "the live node is not back yet":
        world._node("member-2", "Unknown")
    elif change == "the live copy is on its way out":
        world.pods()[3]["status"]["phase"] = "Running"
        world.mark(3)
    elif change == "the live copy is still being made":
        world.notes(3)[STATUS] = "initializing"
    elif change == "the node was taken out of the cluster":
        del world.objects["/api/v1/nodes/member-1"]
    elif change == "volumes on no node":
        world.objects["/api/v1/persistentvolumes/pv-2"]["spec"] = {}
    elif change == "no primary yet":
        status["currentPrimary"] = ""
    elif change == "hibernated":
        world.objects[CLUSTER]["metadata"]["annotations"] = {"cnpg.io/hibernation": "on"}
    elif change == "taken out of the operator's hands":
        off = {"cnpg.io/reconciliationLoop": "disabled"}
        world.objects[CLUSTER]["metadata"]["annotations"] = off
    elif change == "the database is being deleted":
        world.objects[CLUSTER]["metadata"]["deletionTimestamp"] = world._stamp()
    elif change == "the lost copy is being given up already":
        world.claims()[2]["metadata"]["deletionTimestamp"] = world._stamp()
    elif change == "no database":
        del world.objects[CLUSTER]
    log = Log()
    postgres_lost_copy.let_the_live_copies_start(log, world.now)
    assert (log.lines, world.writes) == ([], [])


def test_a_live_node_whose_clock_is_ahead(world: World) -> None:
    world.lose("member-1")
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot("member-2")
    world.later(-5)
    assert _pass(world).events == ["lost_copy_set_aside"]


def test_what_a_healthy_database_costs(world: World) -> None:
    _pass(world)
    assert [path.partition("?")[0].rpartition("/")[2] for path in world.reads] == [
        "persistentvolumeclaims",
        "pods",
    ]


def test_a_single_copy_has_no_other_to_wait_for(world: World) -> None:
    for copy in (2, 3):
        del world.objects[f"{NS}/persistentvolumeclaims/{_name(copy)}"]
    world.reboot("seed")
    postgres_lost_copy.let_the_live_copies_start(Log(), world.now)
    assert len(world.reads) == 1 and world.writes == []


@pytest.mark.parametrize("which", ["kind", "member"])
def test_only_on_a_control_plane_appliance(
    world: World, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    if which == "kind":
        monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "kubernetes")
    else:
        monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: False)
    assert _pass(world).lines == [] and world.reads == []


@pytest.mark.parametrize(
    "part", ["claims", "/pods", "/nodes", "/persistentvolumes/", "/clusters/", "/jobs"]
)
def test_a_failed_read_changes_nothing_and_is_logged_once(world: World, part: str) -> None:
    world.lose("member-1")
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot("member-2")
    world.fails = part
    assert _pass(world).events == ["live_copy_waits"]
    assert _pass(world).lines == [] and world.writes == []
    world.fails = ""
    assert _pass(world).events == ["lost_copy_set_aside"]
    world.fails = "claims"
    assert _pass(world).events == ["live_copy_waits"]  # a new failure


@pytest.mark.parametrize("part", ["PATCH /api/v1/namespaces/spatium/p" + p for p in "eo"])
def test_a_change_that_came_too_late_is_made_on_the_next_pass(world: World, part: str) -> None:
    """The object has changed since it was read: another member's supervisor was
    first, or the operator."""
    world.lose("member-1")
    world.later(postgres_lost_copy.LOST_AFTER_S)
    world.reboot("member-2")
    world.fails = part
    assert "live_copy_waits" not in _pass(world).events
    # The pod is not touched before the claim is marked.
    assert world.writes == ([] if part.endswith("e") else ["PATCH 2"])
    world.fails = ""
    assert _pass(world).events == ["lost_copy_set_aside"]
    assert world.writes == ["PATCH 2", "PATCH 2"]
    assert sorted(world.running()) == [1, 3]


_ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_the_main_loop_runs_it_without_a_heartbeat() -> None:
    src = (_ROOT / "agent/supervisor/spatium_supervisor/__main__.py").read_text()
    loop = src[src.index("while not stop:") :]
    assert loop.index("let_the_live_copies_start(log)") < loop.index("heartbeat_once(")


def test_the_role_may_do_it() -> None:
    template = _ROOT / "charts/spatiumddi-appliance/templates/supervisor-rbac.yaml"
    plain = re.sub(r"\{\{.*?\}\}", "", template.read_text(), flags=re.DOTALL)
    granted: dict[str, set[str]] = {}
    for doc in yaml.safe_load_all(plain):
        if doc and doc["kind"] in ("Role", "ClusterRole"):
            for rule in doc["rules"]:
                for resource in [] if rule.get("resourceNames") else rule["resources"]:
                    granted.setdefault(resource, set()).update(rule["verbs"])
    assert granted["persistentvolumeclaims"] == {"get", "list", "delete", "create", "patch"}
    assert granted["pods"] >= {"list", "patch", "delete"}
    assert granted["jobs"] >= {"list", "delete"}
