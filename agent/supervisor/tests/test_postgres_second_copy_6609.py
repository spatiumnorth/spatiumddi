"""#6609: after a Replace a live node got a second copy of the database. The older one
of the two could then become the primary, and what was written since was gone.

The model of #6562, and what brings this about: where the scheduler puts the pods, the
Job that makes a copy, which copy becomes the primary, and what each one holds.

What must hold: every change that was written is in the database after any reboot, a
live node gets its copy back, no copy that has run is ever deleted, and the ordinary
ways to a new copy (a cluster that forms, a promote, a Replace) go on as before.
"""

from __future__ import annotations

import copy as copies_of
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import partial
from typing import Any

import pytest

from spatium_supervisor import appliance_state, heartbeat, k8s_api, postgres_lost_copy
from spatium_supervisor.postgres_lost_copy import (
    COMING_WITHIN_S,
    EXTRA,
    NO_NODE,
    STAYS_ASIDE,
)

from .test_heartbeat_node_loss_3020 import seed  # noqa: F401
from .test_postgres_lost_copy_6562 import (
    CLUSTER,
    DB,
    JOBS,
    NODES,
    NS,
    SET_ASIDE,
    STATUS,
    Log,
    World,
    _name,
)

MEMBER = "node-role.kubernetes.io/control-plane"
READY = [{"type": "Ready", "status": "True"}]
NEW = "member-9"
# Not under SET_ASIDE: a supervisor that knows only #6562 gives such a copy back.
KEPT = {STATUS: "detached", STAYS_ASIDE: NO_NODE}
SECOND = {STATUS: "detached", STAYS_ASIDE: EXTRA}
RECLAIM = k8s_api.reclaim_stranded_postgres_storage


class Cluster(World):
    """``changes`` counts what was written to the database, ``holds`` how much of it
    each copy has."""

    def __init__(self, primary: int = 1) -> None:
        self.changes = 1
        self.holds: dict[int, int] = {}
        self.placed: dict[str, Any] = {}
        self.copying_s = 25  # a small database
        self.next_look = 0.0
        self.evicted: dict[str, datetime] = {}  # nodes the seed has deleted, and when
        self.owed: set[str] = set()
        self.log = Log()
        super().__init__(primary)
        self.objects[CLUSTER]["spec"]["affinity"] = {"nodeSelector": {MEMBER: "true"}}
        self.claims()[primary]["metadata"]["labels"]["cnpg.io/instanceRole"] = "primary"
        self.holds = dict.fromkeys(self.claims(), 1)
        self.operator()

    # The kube API: a delete names the version that was read, and a claim that a pod
    # uses would stay.

    def request(self, method: str, path: str, *, body: bytes | None = None, **kw: Any):
        name = path.rpartition("/")[2]
        if method == "DELETE" and not self.fails:
            obj = self.objects.get(path)
            read = k8s_api.json.loads(body or b"{}").get("preconditions") or {}
            now = obj["metadata"] if obj else {}
            if any(now.get(key, value) != value for key, value in read.items()):
                return 409, b"the object has been modified"
            if "/persistentvolumeclaims/" in path and not self.others:
                assert "resourceVersion" in read
                used = [p for p in self._pods() if self._claim_of(p) == name]
                assert not used, f"{name} is in use, and would stay until it is not"
            if "/pods/" in path and obj and obj["spec"].get("nodeName"):
                now.setdefault("deletionTimestamp", self._stamp())  # its node ends it
                return 200, b"{}"
            if "/jobs/" in path and obj:
                for pod in self._pods():
                    if pod["metadata"]["name"].startswith(f"{name}-"):
                        pod["metadata"]["deletionTimestamp"] = self._stamp()
        return super().request(method, path, body=body, **kw)

    # The nodes.

    def _node(self, name: str, ready: str) -> None:
        super()._node(name, ready)
        self.objects[f"/api/v1/nodes/{name}"]["metadata"]["labels"].setdefault(MEMBER, "true")

    def _is_ready(self, name: str) -> bool:
        return name in self.nodes() and super()._is_ready(name)

    def node(self, name: str) -> dict:
        return self.objects[f"/api/v1/nodes/{name}"]

    def nodes(self) -> list[str]:
        base = "/api/v1/nodes/"
        return sorted(p.removeprefix(base) for p in self.objects if p.startswith(base))

    def arrives(self, name: str) -> None:
        self._put(f"/api/v1/nodes/{name}", labels={"kubernetes.io/hostname": name})
        self._node(name, "True")

    # The pods, those of the Jobs too: one of the database's to a node.

    def _pods(self) -> list[dict]:
        return [o for p, o in list(self.objects.items()) if p.startswith(f"{NS}/pods/")]

    @staticmethod
    def _claim_of(pod: dict) -> str:
        return pod["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"]

    def _waiting_pod(self, name: str, copy: int, **labels: str) -> dict:
        labels |= {"cnpg.io/cluster": DB, "cnpg.io/instanceName": _name(copy)}
        volumes = [{"name": "pgdata", "persistentVolumeClaim": {"claimName": _name(copy)}}]
        spec: dict[str, Any] = {"volumes": volumes}
        return self._put(f"{NS}/pods/{name}", labels=labels, spec=spec, status={"phase": "Pending"})

    def _pod(self, copy: int) -> None:
        pod = self._waiting_pod(_name(copy), copy)
        pod["metadata"]["ownerReferences"] = [{"kind": "Cluster", "name": DB, "controller": True}]

    def job(self, copy: int, *, finished: bool, role: str = "join") -> None:
        super().job(copy, finished=finished)
        job = self.jobs()[copy]
        job["metadata"]["labels"]["cnpg.io/jobRole"] = role
        job["metadata"]["creationTimestamp"] = self._stamp()

    def _fits(self, name: str) -> bool:
        ended = ("Succeeded", "Failed")
        busy = [p for p in self._pods() if p["status"]["phase"] not in ended]
        node = self.node(name)
        return (
            self._is_ready(name)
            and node["metadata"]["labels"].get(MEMBER) == "true"
            and not (node.get("spec") or {}).get("taints")
            and name not in [pod["spec"].get("nodeName") for pod in busy]
        )

    def volume_on(self, copy: int) -> str:
        return super().volume_on(copy) if self.claims()[copy]["spec"].get("volumeName") else ""

    def _schedule(self) -> bool:
        for pod in self._pods():
            meta = pod["metadata"]
            if pod["spec"].get("nodeName") or "deletionTimestamp" in meta:
                continue
            copy = int(self._claim_of(pod).rpartition("-")[2])
            if copy not in self.claims():
                continue
            at = self.volume_on(copy)
            for name in [at] if at else self.nodes():
                if name in self.nodes() and self._fits(name):
                    pod["spec"]["nodeName"] = name
                    pod["status"] = {"phase": "Running", "conditions": READY}
                    self.placed[meta["name"]] = self.now
                    self._changed(pod)
                    if not at:
                        self.claims()[copy]["spec"]["volumeName"] = f"pv-{copy}"
                        self._volume(copy, name)
                        self._changed(self.claims()[copy])
                    return True
        return False

    def _run_jobs(self) -> bool:
        """The Job controller, and the copying itself."""
        for copy, job in self.jobs().items():
            name = f"{job['metadata']['name']}-x"
            pod = self.objects.get(f"{NS}/pods/{name}")
            if job["status"].get("succeeded"):
                continue
            if pod is None:
                role = job["metadata"]["labels"]["cnpg.io/jobRole"]
                self._waiting_pod(name, copy, **{"cnpg.io/jobRole": role})
                return True
            node, primary = pod["spec"].get("nodeName"), self.primary()
            if (
                node
                and self._is_ready(node)
                and primary in self.running()
                and self.now - self.placed[name] >= timedelta(seconds=self.copying_s)
            ):
                job["status"], pod["status"]["phase"] = {"succeeded": 1}, "Succeeded"
                self._changed(job)
                self.holds[copy] = self.holds[primary]
                return True
        return False

    # CloudNativePG 1.30.1, in its order.

    def primary(self) -> int:
        name = self.objects[CLUSTER]["status"].get("currentPrimary") or "-0"
        return int(name.rpartition("-")[2])

    def operator(self) -> None:
        for _ in range(60):
            if not (self._schedule() or self._run_jobs() or self._reconcile()):
                return
        raise AssertionError("the operator does not come to rest")

    def _reconcile(self) -> bool:
        cluster, running = self.objects[CLUSTER], self.running()
        if not self.primary():
            return False
        # No primary: of the copies that run, the one that is furthest ahead takes over.
        if running and self.primary() not in running:
            first = max(running, key=lambda copy: (self.holds[copy], -copy))
            cluster["status"] |= {"currentPrimary": _name(first), "targetPrimary": _name(first)}
        # The others follow it, or go back to where it is (pg_rewind).
        if self.primary() in running:
            self.holds |= dict.fromkeys(running, self.holds[self.primary()])
        if any(not job["status"].get("succeeded") for job in self.jobs().values()):
            return False
        mine = {c: p for c, p in self.pods().items() if p["metadata"].get("ownerReferences")}
        for copy, pod in mine.items():
            if pod["status"]["phase"] in ("Succeeded", "Failed"):
                del self.objects[f"{NS}/pods/{_name(copy)}"]
                return True
        for pod in mine.values():
            if pod["metadata"].get("deletionTimestamp") or pod["status"]["phase"] == "Pending":
                return False
        for copy in self.jobs():
            if copy in self.claims() and self.notes(copy)[STATUS] != "ready":
                self.notes(copy)[STATUS] = "ready"
                self._changed(self.claims()[copy])
        missing = [
            c for c in self.claims() if c not in mine and self.notes(c)[STATUS] != "detached"
        ]
        if missing:
            copy = min(missing, key=lambda c: (c != self.primary(), c))
            if self.notes(copy)[STATUS] == "ready" and copy not in self.pods():
                self._pod(copy)
                return True
            return False
        # Not whole: nothing is made and nothing given up. A claim counts whatever its
        # status is (InstancesReportingStatus < Status.Instances).
        if len(running) < len(self.claims()):
            return False
        wanted = cluster["spec"]["instances"]
        if len(running) < wanted:
            copy = min(set(range(1, 9)) - set(self.claims()))
            self._claim(copy, "", "initializing")
            self.job(copy, finished=False)
            return True
        if len(running) > wanted:
            self.gives_up(max(copy for copy in running if copy != self.primary()))
            return True
        for path in [path for path in self.objects if path.startswith(f"{JOBS}/")]:
            del self.objects[path]
        return False

    # What people do, and what happens.

    def run(self, seconds: int, *, every: int = 30) -> None:
        """Time goes by, and every so often a supervisor has a look."""
        for _ in range(seconds // 5):
            self.later(5)
            for pod in self._pods():
                node = pod["spec"].get("nodeName")
                if node in self.evicted and node not in self.nodes():
                    ends = self._gone_for(node) >= 40  # nobody ends it: it is collected
                else:
                    ends = "deletionTimestamp" in pod["metadata"]
                    ends = ends and (not node or self._is_ready(node))
                if ends:
                    del self.objects[f"{NS}/pods/{pod['metadata']['name']}"]
            self.operator()
            self.next_look -= 5
            if self.next_look <= 0:
                self.next_look = every
                self.look()
                if self.evicted:
                    self.heartbeat()

    def look(self) -> None:
        postgres_lost_copy.let_the_live_copies_start(self.log, self.now)
        self.operator()

    def _gone_for(self, node: str) -> float:
        return (self.now - self.evicted[node]).total_seconds()

    def heartbeat(self, *evicted: str) -> None:
        """What the seed does with the storage of the nodes that are gone."""
        for name in evicted:
            del self.objects[f"/api/v1/nodes/{name}"]
            self.evicted[name] = self.now
        self.objects[CLUSTER]["status"]["readyInstances"] = len(self.running())
        self.others = True
        keep = partial(postgres_lost_copy.keep_the_place, self.log)
        found = RECLAIM(evicted_nodes=self.owed | {*evicted}, keep_place=keep)
        self.others = False
        self.owed = heartbeat._carry_stranded(self.owed, list(evicted), found)
        self.operator()

    def writes_a_row(self) -> None:
        assert self.primary() in self.running(), "the database is down"
        self.changes += 1
        self.holds[self.primary()] = self.changes
        self.operator()

    def restarts(self, name: str, *, alone: bool = False) -> None:
        """``alone``: another member is gone, so the kube API is away as long as this one
        is. When it is back the scheduler and the operator are first, and the next look
        comes a minute later."""
        self._node(name, "Unknown")
        if alone:
            self.later(75)
            self.next_look = 60
        else:
            self.run(75)
        self._node(name, "True")
        for pod in self._pods():
            if pod["spec"].get("nodeName") == name:
                if pod["metadata"]["labels"].get("cnpg.io/jobRole"):
                    del self.objects[f"{NS}/pods/{pod['metadata']['name']}"]
                else:
                    pod["status"]["phase"] = "Succeeded"
                    self._changed(pod)

    def gives_up(self, copy: int) -> None:
        for path in (f"{NS}/pods/{_name(copy)}", f"{NS}/persistentvolumeclaims/{_name(copy)}"):
            self.objects.pop(path, None)

    def replaced(self, name: str) -> None:
        """The box is off, and somebody pressed Replace: the Node goes, and with it the
        copy it held. By a version before this one, or the claim was deleted by hand."""
        self.lose(name)
        self.run(60)
        [copy] = [copy for copy in self.claims() if self.volume_on(copy) == name]
        del self.objects[f"/api/v1/nodes/{name}"]
        self.gives_up(copy)
        self.operator()

    def on(self) -> dict[str, int]:
        return {node: copy for copy, node in self.running().items()}

    def whole(self, *nodes: str) -> bool:
        """A copy on each of them, all with everything that was written, nothing left."""
        return (
            sorted(self.on()) == sorted(nodes)
            and all(self.holds[copy] == self.changes for copy in self.running())
            and [self.notes(copy) for copy in self.claims()] == [{STATUS: "ready"}] * len(nodes)
            and not self.jobs()
        )


@pytest.fixture(params=[1])
def world(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Cluster:
    world = Cluster(primary=request.param)
    monkeypatch.setattr(k8s_api, "_request", lambda *args, **kw: world.request(*args, **kw))
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(appliance_state, "postgres_instances", [])
    monkeypatch.setattr(postgres_lost_copy, "_failure_logged", "")
    return world


# The copy that is lost, and the live ones in the order their nodes reboot.
ORDERS = [
    pytest.param(primary, (lost, *live), id=f"lost{lost}-primary{primary}-reboot{live[0]}{live[1]}")
    for lost in NODES
    for live in ([c for c in NODES if c != lost], [c for c in reversed(NODES) if c != lost])
    for primary in NODES
]


@pytest.mark.parametrize("at_once", [False, True], ids=["", "reboot-at-once"])
@pytest.mark.parametrize(("world", "copies"), ORDERS, indirect=["world"])
def test_no_reboot_brings_an_old_copy_back(
    world: Cluster, copies: tuple[int, int, int], at_once: bool
) -> None:
    lost, *live = copies
    world.replaced(NODES[lost])
    if not at_once:
        world.run(60)
    back = []
    for copy in live * 2:
        world.writes_a_row()
        world.restarts(NODES[copy])
        world.run(120)
        assert world.holds[world.primary()] == world.changes, "what was written last is gone"
        back.append(sorted(world.on()) == sorted(NODES[c] for c in live))
    assert back == [True] * 4
    if at_once:
        return  # that node has two copies now, see below
    # The new box is there: it gets its copy, and nothing is left over.
    world.arrives(NEW)
    world.run(120)
    assert world.whole(NEW, *(NODES[c] for c in live))


# From this version on the lost copy's claim keeps the place, and nothing depends on when
# the reboot comes, or the next look. With a member gone the reboot of another one takes
# the kube API away, so no supervisor sees anything until the scheduler has.


def _one_volume_each(world: Cluster) -> bool:
    """On the nodes that are there, whatever has been made in them."""
    there = [n for copy in world.claims() if (n := world.volume_on(copy)) in world.nodes()]
    return len(there) == len(set(there))


@pytest.mark.parametrize("alive", [False, True], ids=["off", "still-runs"])
@pytest.mark.parametrize("wait", [0, 40, 60], ids=lambda s: f"{s}s")
@pytest.mark.parametrize(("world", "copies"), ORDERS, indirect=["world"])
def test_after_a_replace_no_live_node_is_free_for_a_copy(
    world: Cluster, copies: tuple[int, int, int], alive: bool, wait: int
) -> None:
    lost, *live = copies
    if not alive:
        world.lose(NODES[lost])
        world.run(60)
    world.heartbeat(NODES[lost])
    world.run(wait)
    back = []
    for copy in live * 2:
        world.writes_a_row()
        world.restarts(NODES[copy], alone=True)
        world.run(55)
        assert _one_volume_each(world) and not world.jobs()
        world.run(120)
        assert world.holds[world.primary()] == world.changes, "what was written last is gone"
        back.append(sorted(world.on()) == sorted(NODES[c] for c in live))
    assert back == [True] * 4
    # The new box: its copy is made at once, from the data of today.
    world.arrives(NEW)
    world.run(120)
    assert world.whole(NEW, *(NODES[c] for c in live))
    assert set(world.log.events) == {"place_kept", "new_copy_no_longer_waits"}


def test_a_member_that_reboots_in_the_second_the_operator_would_ask(
    seed: Any,  # noqa: F811
    world: Cluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Through the seed's heartbeat, as a cluster showed it: the replaced member still
    ran, its pod was collected 44 s later, and the other member went down then."""
    monkeypatch.setattr(k8s_api, "reclaim_stranded_postgres_storage", RECLAIM)
    seed.answer |= {"evict_node_names": ["member-2"], "replace_node_names": ["member-2"]}
    world.others = True
    seed.tick()
    assert seed.keeper.drain(5.0) and "member-2" not in world.nodes()
    world.others = False
    world.evicted["member-2"], world.next_look = world.now, 10**6
    world.run(40)
    world.restarts("member-1", alone=True)
    world.run(55)
    assert [world.volume_on(copy) for copy in world.claims()].count("member-1") == 1
    assert world.on() == {"seed": 1, "member-1": 2}
    # The next heartbeats leave it at that, and the box comes back under its old name.
    world.others = True
    before = copies_of.deepcopy(world.claims())
    seed.tick()
    seed.tick()
    assert seed.keeper.drain(5.0) and world.claims() == before
    world.others = False
    world.next_look = 0
    world.run(600)
    assert appliance_state.postgres_instances == [{"instance": _name(3), "verdict": NO_NODE}]
    world.arrives("member-2")
    world.run(120)
    assert world.whole("seed", "member-1", "member-2")


@pytest.mark.parametrize("set_aside", ["by #6562", "by hand", "as a second copy"])
def test_a_copy_that_was_set_aside_keeps_the_place_as_well(world: Cluster, set_aside: str) -> None:
    """And it is not the old copy that goes on when the box is back under its old name."""
    if set_aside == "as a second copy":
        runs, waits = _second_copy(world, 2, 3)
        world.look()
        assert world.notes(waits) == SECOND
        world.lose("member-2")
        world.heartbeat("member-2")
        assert (world.notes(runs), world.notes(waits)) == (KEPT, KEPT)
        for name in ("member-2", NEW):
            world.arrives(name)
        world.run(300)
        assert world.whole("seed", "member-2", NEW)
        return
    world.lose("member-1")
    if set_aside == "by hand":
        world.notes(2)[STATUS] = "detached"
    world.run(postgres_lost_copy.LOST_AFTER_S)
    world.restarts("member-2")
    world.run(60)
    assert world.notes(2)[STATUS] == "detached"
    world.heartbeat("member-1")
    assert world.notes(2) == KEPT
    made_before = world.claims()[2]["metadata"]["uid"]
    world.run(600)
    world.arrives("member-1")
    world.run(120)
    assert world.whole("seed", "member-1", "member-2")
    assert world.claims()[2]["metadata"]["uid"] != made_before


@pytest.mark.parametrize("primary", ["moves", "is not known"])
def test_the_replaced_node_had_the_primary(world: Cluster, primary: str) -> None:
    """Its copy is a copy like any other once another one has taken over."""
    world.lose("seed")
    if primary == "is not known":
        world.objects[CLUSTER]["status"] |= {"currentPrimary": None, "targetPrimary": None}
    before = copies_of.deepcopy(world.claims())
    world.others = True  # the seed is the one that is gone: another one acts
    world.heartbeat("seed")
    assert world.owed == {"seed"} and world.claims() == before
    world.objects[CLUSTER]["status"] |= dict.fromkeys(("currentPrimary", "targetPrimary"), _name(2))
    world.heartbeat()
    assert not world.owed and world.notes(1) == KEPT
    world.run(120)
    assert world.running() == {2: "member-1", 3: "member-2"}


def test_a_demoted_member_leaves_no_place(world: Cluster) -> None:
    """The database is to have fewer copies: the claim goes with the node, as before."""
    world.objects[CLUSTER]["spec"]["instances"] = 2
    world.heartbeat("member-1")
    assert sorted(world.claims()) == [1, 3] and world.log.lines == []
    world.run(120)
    assert world.whole("seed", "member-2")


def _five(world: Cluster) -> None:
    for copy in (4, 5):
        world.arrives(f"member-{copy - 1}")
        world._claim(copy, f"member-{copy - 1}", "ready")
        world.holds[copy] = 1
        world._pod(copy)
    world.objects[CLUSTER]["spec"]["instances"] = 5
    world.operator()
    assert len(world.running()) == 5


@pytest.mark.parametrize("asked", ["at once", "later"])
def test_two_of_five_go_and_one_is_replaced(world: Cluster, asked: str) -> None:
    """One place less is kept, not none: the operator would ask for the other copy at
    once, and no node is free for it."""
    _five(world)
    if asked == "at once":
        world.objects[CLUSTER]["spec"]["instances"] = 4
    world.heartbeat("member-1", "member-3")
    world.run(60)
    if asked == "later":
        assert (world.notes(2), world.notes(4)) == (KEPT, KEPT)
        world.objects[CLUSTER]["spec"]["instances"] = 4
        world.run(60)
    assert len(world.claims()) == 4 and not world.jobs()
    assert [world.notes(copy) for copy in world.claims()].count(KEPT) == 1
    assert "new_copy_waits_for_a_node" not in world.log.events
    world.next_look = 10**6
    world.restarts("member-2")
    world.run(60)
    assert sorted(world.on()) == ["member-2", "member-4", "seed"] and _one_volume_each(world)
    world.next_look = 0
    world.arrives(NEW)
    world.run(120)
    assert world.whole("member-2", "member-4", NEW, "seed")


def test_the_place_is_kept_beside_a_claim_that_is_on_its_way_out(world: Cluster) -> None:
    """One member was demoted a moment ago, and its claim still waits for its pod."""
    _five(world)
    world.objects[CLUSTER]["spec"]["instances"] = 4
    world.claims()[5]["metadata"]["deletionTimestamp"] = world._stamp()
    world.heartbeat("member-1", "member-4")
    assert world.notes(2) == KEPT and world.notes(5) == {STATUS: "ready"}


def test_fewer_copies_than_wanted_give_up_no_place(world: Cluster) -> None:
    """Three of five are replaced, and somebody has deleted the claim of one of them."""
    _five(world)
    world.heartbeat("member-1", "member-2", "member-3")
    world.gives_up(4)
    world.run(600)
    assert [copy for copy in world.claims() if world.notes(copy) == KEPT] == [2, 3]
    assert "new_copy_no_longer_waits" not in world.log.events


@pytest.mark.parametrize("part", ["PATCH", "DELETE /api/v1/namespaces/spatium/pods"])
def test_a_lost_copys_place_that_could_not_be_kept(world: Cluster, part: str) -> None:
    """The kube API fails, or the claim has changed: the next heartbeat goes on with it.
    Its pod stays until the claim is marked, or the operator would start the next one."""
    world.fails = part
    world.heartbeat("member-1")
    assert world.owed == {"member-1"}
    assert world.notes(2) == ({STATUS: "ready"} if part == "PATCH" else KEPT)
    assert "deletionTimestamp" not in world.pods()[2]["metadata"]
    world.fails = ""
    world.heartbeat()
    assert not world.owed and world.notes(2) == KEPT
    assert "deletionTimestamp" in world.pods()[2]["metadata"]
    world.run(60)
    assert world.running() == {1: "seed", 3: "member-2"} and 2 not in world.pods()


@pytest.mark.parametrize("finished", [True, False], ids=["finished", "unfinished"])
def test_the_job_that_made_the_lost_copy_goes_first(world: Cluster, finished: bool) -> None:
    """The operator keeps a finished one until the database is whole, and marks the claim
    as ready again for as long as it is there."""
    world.job(2, finished=finished)
    claims = [world.claims()[2]]
    assert postgres_lost_copy.keep_the_place(world.log, claims)
    assert not world.jobs() and world.notes(2) == KEPT
    assert [what.split()[0] for what in world.writes] == ["DELETE", "PATCH"]
    world.writes.clear()
    assert postgres_lost_copy.keep_the_place(world.log, claims) and not world.writes


def test_nor_does_it_hold_the_place_for_ever(world: Cluster) -> None:
    world.job(2, finished=True)
    world.lose("member-1")
    world.heartbeat("member-1")
    world.run(120)
    assert world.notes(2) == KEPT and not world.jobs() and 2 not in world.pods()
    world.arrives(NEW)
    world.run(120)
    assert world.whole("member-2", NEW, "seed")


def test_a_claim_that_an_older_version_deleted_goes(world: Cluster) -> None:
    """Between the two versions, and its pod is still there: it keeps no place."""
    world.lose("member-1")
    world.claims()[2]["metadata"]["deletionTimestamp"] = world._stamp()
    world.others = True
    before = copies_of.deepcopy(world.claims()[2])
    found = RECLAIM(
        evicted_nodes={"member-1"},
        keep_place=partial(postgres_lost_copy.keep_the_place, world.log),
    )
    assert (found.terminating, found.reclaimed, found.error) == ([_name(2)], [], None)
    assert world.claims()[2] == before and world.log.lines == []


# A second copy is there already: from before this version.


def _second_copy(world: Cluster, lost: int, live: int) -> tuple[int, int]:
    """``live``'s node was free for a moment. The copy that runs there, and the one
    that waits."""
    world.next_look = 10**6
    world.replaced(NODES[lost])
    world.restarts(NODES[live])
    world.run(60)
    world.writes_a_row()
    [node] = [node for node in world.nodes() if node == NODES[live]]
    [waits] = [copy for copy, pod in world.pods().items() if pod["status"]["phase"] == "Pending"]
    assert {world.volume_on(waits), world.volume_on(world.on()[node])} == {node}
    assert {waits, world.on()[node]} == {lost, live}
    world.next_look = 0
    return world.on()[node], waits


# The new copy has the number of the lost one, and the lower number starts first.
FORMS = [pytest.param(3, 2, id="the new one waits"), pytest.param(2, 3, id="the older one waits")]


@pytest.mark.parametrize(("lost", "live"), FORMS)
def test_of_two_copies_on_a_node_the_one_that_waits_is_set_aside(
    world: Cluster, lost: int, live: int
) -> None:
    runs, waits = _second_copy(world, lost, live)
    world.run(5)
    [(event, fields)] = world.log.lines
    assert (event, fields["copy"], fields["running"]) == (
        "second_copy_set_aside",
        _name(waits),
        _name(runs),
    )
    assert (world.notes(waits), world.notes(runs)) == (SECOND, {STATUS: "ready"})
    # The console is told which one, where, and what runs there.
    assert appliance_state.postgres_instances == [
        {"instance": _name(waits), "verdict": EXTRA, "node": NODES[live], "beside": _name(runs)}
    ]
    # From now on each node starts the copy that ran there last.
    for node in ("seed", NODES[live]) * 2:
        world.writes_a_row()
        world.restarts(node)
        world.run(120)
        assert world.on() == {"seed": 1, NODES[live]: runs}
        assert world.holds[world.primary()] == world.changes
    # Nobody but a person gives it up, or starts it again: not even when there is room.
    world.arrives(NEW)
    world.run(3600)
    assert world.notes(waits) == SECOND and world.holds[waits] < world.changes
    assert world.log.events == ["second_copy_set_aside"]
    world.gives_up(waits)
    world.run(60)
    assert world.whole("seed", NODES[live], NEW)
    assert appliance_state.postgres_instances == []


def _it_went_back(world: Cluster) -> tuple[int, int, int]:
    """The old copy on member-1 is the primary, the newest waits beside it. The copies:
    the newest, that old one, and the seed's, which went back as well."""
    newest, old = _second_copy(world, 2, 3)
    world.next_look = 10**6
    world.restarts("seed")
    world.run(60)
    assert world.running() == {newest: "member-2"}  # the last with everything
    world.writes_a_row()
    # The next reboot, and this time the scheduler takes the other one first.
    world.restarts("member-2")
    world.objects[f"{NS}/pods/{_name(newest)}"]["status"]["phase"] = "Pending"
    world.objects[f"{NS}/pods/{_name(newest)}"]["spec"].pop("nodeName")
    world.objects[f"{NS}/pods/{_name(newest)}"] = world.objects.pop(f"{NS}/pods/{_name(newest)}")
    world.run(60)
    assert world.primary() == old and world.holds[old] < world.changes
    world.next_look = 0
    return newest, old, 1


def test_when_the_data_has_gone_back_already_the_newest_copy_is_kept(world: Cluster) -> None:
    newest, old, _ = _it_went_back(world)
    world.run(60)
    assert world.log.events == ["second_copy_set_aside"]
    assert world.notes(newest) == SECOND
    assert world.holds[newest] == world.changes > world.holds[old]
    [told] = appliance_state.postgres_instances
    assert (told["instance"], told["beside"]) == (_name(newest), _name(old))
    assert not [line for line in world.writes if line.startswith("DELETE") and "join" not in line][
        1:
    ]  # its waiting pod, and no claim


@pytest.mark.parametrize("operator", ["told to wait", "goes on"])
def test_a_person_can_bring_the_newest_copy_back(world: Cluster, operator: str) -> None:
    """As docs/TROUBLESHOOTING.md says: the ones that went back are set aside by hand,
    without a note, and then the newest is in use again. The supervisors look on."""
    newest, *older = _it_went_back(world)
    world.run(60)
    cluster = world.objects[CLUSTER]
    if operator == "told to wait":
        cluster["metadata"]["annotations"] = {"cnpg.io/reconciliationLoop": "disabled"}
    for copy in older:
        world.notes(copy)[STATUS] = "detached"
        world._changed(world.claims()[copy])
        world.look()
    world.notes(newest)[STATUS] = "ready"  # and here the old note is forgotten
    world._changed(world.claims()[newest])
    world.look()
    world.look()
    cluster["status"] |= dict.fromkeys(("currentPrimary", "targetPrimary"), _name(newest))
    for copy in older:
        world.objects.pop(f"{NS}/pods/{_name(copy)}", None)
    cluster["metadata"].pop("annotations", None)
    world.run(60)
    assert world.primary() == newest and world.holds[newest] == world.changes
    assert world.running() == {newest: "member-2"}
    assert {told["instance"] for told in appliance_state.postgres_instances} == set(
        map(_name, older)
    )
    # Then the old ones are deleted, one new copy is made, and one waits for the new box.
    for copy in older:
        world.gives_up(copy)
    world.run(180)
    world.arrives(NEW)
    world.run(180)
    assert world.on().keys() == {"seed", "member-2", NEW}
    # It is an ordinary copy from now on: the old note does not keep it aside.
    world.objects[CLUSTER]["status"] |= dict.fromkeys(("currentPrimary", "targetPrimary"), _name(1))
    world.lose("member-2")
    world.run(postgres_lost_copy.LOST_AFTER_S)
    world.restarts(NEW)
    world.run(60)
    assert world.notes(newest) == {STATUS: "detached", SET_ASIDE: "ready"}
    world.back("member-2")
    world.run(120)
    assert world.whole("seed", "member-2", NEW)


def test_of_two_that_both_wait_none_is_set_aside(world: Cluster) -> None:
    """Which one is it to be? The next look knows."""
    runs, _ = _second_copy(world, 2, 3)
    world.node("member-2")["spec"] = {"taints": [{"key": "x", "effect": "NoSchedule"}]}
    world.pods()[runs]["spec"].pop("nodeName")
    world.pods()[runs]["status"] = {"phase": "Pending"}
    world.look()
    assert world.log.lines == [] and world.writes == []
    del world.node("member-2")["spec"]
    world.run(60)
    assert world.log.events == ["second_copy_set_aside"]


def test_two_that_both_run_on_one_node_are_left_alone(world: Cluster) -> None:
    """From before the anti-affinity was required (#590)."""
    _, other = _second_copy(world, 2, 3)
    world.pods()[other]["spec"]["nodeName"] = "member-2"
    world.pods()[other]["status"] = {"phase": "Running", "conditions": READY}
    world.restarts("seed")
    world.look()
    assert world.log.lines == [] and world.writes == []


@pytest.mark.parametrize("removed", [False, True], ids=["its pod runs there", "or waits"])
def test_one_set_aside_by_hand_holds_nobody_up(world: Cluster, removed: bool) -> None:
    """On a lost node. The operator would wait for its pod, and start no other copy."""
    world.lose("member-1")
    if removed:  # by force, and the operator has made the next one
        del world.objects[f"{NS}/pods/{_name(2)}"]
        world.operator()
        assert world.pods()[2]["status"]["phase"] == "Pending"
    world.notes(2)[STATUS] = "detached"
    world.run(postgres_lost_copy.LOST_AFTER_S)
    world.restarts("member-2")
    world.run(60)
    assert world.running() == {1: "seed", 3: "member-2"}
    world.back("member-1")
    world.run(120)
    assert world.running() == {1: "seed", 3: "member-2"}
    assert world.notes(2) == {STATUS: "detached"}


def test_the_second_copy_on_a_node_that_is_lost(world: Cluster) -> None:
    """Off before anybody had a look. The one that ran there is the lost copy, which
    goes on once the node is back. The other one is not."""
    runs, waits = _second_copy(world, 2, 3)
    world.lose("member-2")
    world.look()
    assert world.notes(waits) == SECOND
    world.run(postgres_lost_copy.LOST_AFTER_S)
    world.restarts("seed")
    world.run(60)
    assert world.running() == {1: "seed"}
    assert world.notes(runs) == {STATUS: "detached", SET_ASIDE: "ready"}
    world.back("member-2")
    world.run(120)
    assert world.running() == {1: "seed", runs: "member-2"}
    assert (world.notes(waits), world.notes(runs)) == (SECOND, {STATUS: "ready"})


def test_notes_that_were_left_over_do_not_count(world: Cluster) -> None:
    """On copies that a person has put into use again, by their status alone."""
    for copy in (2, 3):
        world.notes(copy).update({SET_ASIDE: "initializing", STAYS_ASIDE: EXTRA})
    world.lose("member-1")
    world.run(postgres_lost_copy.LOST_AFTER_S)
    world.restarts("member-2")
    world.run(60)
    assert world.running() == {1: "seed", 3: "member-2"}
    assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "ready"}
    world.back("member-1")
    world.run(120)
    assert world.running() == {1: "seed", 2: "member-1", 3: "member-2"}


@pytest.mark.parametrize("what", ["second copy", "new copy", "lost copy"])
def test_a_supervisor_with_6562_alone_gives_none_of_them_back(world: Cluster, what: str) -> None:
    """On another member while they are renewed, or on all of them after a rollback. It
    acts on a copy that is set aside by one note only, and none of them has that."""
    if what == "second copy":
        _, copy = _second_copy(world, 2, 3)
        world.notes(copy)[SET_ASIDE] = "ready"  # left over
        world.look()
    elif what == "new copy":
        world.replaced("member-1")  # its Job waits for a node
        world.look()
        copy = 2
    else:
        world.lose("member-1")
        world.run(postgres_lost_copy.LOST_AFTER_S)
        world.restarts("member-2")
        world.run(60)
        assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "ready"}
        world.heartbeat("member-1")  # and then it is replaced
        copy = 2
    assert world.notes(copy) == (SECOND if what == "second copy" else KEPT)
    assert SET_ASIDE not in world.notes(copy)


# The place of a new copy.


def test_what_a_new_copy_without_a_node_looks_like(world: Cluster) -> None:
    world.replaced("member-1")
    assert sorted(world.jobs()) == [2]
    world.look()
    [(event, fields)] = world.log.lines
    assert (event, fields["copy"], fields["node"]) == ("new_copy_waits_for_a_node", _name(2), None)
    assert (world.notes(2), world.jobs()) == (KEPT, {})
    assert world.writes == ["PATCH 2", "DELETE 2-join"]
    told = {"instance": _name(2), "verdict": NO_NODE}
    assert appliance_state.postgres_instances == [told]
    world.run(3600)
    assert len(world.log.lines) == 1 and len(world.writes) == 2
    # Its claim goes, and the operator makes the next one with a Job of its own.
    world.arrives(NEW)
    world.look()
    assert world.log.events[1:] == ["new_copy_no_longer_waits"]
    assert (world.writes[2:], sorted(world.jobs())) == (["DELETE 2"], [2])
    world.run(60)
    assert world.whole("seed", "member-2", NEW)
    assert appliance_state.postgres_instances == []


@pytest.mark.parametrize("name", ["member-1", NEW])
def test_the_new_box_has_the_old_name_or_a_new_one(world: Cluster, name: str) -> None:
    world.replaced("member-1")
    world.run(60)
    world.arrives(name)
    world.run(90)
    assert world.whole("seed", "member-2", name)


def _held_back(world: Cluster, by: str) -> Callable[[], None]:
    """The new box is in the cluster, and not ready for a copy. What ends that."""
    node = world.node(NEW)
    if by == "not Ready":
        world._node(NEW, "False")
        return lambda: world._node(NEW, "True")
    if by == "no label yet":
        del node["metadata"]["labels"][MEMBER]
        return lambda: node["metadata"]["labels"].setdefault(MEMBER, "true")
    key = "unschedulable" if by == "cordoned" else "not-ready"
    node["spec"] = {"taints": [{"key": f"node.kubernetes.io/{key}", "effect": "NoSchedule"}]}
    return lambda: node.pop("spec")


HELD_BACK = pytest.mark.parametrize("by", ["not Ready", "no label yet", "cordoned", "tainted"])


@HELD_BACK
def test_a_node_on_its_way_up_is_waited_for(world: Cluster, by: str) -> None:
    """While a cluster forms, after a promote, and when the new box is there at once,
    the Job is a little early. That costs nothing."""
    world.arrives(NEW)
    ready = _held_back(world, by)
    world.replaced("member-1")
    world.run(COMING_WITHIN_S - 5)
    assert world.log.lines == [] and sorted(world.jobs()) == [2]
    ready()
    world.run(35)
    assert world.whole("seed", "member-2", NEW)
    assert world.log.lines == [] and world.writes == []


@HELD_BACK
def test_but_not_for_ever(world: Cluster, by: str) -> None:
    world.arrives(NEW)
    ready = _held_back(world, by)
    world.replaced("member-1")
    world.run(COMING_WITHIN_S + 600)
    assert world.log.events == ["new_copy_waits_for_a_node"]
    assert (world.notes(2), world.jobs()) == (KEPT, {})
    world.restarts("member-2")
    world.run(60)
    assert world.running() == {1: "seed", 3: "member-2"}
    ready()
    world.run(90)
    assert world.whole("seed", "member-2", NEW)


def test_a_job_that_cannot_be_placed_holds_no_live_copy_up_for_long(world: Cluster) -> None:
    """A node is free, and the scheduler does not take it, for want of memory say."""
    world.arrives(NEW)
    world.node(NEW)["spec"] = {"taints": [{"key": "example.com/full", "effect": "NoSchedule"}]}
    world.replaced("member-1")
    world.run(COMING_WITHIN_S - 5)
    assert world.log.lines == [] and world.writes == []
    world.restarts("member-2")
    world.run(COMING_WITHIN_S + 60)
    assert sorted(world.on()) == ["member-2", "seed"]
    del world.node(NEW)["spec"]
    world.run(COMING_WITHIN_S + 60)
    assert world.whole("seed", "member-2", NEW)


def test_a_copy_that_is_made_on_a_live_node_is_stopped(world: Cluster) -> None:
    """A large database, and the reboot came first."""
    world.copying_s = 3600
    world.next_look = 200
    world.replaced("member-1")
    world.restarts("member-2")
    world.run(30)
    assert (world.volume_on(2), world.running()) == ("member-2", {1: "seed"})
    world.next_look = 0
    world.run(60)
    [(event, fields)] = world.log.lines
    assert (event, fields["node"]) == ("new_copy_waits_for_a_node", "member-2")
    assert world.running() == {1: "seed", 3: "member-2"}
    assert (world.notes(2), world.jobs()) == (KEPT, {})
    world.copying_s = 25
    world.arrives(NEW)
    world.run(90)
    assert world.whole("seed", "member-2", NEW)


def test_a_place_that_is_kept_takes_no_node(world: Cluster) -> None:
    """The copy was begun beside another one, and that one is then given up: broken, and
    somebody deleted it. So there is a node."""
    world.copying_s, world.next_look = 3600, 200
    world.replaced("member-1")
    world.restarts("member-2")
    world.next_look = 0
    world.run(60)
    assert (world.volume_on(2), world.notes(2)) == ("member-2", KEPT)
    world.gives_up(3)
    world.copying_s = 25
    world.run(180)
    assert world.on().keys() == {"seed", "member-2"}
    assert world.holds == dict.fromkeys([1, 2, 3], world.changes)


def test_a_copy_that_is_made_on_its_own_node_goes_on(world: Cluster) -> None:
    world.copying_s = 3600
    world.replaced("member-1")
    world.arrives(NEW)
    world.run(3500)
    assert world.volume_on(2) == NEW and sorted(world.jobs()) == [2]
    assert world.log.lines == [] and world.writes == []
    world.run(130)
    assert world.whole("seed", "member-2", NEW)


@pytest.mark.parametrize("then", ["it comes back", "it is replaced"])
def test_a_node_that_is_lost_while_its_copy_is_being_made(world: Cluster, then: str) -> None:
    """Such a copy is set aside like any other lost one, but never was a whole one: it is
    made anew, on that node or on the next box, and a live one does not wait for it."""
    world.lose("member-1")
    world.heartbeat("member-1")
    world.run(60)
    world.copying_s = 3600
    world.arrives(NEW)
    world.run(60)
    assert (world.volume_on(2), sorted(world.jobs())) == (NEW, [2])
    world.lose(NEW)
    world.run(postgres_lost_copy.LOST_AFTER_S)
    world.restarts("member-2")
    world.run(60)
    assert world.running() == {1: "seed", 3: "member-2"}
    assert world.notes(2) == {STATUS: "detached", SET_ASIDE: "initializing"}
    world.writes_a_row()
    world.copying_s = 25
    box = NEW
    if then == "it comes back":
        world.back(NEW)
        world.run(postgres_lost_copy.BACK_AFTER_S)
    else:
        world.heartbeat(NEW)
        assert world.notes(2) == KEPT
        box = "member-8"
        world.arrives(box)
    world.restarts("member-2")
    world.run(180)
    assert world.whole("seed", "member-2", box)


def test_the_claim_goes_after_the_pod_that_uses_it(world: Cluster) -> None:
    """Else it goes later, and the operator's next Job has none (#6439)."""
    world.replaced("member-1")
    world.look()
    world._waiting_pod(f"{_name(2)}-join-x", 2, **{"cnpg.io/jobRole": "join"})
    world.arrives(NEW)
    world.node(NEW)["spec"] = {"taints": [{"key": "example.com/x", "effect": "NoSchedule"}]}
    world.look()
    assert world.notes(2) == KEPT
    del world.objects[f"{NS}/pods/{_name(2)}-join-x"]
    world.look()
    assert world.log.events[1:] == ["new_copy_no_longer_waits"]


def test_two_replaced_of_five(world: Cluster) -> None:
    _five(world)
    world.replaced("member-1")
    world.replaced("member-3")
    world.run(120)
    # The operator goes on to the second one once it has the first.
    assert (world.notes(2), sorted(world.claims()), world.jobs()) == (KEPT, [1, 2, 3, 5], {})
    live = ["member-2", "member-4", "seed"]
    for node in live:
        world.writes_a_row()
        world.restarts(node)
        world.run(60)
        assert sorted(world.on()) == live
    # One box: one copy is made on it, and now the other one has no node.
    world.arrives(NEW)
    world.run(300)
    assert world.on().keys() == {*live, NEW}
    assert world.notes(4) == KEPT and 4 not in world.jobs()
    world.arrives("member-8")
    world.run(120)
    assert world.whole(*live, NEW, "member-8")


# What it leaves alone.


@pytest.mark.parametrize("placed", [False, True], ids=["waits", "beside a copy"])
@pytest.mark.parametrize(
    "role", ["initdb", "import", "pgbasebackup", "full-recovery", "snapshot-recovery", ""]
)
def test_only_the_job_of_a_new_copy_is_stopped(world: Cluster, role: str, placed: bool) -> None:
    """The first copy of a fresh install and one from a backup or an import can wait for
    a node too, and there is no other copy of what they make."""
    world.replaced("member-1")
    world.jobs()[2]["metadata"]["labels"]["cnpg.io/jobRole"] = role
    world.copying_s = 10**6
    if placed:
        world.next_look = 200
        world.restarts("member-2")
        world.run(5)
        assert world.volume_on(2) == "member-2"
        world.next_look = 0
    world.run(600)
    assert world.log.lines == [] and world.writes == []


def test_nor_one_with_another_job_beside_it(world: Cluster) -> None:
    world.replaced("member-1")
    other = copies_of.deepcopy(world.jobs()[2])
    other["metadata"]["labels"]["cnpg.io/jobRole"] = "full-recovery"
    world.objects[f"{JOBS}/{_name(2)}"] = other
    postgres_lost_copy.let_the_live_copies_start(world.log, world.now)
    assert world.log.lines == [] and world.writes == []


@pytest.mark.parametrize("state", ["installed", "restored", "being deleted", "hibernated"])
def test_a_database_that_is_not_up_yet_is_left_alone(world: Cluster, state: str) -> None:
    world.replaced("member-1")
    cluster = world.objects[CLUSTER]
    if state == "installed":
        cluster["status"] = {}
    elif state == "restored":
        cluster["status"] = {"targetPrimary": _name(1)}
    elif state == "being deleted":
        cluster["metadata"]["deletionTimestamp"] = world._stamp()
    else:
        cluster["metadata"]["annotations"] = {"cnpg.io/hibernation": "on"}
    world.look()
    assert world.log.lines == [] and world.writes == []


@pytest.mark.parametrize("which", ["currentPrimary", "targetPrimary"])
def test_the_primary_is_never_the_second_copy(world: Cluster, which: str) -> None:
    _, waits = _second_copy(world, 2, 3)
    world.objects[CLUSTER]["status"][which] = _name(waits)
    log = Log()
    postgres_lost_copy.let_the_live_copies_start(log, world.now)
    assert log.lines == [] and world.writes == []


@pytest.mark.parametrize("which", ["currentPrimary", "targetPrimary"])
def test_nor_one_that_keeps_a_place(world: Cluster, which: str) -> None:
    world.replaced("member-1")
    world.objects[CLUSTER]["status"][which] = _name(2)
    log = Log()
    postgres_lost_copy.let_the_live_copies_start(log, world.now)
    assert log.lines == [] and world.writes == []


def test_a_copy_that_was_set_aside_by_hand_stays_aside(world: Cluster) -> None:
    """Without a note. It is named like a second one, and nothing starts it."""
    runs, waits = _second_copy(world, 2, 3)
    world.notes(waits)[STATUS] = "detached"
    world._changed(world.claims()[waits])
    world.run(30)
    assert world.notes(waits) == {STATUS: "detached"} and waits not in world.pods()
    [told] = appliance_state.postgres_instances
    assert (told["instance"], told["verdict"]) == (_name(waits), EXTRA)
    world.run(3600)
    assert world.notes(waits) == {STATUS: "detached"}
    assert world.running() == {1: "seed", runs: "member-2"}


# A database that is made smaller.


def test_a_demote_gives_up_the_place_and_no_copy(world: Cluster) -> None:
    world.replaced("member-1")
    world.look()
    world.objects[CLUSTER]["spec"]["instances"] = 2
    world.run(30)
    assert world.log.events[1:] == ["new_copy_no_longer_waits"]
    assert world.whole("seed", "member-2")


def test_a_demote_beside_a_second_copy_gives_up_no_copy(world: Cluster) -> None:
    """The operator counts it, sees one too many, and would give up one that runs; it
    does not while one that it counts does not answer."""
    runs, waits = _second_copy(world, 2, 3)
    world.look()
    world.objects[CLUSTER]["spec"]["instances"] = 2
    world.run(600)
    assert sorted(world.claims()) == [1, 2, 3]
    assert world.running() == {1: "seed", runs: "member-2"}
    # The member with the two leaves: both claims go with its Node.
    del world.objects["/api/v1/nodes/member-2"]
    world.objects[CLUSTER]["spec"]["instances"] = 1
    for copy in (runs, waits):
        world.gives_up(copy)
    world.run(60)
    assert world.whole("seed")


# The older repairs, which read the same claims.


def _repairs(world: Cluster) -> list[Any]:
    """Each of them for a quarter of an hour, on the node that may act."""
    world.objects[CLUSTER]["status"]["readyInstances"] = len(world.running())
    first: dict[str, Any] = {}
    second: dict[str, Any] = {}
    out: list[Any] = []
    actor = min(name for name in world.nodes() if world._is_ready(name))
    for now in range(0, 900, 30):
        found = k8s_api.repair_join_blocked_primary(first, now=now, node_name=actor)
        out += [found.deleted_job, *found.deleted_claims, found.error]
        gone = k8s_api.delete_claimless_replica_job(second, now=now, node_name=actor)
        out += [*gone.finished, gone.deleted and gone.job, gone.error]
        keep = partial(postgres_lost_copy.keep_the_place, world.log)
        swept = RECLAIM(evicted_nodes={"member-1"}, keep_place=keep)
        out += [*swept.reclaimed, *swept.deferred, swept.error]
    return [what for what in out if what]


@pytest.mark.parametrize(
    "state", ["place kept", "no node", "stopped on a live node", "second copy"]
)
def test_the_older_repairs_undo_nothing(world: Cluster, state: str) -> None:
    if state == "second copy":
        _second_copy(world, 2, 3)
    elif state == "place kept":
        world.lose("member-1")
        world.heartbeat("member-1")
    else:
        world.replaced("member-1")
        if state != "no node":
            world.copying_s, world.next_look = 3600, 200
            world.restarts("member-2")
            world.run(5)
    world.next_look = 0
    world.run(60)
    assert len(appliance_state.postgres_instances) == 1
    before = copies_of.deepcopy(world.claims())
    assert _repairs(world) == []
    assert world.claims() == before


@pytest.mark.parametrize("trouble", ["a claim without a Job", "a Job without a claim"])
def test_and_what_they_repair_is_left_to_them(world: Cluster, trouble: str) -> None:
    world.replaced("member-1")
    if trouble == "a claim without a Job":
        del world.objects[f"{JOBS}/{_name(2)}-join"]
        del world.objects[f"{NS}/pods/{_name(2)}-join-x"]
    else:
        template = {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": _name(2)}}]}}
        world.jobs()[2]["spec"] = {"template": template}
        del world.objects[f"{NS}/persistentvolumeclaims/{_name(2)}"]
    world.arrives(NEW)
    postgres_lost_copy.let_the_live_copies_start(world.log, world.now)
    assert world.log.lines == [] and world.writes == []
    world.others = True
    [gone] = _repairs(world)
    assert gone == (_name(2) if trouble == "a claim without a Job" else f"{_name(2)}-join")
    world.run(60)
    assert world.whole("seed", "member-2", NEW)


def test_the_replaced_node_had_two_copies(world: Cluster) -> None:
    """Now both only keep a place, and neither is a second copy any more."""
    _second_copy(world, 2, 3)
    world.run(30)
    world.lose("member-2")
    world.heartbeat("member-2")
    world.run(60)
    assert (world.notes(2), world.notes(3)) == (KEPT, KEPT) and not world.jobs()
    world.restarts("seed")
    world.run(30)
    assert world.on() == {"seed": 1}
    world.arrives("member-1")
    world.run(120)
    assert sorted(world.on()) == ["member-1", "seed"] and _one_volume_each(world)
    world.arrives(NEW)
    world.run(120)
    assert world.whole("member-1", NEW, "seed")


def test_a_primary_that_waits_for_the_job_is_back_at_once(world: Cluster) -> None:
    """#6325, one node left: its repair takes five minutes."""
    world.objects[CLUSTER]["spec"]["instances"] = 2
    world.replaced("member-1")
    world.gives_up(3)
    del world.objects["/api/v1/nodes/member-2"]
    world.restarts("seed")
    world.run(30)
    assert world.running() == {1: "seed"}


def test_every_member_tells_the_console(world: Cluster, monkeypatch: pytest.MonkeyPatch) -> None:
    def told() -> Any:
        return appliance_state.collect()["cluster_health"].get("postgres_instances")

    world.replaced("member-1")
    assert told() is None
    world.look()
    assert told() == [{"instance": _name(2), "verdict": NO_NODE}]
    # What the last look found stands while the next one fails.
    world.fails = "/pods"
    world.look()
    assert told() == [{"instance": _name(2), "verdict": NO_NODE}]
    # One that is no member any more has nothing to tell.
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: False)
    world.look()
    assert told() is None


# Changes that fail, or come too late.


@pytest.mark.parametrize(
    ("part", "claim"),
    [
        ("PATCH /api/v1/namespaces/spatium/pers", {STATUS: "initializing"}),
        ("DELETE /apis/batch/v1/namespaces/spatium/jobs", KEPT),
    ],
)
def test_a_place_that_could_not_be_kept_is_kept_on_the_next_pass(
    world: Cluster, part: str, claim: dict
) -> None:
    world.replaced("member-1")
    world.fails = part
    world.look()
    assert (world.notes(2), sorted(world.jobs())) == (claim, [2])
    world.fails = ""
    world.look()
    assert (world.notes(2), world.jobs()) == (KEPT, {})


def test_a_second_copys_pod_that_could_not_be_deleted_is_on_the_next_pass(world: Cluster) -> None:
    """Else it could get the node when that reboots."""
    runs, waits = _second_copy(world, 2, 3)
    world.fails = "DELETE /api/v1/namespaces/spatium/pods"
    world.look()
    assert world.log.events == ["live_copy_waits"]
    assert world.notes(waits) == SECOND and waits in world.pods()
    world.fails = ""
    world._node("member-2", "Unknown")
    world.pods()[runs]["status"]["phase"] = "Succeeded"
    world.look()
    assert waits not in world.pods()


def test_a_place_that_could_not_be_given_up_is_on_the_next_pass(world: Cluster) -> None:
    world.replaced("member-1")
    world.look()
    world.run(5)
    world.arrives(NEW)
    world.fails = "DELETE /api/v1/namespaces/spatium/persistentvolumeclaims"
    world.look()
    assert world.log.events[1:] == ["live_copy_waits"] and world.notes(2) == KEPT
    world.fails = ""
    world.run(60)
    assert world.whole("seed", "member-2", NEW)


def test_a_copy_that_was_finished_meanwhile_is_used(world: Cluster) -> None:
    """Between the look and the delete. The operator marks its claim ready."""
    world.copying_s, world.next_look = 3600, 200
    world.replaced("member-1")
    world.arrives(NEW)
    world.run(5)
    assert world.volume_on(2) == NEW
    world.arrives("member-1")
    world._volume(2, "member-2")  # as if it was on a live node: it is to be stopped
    del world.objects[f"{NS}/pods/{_name(3)}"]
    request = world.request

    def finishes_first(method: str, path: str, **kw: Any) -> Any:
        if method == "DELETE" and "/jobs/" in path:
            world.jobs()[2]["status"] = {"succeeded": 1}
            world._changed(world.jobs()[2])
            world.request = request  # type: ignore[method-assign]
        return request(method, path, **kw)

    world.request = finishes_first  # type: ignore[method-assign]
    postgres_lost_copy.let_the_live_copies_start(world.log, world.now)
    assert world.notes(2) == KEPT and sorted(world.jobs()) == [2]
    del world.objects[f"{NS}/pods/{_name(2)}-join-x"]
    postgres_lost_copy.let_the_live_copies_start(world.log, world.now)
    assert sorted(world.claims()) == [1, 2, 3] and sorted(world.jobs()) == [2]


@pytest.mark.parametrize("what", ["keep", "give up", "second copy"])
def test_two_members_at_once(world: Cluster, monkeypatch: pytest.MonkeyPatch, what: str) -> None:
    """The second one has read everything before the first one changed it."""
    if what == "second copy":
        _second_copy(world, 2, 3)
    else:
        world.replaced("member-1")
        if what == "give up":
            world.look()
            world.arrives(NEW)
    world.others = True
    seen: dict[str, Any] = {}
    late = False

    def request(method: str, path: str, **kw: Any) -> Any:
        if method != "GET":
            return world.request(method, path, **kw) if late else (409, b"")
        if not late:
            seen[path] = world.request(method, path, **kw)
        return seen[path] if path in seen else world.request(method, path, **kw)

    monkeypatch.setattr(k8s_api, "_request", request)
    postgres_lost_copy.let_the_live_copies_start(Log(), world.now)
    monkeypatch.setattr(k8s_api, "_request", world.request)
    world.look()
    before = copies_of.deepcopy(world.objects)
    late = True
    monkeypatch.setattr(k8s_api, "_request", request)
    postgres_lost_copy.let_the_live_copies_start(Log(), world.now)
    assert world.objects == before
