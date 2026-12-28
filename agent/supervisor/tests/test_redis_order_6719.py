"""#6719: a member was replaced, the other one restarted before the replacement was in, and
Redis stayed at two of three copies for good: two volumes on one node, and nothing on the
new one.

The model has what brings this about: the StatefulSet that makes its copies in order, the
scheduler that puts one on a node, the claims with their volumes, and what each copy's
Sentinel says about the master. The two steps of ``redis_order`` and the sweep that frees
the claims of a node that is gone are the real ones.

What must hold: Redis is whole again once every node is there, whichever copy came first; a
copy that runs, one that is about to start and the first one keep their volumes; no volume
goes while there is no node for its copy; and none while its copy may be the master, which
would start empty, and the others would copy that.
"""

from __future__ import annotations

import io
import json
import socket
import threading
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, Self
from urllib.parse import unquote

import pytest

from spatium_supervisor import appliance_state, k8s_api, redis_order

NS = "/api/v1/namespaces/spatium"
CLAIMS = f"{NS}/persistentvolumeclaims"
REDIS = "spatium-control-spatiumddi-redis"
MEMBER = "node-role.kubernetes.io/control-plane"
MOVED = "supervisor.redis.waiting_copy_gets_a_free_node"
FIRST = "supervisor.redis.first_copy_gets_its_node"
FAILED = "supervisor.redis.copy_order_check_failed"
NO_MASTER_YET = "supervisor.redis.no_master_yet"
NO_MASTER = "supervisor.redis.no_master_chosen"


def _address(copy: int | str) -> str:
    """How a Sentinel names a copy, or something else that it names."""
    if isinstance(copy, str):
        return copy
    return f"{REDIS}-{copy}.{REDIS}-headless.spatium.svc.cluster.local"


class Connection:
    """To one Sentinel. It answers with the address of the master it knows."""

    def __init__(self, master: str) -> None:
        self.answer = f"*2\r\n${len(master)}\r\n{master}\r\n$4\r\n6379\r\n"
        self.asked = b""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def sendall(self, data: bytes) -> None:
        self.asked += data

    def makefile(self, **_: Any) -> io.StringIO:
        assert self.asked.lower() == b"sentinel get-master-addr-by-name mymaster\r\n"
        return io.StringIO(self.answer)


class Cluster:
    """Redis on the seed and its members, one copy each."""

    def __init__(self) -> None:
        self.now = datetime(2026, 12, 27, 18, 0, tzinfo=UTC)
        self.version = 100
        self.nodes: dict[str, dict] = {}
        self.pods: dict[int, dict] = {}
        self.claims: dict[int, dict] = {}
        self.at: dict[str, str] = {}  # the volumes, by the node they are on
        self.eager: tuple[int, ...] = ()  # the copies that the scheduler takes first
        self.looks = True  # the supervisors run
        self.remakes = True  # the StatefulSet makes a claim for a copy that has lost its own
        self.master = 0
        self.says: dict[int, int | str | None] = {}  # a Sentinel that names another one
        self.asked: list[int] = []  # the copies whose Sentinels were asked
        self.emptied: list[int] = []  # the copies that started as an empty master
        self.deleted: list[str] = []
        self.reads: list[str] = []
        self.fails = ""
        self.log: list[tuple[str, dict]] = []
        self.replicas = 0

    # What happens to the nodes.

    def forms(self, *names: str) -> None:
        for name in names:
            self.joins(name)
            self.replicas += 1
            self.run(120)

    def joins(self, name: str) -> None:
        self.nodes[name] = self._object(
            name, labels={"kubernetes.io/hostname": name, MEMBER: "true"}
        )
        self.status(name, "True")

    def status(self, name: str, ready: str) -> None:
        self._says(self.nodes[name], "Ready", ready)

    def replaced(self, name: str) -> None:
        """Its Node goes, its pods with it, and the seed frees the claims."""
        del self.nodes[name]
        for ordinal in [n for n, pod in self.pods.items() if self._node_of(pod) == name]:
            del self.pods[ordinal]
        found = k8s_api.reclaim_stranded_redis_storage(name)
        assert found.error is None

    def goes_down(self, name: str) -> None:
        self.status(name, "Unknown")
        for pod in self.pods.values():
            if self._node_of(pod) == name:
                pod["status"]["phase"] = "Succeeded"
                self._says(pod, "Ready", "False")

    def restarts(self, name: str) -> None:
        self.goes_down(name)
        self.run(60)
        self.status(name, "True")

    # The objects.

    def _object(self, name: str, **meta: Any) -> dict:
        self.version += 1
        return {
            "metadata": {
                "name": name,
                "uid": f"uid-{self.version}",
                "resourceVersion": str(self.version),
                **meta,
            },
            "spec": {},
            "status": {"conditions": []},
        }

    def _stamp(self) -> str:
        return self.now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def _says(self, obj: dict, kind: str, status: str) -> None:
        said = obj["status"]["conditions"]
        if any(cond["type"] == kind and cond["status"] == status for cond in said):
            return
        said[:] = [cond for cond in said if cond["type"] != kind]
        said.append({"type": kind, "status": status, "lastTransitionTime": self._stamp()})
        self.version += 1
        obj["metadata"]["resourceVersion"] = str(self.version)

    @staticmethod
    def _node_of(pod: dict) -> str | None:
        return pod["spec"].get("nodeName")

    @staticmethod
    def _is(obj: dict, kind: str) -> bool:
        return any(c["type"] == kind and c["status"] == "True" for c in obj["status"]["conditions"])

    # What Kubernetes does, every five seconds.

    def _statefulset(self) -> None:
        """In order: it goes on to the next copy once this one is Ready."""
        for ordinal in range(self.replicas):
            pod = self.pods.get(ordinal)
            if pod and pod["status"].get("phase") == "Succeeded":
                del self.pods[ordinal]
                pod = None
            name = f"{REDIS}-{ordinal}"
            if ordinal not in self.claims and (self.remakes or not pod):
                self.claims[ordinal] = self._object(f"data-{name}")
            if not pod:
                pod = self.pods[ordinal] = self._object(name)
                mounted = {"persistentVolumeClaim": {"claimName": f"data-{name}"}}
                pod["spec"] = {
                    "nodeSelector": {MEMBER: "true"},
                    "volumes": [{"emptyDir": {}}, mounted],
                }
                pod["status"].update(phase="Pending", podIP=f"10.42.0.{self.version}")
            if not self._is(pod, "Ready"):
                return

    def _fits(self, name: str, node: dict, claim: dict) -> bool:
        volume = claim["spec"].get("volumeName")
        taken = {
            self._node_of(pod) for pod in self.pods.values() if pod["status"]["phase"] == "Running"
        }
        return (
            self._is(node, "Ready")
            and not node["spec"].get("taints")
            and MEMBER in node["metadata"]["labels"]
            and name not in taken
            and (not volume or self.at[volume] == name)
        )

    def _scheduler(self) -> None:
        for ordinal in sorted(self.pods, key=lambda n: (n not in self.eager, n)):
            pod, claim = self.pods[ordinal], self.claims.get(ordinal)
            if self._node_of(pod) or pod["status"]["phase"] != "Pending":
                continue
            nodes = sorted(
                name for name, node in self.nodes.items() if claim and self._fits(name, node, claim)
            )
            self._says(pod, "PodScheduled", "True" if nodes else "False")
            if claim and nodes:
                if ordinal == self.master and self.on() and "volumeName" not in claim["spec"]:
                    self.emptied.append(ordinal)
                pod["spec"]["nodeName"] = nodes[0]
                pod["status"]["phase"] = "Running"
                volume = claim["spec"].setdefault("volumeName", f"pv-{claim['metadata']['uid']}")
                self.at[volume] = nodes[0]
                self._says(pod, "Ready", "True")

    def run(self, seconds: int) -> None:
        for _ in range(0, seconds, 5):
            self.now += timedelta(seconds=5)
            self._statefulset()
            self._scheduler()
            # Each member looks every 30 seconds, and not all of them in the same one.
            if self.looks and self.now.second % 30 in range(0, 5 * len(self.nodes), 5):
                self.look()

    # The supervisors, and the part of the kube API and the Sentinels that they use.

    def connect(self, address: tuple[str, int], timeout: float) -> Connection:
        assert address[1] == 26379 and timeout <= 5
        at = {pod["status"]["podIP"]: ordinal for ordinal, pod in self.pods.items()}
        ordinal = at[address[0]]
        self.asked.append(ordinal)
        says = self.says.get(ordinal, self.master)
        if says is None:
            raise TimeoutError("timed out")
        return Connection(_address(says))

    def look(self) -> None:
        redis_order.give_waiting_copies_a_node(self, self.now)

    def warning(self, event: str, **fields: Any) -> None:
        self.log.append((event, fields))

    error = warning

    @property
    def events(self) -> list[str]:
        return [event for event, _ in self.log]

    def _by_path(self, path: str) -> tuple[dict, Any]:
        kind, _, name = path.rpartition("/")
        where: dict = self.pods if kind == f"{NS}/pods" else self.claims
        key = next((n for n, obj in where.items() if obj["metadata"]["name"] == name), None)
        return where, key

    def request(self, method: str, path: str, *, body: bytes | None = None, **_: Any):
        path = unquote(path)
        if self.fails and self.fails in f"{method} {path}":
            return 500, b"etcdserver: request timed out"
        if method == "DELETE":
            where, key = self._by_path(path)
            if key is None:
                return 404, b"{}"
            meta = where[key]["metadata"]
            asked = json.loads(body or b"{}").get("preconditions") or {}
            if any(meta[part] != value for part, value in asked.items()):
                return 409, b"the object has been modified"
            self.deleted.append(path.rpartition("/")[2].removeprefix(f"{REDIS}-"))
            # A claim goes at once as well: only a pod with a node would hold it.
            pod = self.pods.get(key)
            if where is self.claims and pod:
                assert not self._node_of(pod)
                # The scheduler writes into the pod at once that its claim is gone.
                self.version += 1
                pod["metadata"]["resourceVersion"] = str(self.version)
            del where[key]
            return 200, b"{}"
        assert method == "GET", f"unexpected {method} {path}"
        self.reads.append(path)
        if path == "/api/v1/nodes":
            return self._list(self.nodes.values())
        if path.startswith(f"{NS}/pods?labelSelector="):
            return self._list(self.pods.values())
        if path.startswith(f"{NS}/pods?fieldSelector="):
            return self._list(p for p in self.pods.values() if p["status"]["phase"] == "Pending")
        if path == CLAIMS:
            return self._list(self.claims.values())
        if path.startswith("/api/v1/persistentvolumes/"):
            host = self.at[path.rpartition("/")[2]]
            term = {"key": "kubernetes.io/hostname", "operator": "In", "values": [host]}
            required = {"nodeSelectorTerms": [{"matchExpressions": [term]}]}
            return 200, json.dumps({"spec": {"nodeAffinity": {"required": required}}}).encode()
        where, key = self._by_path(path)
        return (404, b"{}") if key is None else (200, json.dumps(where[key]).encode())

    @staticmethod
    def _list(items: Iterable[dict]) -> tuple[int, bytes]:
        return 200, json.dumps({"items": list(items)}).encode()

    # What a test asks.

    def on(self) -> dict[int, str | None]:
        """Each copy that runs, by its node."""
        return {
            ordinal: self._node_of(pod)
            for ordinal, pod in sorted(self.pods.items())
            if self._is(pod, "Ready")
        }

    def of(self, node: str) -> int:
        return next(ordinal for ordinal, name in self.on().items() if name == node)

    def volumes(self) -> dict[int, str]:
        return {n: claim["metadata"]["uid"] for n, claim in self.claims.items()}

    def two_on_one(self, waits: int = 2) -> int:
        """The state of the issue, by its own steps, with the supervisors as they were: the
        copy that has the node beside the one that waits."""
        self.looks = False
        runs = 3 - waits
        gone, stays = self.on()[runs], self.on()[waits]
        self.replaced(str(gone))
        self.run(30)
        self.eager = (runs,)
        self.restarts(str(stays))
        self.run(120)
        assert self.on() == {0: "seed", runs: stays}
        self.looks = True
        self.deleted.clear()
        return runs


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch) -> Iterator[Cluster]:
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(redis_order, "_failure_logged", "")
    cluster = Cluster()
    monkeypatch.setattr(k8s_api, "_request", cluster.request)
    monkeypatch.setattr(redis_order.socket, "create_connection", cluster.connect)
    cluster.forms("seed", "member-1", "member-2")
    assert cluster.on() == {0: "seed", 1: "member-1", 2: "member-2"}
    assert cluster.deleted == []
    yield cluster
    assert cluster.emptied == []


@pytest.mark.parametrize("waits", [1, 2])
def test_the_copy_that_waits_gets_the_new_node(cluster: Cluster, waits: int) -> None:
    """Whichever of the two came first when the member was back."""
    runs = cluster.two_on_one(waits)
    before = cluster.volumes()
    cluster.joins("member-9")
    cluster.run(180)
    here = cluster.on()[runs]
    assert cluster.on() == {0: "seed", runs: here, waits: "member-9"}
    # The claim is enough. The StatefulSet makes it another one, and the pod starts there.
    assert cluster.deleted == [f"data-{REDIS}-{waits}"]
    after = cluster.volumes()
    assert (after[0], after[runs]) == (before[0], before[runs])
    [(event, fields)] = cluster.log
    assert event == MOVED
    assert fields.pop("reason")
    assert fields == {
        "copy": f"{REDIS}-{waits}",
        "removed": f"data-{REDIS}-{waits}",
        "node": here,
        "running": f"{REDIS}-{runs}",
        "free": ["member-9"],
    }


def test_without_the_step_it_waits_for_good(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The model does what the clusters did."""
    monkeypatch.setattr(redis_order, "copy_without_a_node", lambda *_: None)
    cluster.two_on_one()
    cluster.joins("member-9")
    cluster.run(3600)
    assert len(cluster.on()) == 2 and cluster.deleted == []


@pytest.mark.parametrize("waits", [1, 2])
def test_nothing_goes_before_a_node_is_free(cluster: Cluster, waits: int) -> None:
    cluster.two_on_one(waits)
    cluster.run(3600)
    assert cluster.deleted == [] and cluster.log == []
    # And the node that both are tied to goes on as it was after another restart.
    cluster.eager = ()
    cluster.restarts(str(cluster.on()[3 - waits]))
    cluster.run(120)
    assert len(cluster.on()) == 2 and cluster.deleted == []
    cluster.joins("member-9")
    cluster.run(240)
    assert sorted(cluster.on()) == [0, 1, 2]


def _cordoned(node: dict) -> None:
    node["spec"]["taints"] = [
        {"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"},
    ]


def _is_deleted(node: dict) -> None:
    node["metadata"]["deletionTimestamp"] = "2026-12-27T18:30:00Z"


@pytest.mark.parametrize(
    "is_no_place",
    [
        _cordoned,
        _is_deleted,
        lambda node: node["metadata"]["labels"].pop(MEMBER),
        lambda node: node["status"].update(conditions=[]),
    ],
    ids=["cordoned or drained", "being replaced", "not a member yet", "says nothing yet"],
)
def test_such_a_node_is_not_free(cluster: Cluster, is_no_place: Any) -> None:
    cluster.two_on_one()
    cluster.joins("member-9")
    is_no_place(cluster.nodes["member-9"])
    cluster.run(600)
    assert cluster.deleted == [] and cluster.log == []


def test_a_node_that_comes_and_goes_is_not_free(cluster: Cluster) -> None:
    """A member that joins, or that an upgrade restarts, is Ready for a moment."""
    cluster.two_on_one()
    cluster.joins("member-9")
    for _ in range(10):
        cluster.run(redis_order.WAITS_S - 5)
        cluster.status("member-9", "False")
        cluster.run(20)
        cluster.status("member-9", "True")
    assert cluster.deleted == []
    cluster.run(120)
    assert cluster.on()[2] == "member-9"


def test_a_copy_before_it_comes_first(cluster: Cluster) -> None:
    """While the first one is away the StatefulSet would not make this one again."""
    cluster.two_on_one()
    cluster.joins("member-9")
    cluster.goes_down("seed")
    cluster.run(600)
    assert cluster.deleted == []
    cluster.status("seed", "True")
    cluster.run(redis_order.WAITS_S - 10)
    assert cluster.on()[0] == "seed" and cluster.deleted == []
    cluster.run(120)
    assert cluster.on()[2] == "member-9"


def test_the_node_with_both_goes_down(cluster: Cluster) -> None:
    """Whichever of the two starts when it is back, the other one gets the free node."""
    cluster.two_on_one(waits=1)
    cluster.joins("member-9")
    both = str(cluster.on()[2])
    cluster.goes_down(both)
    cluster.run(600)
    assert cluster.deleted == []
    cluster.status(both, "True")
    cluster.run(240)
    assert sorted(cluster.on()) == [0, 1, 2] and sorted(map(str, cluster.on().values())) == sorted(
        ["seed", both, "member-9"]
    )


@pytest.mark.parametrize(
    "change",
    [
        "just now",
        "it goes",
        "it has a node",
        "no volume yet",
        "its own node is free",
        "its own node comes free",
    ],
)
def test_a_copy_that_can_start_keeps_its_volume(cluster: Cluster, change: str) -> None:
    cluster.two_on_one()
    cluster.looks = False
    cluster.joins("member-9")
    cluster.run(120)
    pod = cluster.pods[2]
    if change == "just now":
        pod["status"]["conditions"] = []
        cluster.now += timedelta(seconds=1)
        cluster._says(pod, "PodScheduled", "False")
    elif change == "it goes":
        pod["metadata"]["deletionTimestamp"] = cluster._stamp()
    elif change == "it has a node":
        # And its container does not start: no other node would help.
        pod["spec"]["nodeName"] = "member-9"
        cluster._says(pod, "PodScheduled", "True")
    elif change == "no volume yet":
        cluster.claims[2]["spec"].clear()
    elif change == "its own node comes free":
        cluster.pods[1]["metadata"]["deletionTimestamp"] = cluster._stamp()
    else:
        # It waits for memory there, say: the copy that runs is on another node.
        cluster.pods[1]["spec"]["nodeName"] = "member-9"
        cluster.joins("member-8")
        cluster.now += timedelta(seconds=120)
    cluster.look()
    assert cluster.deleted == [] and cluster.log == []


def test_the_first_copy_keeps_its_volume(cluster: Cluster) -> None:
    """It may be all that is left of the data, so it gets its own node back, and the copy
    that was there gets the free one."""
    cluster.two_on_one()
    old = cluster.volumes()[0]
    cluster.eager = (2,)
    cluster.at[cluster.claims[2]["spec"]["volumeName"]] = "seed"
    cluster.looks = False
    cluster.restarts("seed")
    cluster.joins("member-9")
    cluster.run(120)
    assert cluster.on()[2] == "seed" and 0 not in cluster.on()
    assert redis_order.copy_without_a_node(list(cluster.pods.values()), cluster.now) is None
    cluster.looks = True
    cluster.run(300)
    assert cluster.on()[0] == "seed" and cluster.volumes()[0] == old
    assert cluster.on()[2] == "member-9"
    assert cluster.events == [FIRST, MOVED]


def test_of_two_that_wait_one_goes_at_a_time(cluster: Cluster) -> None:
    cluster.forms("member-3", "member-4")
    assert len(cluster.on()) == 5
    cluster.looks = False
    # 3 and 4 have their volumes where 1 and 2 run.
    for ordinal, other in ((3, 1), (4, 2)):
        old = cluster.pods.pop(ordinal)
        del cluster.nodes[old["spec"]["nodeName"]]
        cluster.at[cluster.claims[ordinal]["spec"]["volumeName"]] = str(cluster.on()[other])
    cluster.run(120)
    assert sorted(cluster.on()) == [0, 1, 2]
    cluster.looks = True
    cluster.joins("member-8")
    cluster.run(180)
    assert cluster.on()[3] == "member-8" and 4 not in cluster.on()
    cluster.run(600)
    assert cluster.deleted == [f"data-{REDIS}-3"]
    cluster.joins("member-9")
    cluster.run(180)
    assert cluster.on()[4] == "member-9"


@pytest.mark.parametrize("claim", ["is gone", "is on its way out"])
@pytest.mark.parametrize("node", ["is still free", "has gone again"])
def test_a_claim_that_is_not_made_again(cluster: Cluster, node: str, claim: str) -> None:
    """The pod waits for it. With the next pod the StatefulSet makes both."""
    cluster.two_on_one()
    cluster.joins("member-9")
    cluster.looks = cluster.remakes = False
    cluster.run(120)
    old = cluster.claims[2]
    cluster.look()
    cluster.run(20)
    assert cluster.deleted == [f"data-{REDIS}-2"] and 2 not in cluster.on()
    if claim == "is on its way out":
        cluster.claims[2] = old
        old["metadata"]["deletionTimestamp"] = cluster._stamp()
    if node == "has gone again":
        cluster.status("member-9", "Unknown")
    cluster.look()
    assert cluster.deleted == [f"data-{REDIS}-2", "2"]
    if claim == "is on its way out":
        del cluster.claims[2]
    cluster.status("member-9", "True")
    cluster.run(20)
    assert cluster.on()[2] == "member-9" and cluster.events == [MOVED, MOVED]


@pytest.mark.parametrize(
    "part", ["GET /api/v1/nodes", f"GET {CLAIMS}/", "GET /api/v1/persistentvolumes/", "DELETE "]
)
def test_a_failed_request_is_tried_again(cluster: Cluster, part: str) -> None:
    cluster.two_on_one()
    cluster.joins("member-9")
    cluster.fails = part
    cluster.run(300)
    assert cluster.deleted == [] and cluster.events == [FAILED]
    cluster.fails = ""
    cluster.run(60)
    assert cluster.on()[2] == "member-9"


@pytest.mark.parametrize("what", ["the claim", "the pod"])
def test_two_members_at_once(cluster: Cluster, monkeypatch: pytest.MonkeyPatch, what: str) -> None:
    """The second one read the same, and by then the copy has been made anew."""
    cluster.two_on_one()
    cluster.joins("member-9")
    cluster.looks = False
    cluster.run(120)
    if what == "the pod":
        cluster.remakes = False
        cluster.look()
        cluster.run(20)
    asked: list[bool] = []
    request = cluster.request

    def slow(method: str, path: str, **kw: Any):
        if method == "DELETE" and not asked:
            asked.append(True)
            cluster.look()
            cluster.run(30)
            assert cluster.on()[2] == "member-9"
        return request(method, path, **kw)

    monkeypatch.setattr(k8s_api, "_request", slow)
    cluster.look()
    cluster.run(60)
    assert cluster.deleted == [f"data-{REDIS}-2"] + ["2"] * (what == "the pod")
    assert cluster.on()[2] == "member-9"


def test_a_redis_that_runs_costs_one_read(cluster: Cluster) -> None:
    cluster.reads.clear()
    cluster.look()
    assert len(cluster.reads) == 1 and cluster.asked == []


def test_while_the_member_is_out_the_claims_are_the_sweeps(cluster: Cluster) -> None:
    """A node that is gone is not one with another copy on it."""
    cluster.looks = False
    cluster.goes_down("member-2")
    del cluster.nodes["member-2"]
    del cluster.pods[2]
    cluster.run(120)
    cluster.joins("member-9")
    cluster.run(120)
    cluster.look()
    assert cluster.deleted == []
    assert k8s_api.reclaim_stranded_redis_storage().reclaimed == [f"data-{REDIS}-2"]
    cluster.run(60)
    assert cluster.on()[2] == "member-9"


# The master.


def test_a_copy_that_was_the_master_waits_for_another_one(cluster: Cluster) -> None:
    """Its node restarted, and the others still name it: with a new volume it would start as
    the master, and they would copy that one. The log says what it waits for, and later that
    this does not end by itself."""
    cluster.two_on_one()
    cluster.master = 2
    cluster.joins("member-9")
    cluster.run(300)
    assert cluster.deleted == [] and cluster.events == [NO_MASTER_YET]
    fields = cluster.log[0][1]
    assert "keeps its volume" in fields.pop("reason")
    named = f"{REDIS}-2"
    assert fields == {
        "copy": named,
        "sentinels": {f"{REDIS}-0": named, f"{REDIS}-1": named},
    }
    cluster.run(3600)
    assert cluster.deleted == [] and cluster.events == [NO_MASTER_YET, NO_MASTER]
    assert "docs/TROUBLESHOOTING.md" in cluster.log[1][1]["reason"]
    cluster.master = 1
    cluster.run(60)
    assert cluster.on()[2] == "member-9" and cluster.events[2:] == [MOVED]


def test_without_the_question_it_starts_empty(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(redis_order, "_without_a_master", lambda _: {})
    cluster.two_on_one()
    cluster.master = 2
    cluster.joins("member-9")
    cluster.run(180)
    assert cluster.emptied == [2]
    cluster.emptied.clear()


@pytest.mark.parametrize(
    "says",
    [
        {0: 0, 1: 2},
        {0: 2, 1: 1},
        {0: 0, 1: 1},
        {0: 0, 1: None},
        {0: None, 1: None},
        {0: "10.42.0.7", 1: "10.42.0.7"},
        {0: "", 1: ""},
    ],
    ids=[
        "one still names the copy that waits",
        "the first one still names it",
        "each names itself",
        "one does not answer",
        "none answers",
        "both name an address that no copy has",
        "both name nothing",
    ],
)
def test_not_yet_a_master(cluster: Cluster, says: dict) -> None:
    cluster.two_on_one()
    cluster.says = says
    cluster.joins("member-9")
    cluster.run(300)
    assert cluster.deleted == [] and cluster.events == [NO_MASTER_YET]
    # Asked again in every round, so it goes on as soon as they agree.
    cluster.says = {}
    cluster.run(60)
    assert cluster.on()[2] == "member-9"


def test_of_five_copies_most_must_agree(cluster: Cluster) -> None:
    cluster.forms("member-3", "member-4")
    cluster.looks = False
    old = cluster.pods.pop(4)
    del cluster.nodes[old["spec"]["nodeName"]]
    cluster.at[cluster.claims[4]["spec"]["volumeName"]] = "member-1"
    cluster.joins("member-9")
    cluster.run(120)
    assert sorted(cluster.on()) == [0, 1, 2, 3]
    cluster.looks = True
    cluster.says = {0: 1, 1: 1, 2: 4, 3: None}
    cluster.run(300)
    assert cluster.deleted == []
    cluster.says[3] = 1
    cluster.run(60)
    assert cluster.on()[4] == "member-9"


def test_only_the_copies_that_run_are_asked(cluster: Cluster) -> None:
    cluster.two_on_one()
    cluster.run(300)
    assert cluster.asked == []  # as long as no node is free
    cluster.joins("member-9")
    cluster.run(90)
    assert cluster.asked == [0, 1]


@pytest.mark.parametrize("new", ["a copy that runs", "the copy that waits"])
def test_no_master_is_said_after_ten_minutes_of_that(cluster: Cluster, new: str) -> None:
    """Not sooner, however long the other copies have been there."""
    cluster.two_on_one()
    cluster.run(3600)
    cluster.master = 2
    if new == "a copy that runs":
        cluster.restarts("seed")
    else:
        del cluster.pods[2]
    cluster.joins("member-9")
    cluster.run(300)
    assert cluster.events == [NO_MASTER_YET]
    cluster.run(600)
    assert cluster.events == [NO_MASTER_YET, NO_MASTER]


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (f"*2\r\n$9\r\n{_address(1)}\r\n$4\r\n6379\r\n", f"{REDIS}-1"),
        ("*2\r\n$9\r\n10.42.0.7\r\n$4\r\n6379\r\n", "10"),
        ("*-1\r\n", "*-1"),
        (
            "-NOAUTH Authentication required.\r\n",
            "-NOAUTH Authentication required. (the pod names no Secret)",
        ),
        ("", "no answer"),
        (None, "timed out"),
    ],
)
def test_what_a_sentinel_says(
    monkeypatch: pytest.MonkeyPatch, answer: str | None, says: str
) -> None:
    """Over a real connection."""
    monkeypatch.setattr(redis_order, "ASKS_S", 0.5)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        monkeypatch.setattr(redis_order, "SENTINEL_PORT", listener.getsockname()[1])
        read: list[bytes] = []
        done = threading.Event()

        def sentinel() -> None:
            peer = listener.accept()[0]
            with peer:
                read.append(peer.recv(200))
                if answer is None:
                    done.wait(5)
                else:
                    peer.sendall(answer.encode())

        thread = threading.Thread(target=sentinel)
        thread.start()
        try:
            assert redis_order._sentinel_says({"status": {"podIP": "127.0.0.1"}}) == says
        finally:
            done.set()
            thread.join(5)
    assert read == [b"SENTINEL GET-MASTER-ADDR-BY-NAME mymaster\r\n"]
    # And with nobody there.
    assert "refused" in redis_order._sentinel_says({"status": {"podIP": "127.0.0.1"}})
