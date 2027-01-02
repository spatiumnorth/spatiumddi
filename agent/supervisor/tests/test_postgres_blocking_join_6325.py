"""#6325 — a CNPG replica ``join`` Job whose pod cannot start must not keep an
evicted primary down for ever.

While any Job is unfinished the operator creates no pod, and the join clones
from the primary, so each waits for the other. The supervisor deletes the Job:
only with no primary pod at all, only after minutes of the same state, only
from one node. No volume is touched then. The joining instance's unfinished
claim is deleted only once the primary is Ready again.
"""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

import pytest
import yaml

from spatium_supervisor import heartbeat, k8s_api

CLUSTER = "spatium-control-spatiumddi-postgresql"
CR_PATH = f"/apis/postgresql.cnpg.io/v1/namespaces/spatium/clusters/{CLUSTER}"
SELECT = f"?labelSelector=cnpg.io%2Fcluster%3D{CLUSTER}"
JOBS = "/apis/batch/v1/namespaces/spatium/jobs"
PODS = "/api/v1/namespaces/spatium/pods"
PVCS = "/api/v1/namespaces/spatium/persistentvolumeclaims"
PRIMARY = f"{CLUSTER}-1"
JOINING = f"{CLUSTER}-2"
JOB = f"{JOINING}-join"


def _claim(name: str, status: str, role: str | None = None, **meta: Any) -> dict:
    labels = {"cnpg.io/cluster": CLUSTER, "cnpg.io/instanceName": name}
    if role:
        labels["cnpg.io/instanceRole"] = role
    return {
        "metadata": {
            "name": name,
            "uid": f"uid-{name}",
            "resourceVersion": "7",
            "labels": labels,
            "annotations": {"cnpg.io/pvcStatus": status},
            **meta,
        },
        "status": {"phase": "Bound"},
    }


def _job(
    name: str = JOB, instance: str = JOINING, role: str = "join", **status: Any
) -> dict:
    return {
        "metadata": {
            "name": name,
            "uid": f"uid-{name}",
            "resourceVersion": "3",
            "labels": {
                "cnpg.io/cluster": CLUSTER,
                "cnpg.io/instanceName": instance,
                "cnpg.io/jobRole": role,
            },
        },
        "spec": {
            "template": {
                "spec": {
                    "volumes": [
                        {"persistentVolumeClaim": {"claimName": instance}},
                        {"emptyDir": {}},
                    ]
                }
            }
        },
        "status": status,
    }


def _join_pod(state: str, *, deleting: bool = False) -> dict:
    """The Job's pod in one of the forms seen: ``stuck`` (CreateContainerError
    after its init container ran), ``unscheduled`` (Pending, no node),
    ``running``, ``init-running``, ``failed``."""
    meta: dict[str, Any] = {
        "name": f"{JOB}-abcde",
        "labels": {
            "cnpg.io/cluster": CLUSTER,
            "cnpg.io/instanceName": JOINING,
            "cnpg.io/jobRole": "join",
        },
    }
    if deleting:
        meta["deletionTimestamp"] = "2026-12-23T20:00:00Z"
    spec: dict[str, Any] = {"nodeName": "cp2"}
    done = {"state": {"terminated": {"exitCode": 0}}}
    waiting = {"state": {"waiting": {"reason": "CreateContainerError"}}}
    running = {"state": {"running": {}}}
    status: dict[str, Any] = {"phase": "Pending"}
    if state == "stuck":
        status |= {"initContainerStatuses": [done], "containerStatuses": [waiting]}
    elif state == "unscheduled":
        spec = {}
    elif state == "running":
        status = {"phase": "Running", "containerStatuses": [running]}
    elif state == "init-running":
        status |= {"initContainerStatuses": [running], "containerStatuses": [waiting]}
    elif state == "failed":
        status = {
            "phase": "Failed",
            "containerStatuses": [{"state": {"terminated": {"exitCode": 1}}}],
        }
    return {"metadata": meta, "spec": spec, "status": status}


def _instance_pod(name: str, **meta: Any) -> dict:
    return {
        "metadata": {
            "name": name,
            "labels": {"cnpg.io/cluster": CLUSTER, "cnpg.io/instanceName": name},
            **meta,
        },
        "status": {"phase": "Running"},
    }


def _node(name: str, ready: bool = True, control: bool = True) -> dict:
    return {
        "metadata": {
            "name": name,
            "labels": (
                {"node-role.kubernetes.io/control-plane": "true"} if control else {}
            ),
        },
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "Unknown"}]
        },
    }


class Api:
    """Stand-in for ``k8s_api._request`` over one cluster's objects."""

    def __init__(self) -> None:
        self.cr: dict = {
            "metadata": {},
            "status": {"currentPrimary": PRIMARY, "targetPrimary": PRIMARY},
        }
        self.jobs = [_job()]
        self.pods = [_join_pod("stuck")]
        self.claims = [
            _claim(PRIMARY, "ready", "primary"),
            _claim(JOINING, "initializing"),
        ]
        self.nodes = [_node("cp1"), _node("cp2")]
        self.fail: set[tuple[str, str]] = set()
        self.deleted: list[tuple[str, dict]] = []

    def __call__(self, method, path, body=None, content_type=None, timeout=None):
        if (method, path) in self.fail:
            raise RuntimeError(f"kubeapi {method} {path}: connection refused")
        if method == "DELETE":
            self.deleted.append((path, json.loads(body)))
            name = path.rsplit("/", 1)[1]
            if path.startswith(PVCS):
                for claim in self.claims:
                    if claim["metadata"]["name"] == name:
                        claim["metadata"]["deletionTimestamp"] = "now"
            else:
                self.jobs = [j for j in self.jobs if j["metadata"]["name"] != name]
                # Background propagation: the Job's pod goes with it.
                self.pods = [
                    p
                    for p in self.pods
                    if "cnpg.io/jobRole" not in p["metadata"]["labels"]
                ]
            return 200, b"{}"
        if path == CR_PATH:
            return 200, json.dumps(self.cr).encode()
        items = {
            JOBS + SELECT: self.jobs,
            PODS + SELECT: self.pods,
            PVCS: self.claims,
            "/api/v1/nodes": self.nodes,
        }[path]
        return 200, json.dumps({"items": items}).encode()

    @property
    def paths(self) -> list[str]:
        return [p for p, _ in self.deleted]


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Api:
    fake = Api()
    monkeypatch.setattr(k8s_api, "_request", fake)
    return fake


def _ready(name: str, **meta: Any) -> dict:
    pod = _instance_pod(name, **meta)
    pod["status"]["conditions"] = [{"type": "Ready", "status": "True"}]
    return pod


def _run(
    tracker: dict, seconds: int, start: int = 1000, node: str = "cp1", **kw: Any
) -> k8s_api.BlockingJoinRepair:
    """Call every 30 s for ``seconds``; the last answer, or the first that
    deleted something."""
    for at in range(start, start + seconds + 1, 30):
        out = k8s_api.repair_join_blocked_primary(tracker, now=at, node_name=node, **kw)
        if out.deleted_job or out.deleted_claims:
            return out
    return out


JOB_ONLY = [f"{JOBS}/{JOB}"]


@pytest.mark.parametrize("form", ["stuck", "unscheduled", "failed"])
def test_a_join_that_cannot_start_is_deleted_after_five_minutes(
    api: Api, form: str
) -> None:
    api.pods = [_join_pod(form)]
    tracker: dict = {}
    assert not _run(tracker, 270).deleted_job
    assert api.deleted == []
    out = _run(tracker, 30, start=1300)
    assert out.deleted_job == JOB
    # no volume while the primary is away, and only the Job that was read
    assert out.deleted_claims == []
    assert api.paths == JOB_ONLY
    assert api.deleted[0][1]["preconditions"] == {
        "uid": f"uid-{JOB}",
        "resourceVersion": "3",
    }
    assert api.deleted[0][1]["propagationPolicy"] == "Background"


def test_a_job_without_a_claim_is_deleted_alone(api: Api) -> None:
    """The second incident: the Job existed, its claim did not."""
    api.pods = [_join_pod("unscheduled")]
    api.claims = [_claim(PRIMARY, "ready", "primary")]
    assert _run({}, 300).deleted_job == JOB
    assert api.paths == JOB_ONLY


@pytest.mark.parametrize("form", ["running", "init-running"])
def test_a_join_running_with_no_primary_pod_is_deleted(api: Api, form: str) -> None:
    """It waits for the primary for ever ("DB not available, will retry")."""
    api.pods = [_join_pod(form)]
    tracker: dict = {}
    assert not _run(tracker, 270).deleted_job
    out = _run(tracker, 30, start=1300)
    assert out.deleted_job == JOB
    assert api.paths == JOB_ONLY


@pytest.mark.parametrize("form", ["running", "stuck", "unscheduled"])
def test_a_join_is_never_touched_while_the_primary_has_a_pod(
    api: Api, form: str
) -> None:
    api.pods = [_join_pod(form), _instance_pod(PRIMARY)]
    _run({}, 3600)
    assert api.deleted == []


@pytest.mark.parametrize("phase", ["Failed", "Succeeded"])
def test_a_primary_pod_that_has_ended_is_no_primary(api: Api, phase: str) -> None:
    """The kubelet leaves an evicted pod in the list."""
    ended = _instance_pod(PRIMARY)
    ended["status"] = {"phase": phase, "reason": "Evicted"}
    api.pods = [_join_pod("running"), ended]
    assert _run({}, 300).deleted_job == JOB
    assert api.paths == JOB_ONLY


def test_a_primary_seen_again_starts_the_wait_again(api: Api) -> None:
    tracker: dict = {}
    _run(tracker, 270)
    api.pods.append(_instance_pod(PRIMARY))
    _run(tracker, 0, start=1300)
    api.pods.pop()
    assert not _run(tracker, 270, start=1330).deleted_job
    assert api.deleted == []


@pytest.mark.parametrize(
    "pod_state", ["running", "succeeded"], ids=["snapshot-running", "succeeded"]
)
def test_a_job_that_can_finish_without_the_primary_is_left_alone(
    api: Api, pod_state: str
) -> None:
    role = "snapshot-recovery" if pod_state == "running" else "join"
    api.jobs = [_job(role=role)]
    pod = _join_pod("running")
    pod["metadata"]["labels"]["cnpg.io/jobRole"] = role
    if pod_state == "succeeded":
        pod["status"] = {"phase": "Succeeded"}
    api.pods = [pod]
    out = _run({}, 3600)
    assert out.held == "the Job can still finish without the primary"
    assert api.deleted == []


def test_held_while_another_instance_is_ready(api: Api) -> None:
    replica = _instance_pod(f"{CLUSTER}-3")
    replica["status"]["conditions"] = [{"type": "Ready", "status": "True"}]
    api.pods.append(replica)
    assert _run({}, 3600).held == "another instance is Ready"
    assert api.deleted == []


def test_a_failed_read_now_and_then_does_not_start_the_wait_again(api: Api) -> None:
    tracker: dict = {}
    _run(tracker, 270)
    api.fail.add(("GET", PODS + SELECT))
    assert _run(tracker, 0, start=1300).error
    api.fail.clear()
    assert _run(tracker, 0, start=1330).deleted_job == JOB


def test_reads_failing_for_longer_than_the_gap_start_the_wait_again(api: Api) -> None:
    tracker: dict = {}
    _run(tracker, 270)
    api.fail.add(("GET", PODS + SELECT))
    _run(tracker, 180, start=1300)
    api.fail.clear()
    assert not _run(tracker, 0, start=1500).deleted_job
    assert api.deleted == []


def test_a_pod_being_deleted_does_not_count_as_running(api: Api) -> None:
    api.pods = [_join_pod("running", deleting=True)]
    assert _run({}, 300).deleted_job == JOB


@pytest.mark.parametrize(
    "pod",
    [
        _instance_pod(PRIMARY),
        _instance_pod(PRIMARY, deletionTimestamp="2026-12-23T20:00:00Z"),
    ],
    ids=["present", "terminating"],
)
def test_nothing_happens_while_the_primary_has_a_pod(api: Api, pod: dict) -> None:
    api.pods.append(pod)
    assert _run({}, 3600).job == ""
    assert api.deleted == []


def test_nothing_happens_during_a_switchover(api: Api) -> None:
    api.cr["status"]["targetPrimary"] = f"{CLUSTER}-3"
    assert _run({}, 3600).held == "a switchover or failover is under way"
    assert api.deleted == []


def test_a_quiet_cluster_is_two_requests(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    api.jobs = [_job(succeeded=1)]
    api.claims[1] = _claim(JOINING, "ready", "replica")
    seen: list[str] = []
    monkeypatch.setattr(
        k8s_api, "_request", lambda m, p, **k: (seen.append(p), api(m, p, **k))[1]
    )
    _run({}, 0)
    assert seen == [JOBS + SELECT, PVCS]


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.claims.__setitem__(0, _claim(PRIMARY, "initializing", "primary")),
        lambda a: a.claims.pop(0),
        lambda a: a.claims[0]["metadata"].__setitem__("deletionTimestamp", "now"),
        lambda a: a.claims[0]["status"].__setitem__("phase", "Pending"),
        lambda a: a.claims[0]["metadata"]["labels"].__setitem__(
            "cnpg.io/instanceRole", "replica"
        ),
        lambda a: a.cr["status"].clear(),
        lambda a: a.cr["metadata"].__setitem__(
            "annotations", {"cnpg.io/hibernation": "on"}
        ),
        lambda a: a.cr["metadata"].__setitem__(
            "annotations", {"cnpg.io/fencedInstances": '["*"]'}
        ),
        lambda a: a.jobs.__setitem__(0, _job(role="major-upgrade")),
        lambda a: a.jobs.append(
            _job(f"{PRIMARY}-full-recovery", PRIMARY, "full-recovery")
        ),
        lambda a: a.jobs.__setitem__(
            0, _job(f"{PRIMARY}-snapshot-recovery", PRIMARY, "snapshot-recovery")
        ),
    ],
    ids=[
        "primary-still-initializing",
        "primary-claim-gone",
        "primary-claim-terminating",
        "primary-claim-unbound",
        "primary-claim-not-labelled-primary",
        "no-primary-yet",
        "hibernated",
        "fenced",
        "another-job-role",
        "a-restore-beside-it",
        "the-job-builds-the-primary",
    ],
)
def test_held_in_any_state_that_is_not_this_deadlock(api: Api, change) -> None:
    change(api)
    out = _run({}, 3600)
    assert out.held
    assert api.deleted == []


def test_only_the_first_ready_control_plane_node_acts(api: Api) -> None:
    out = _run({}, 600, node="cp2")
    assert out.held == "another control-plane node does the repair"
    assert api.deleted == []
    # ... until that node is gone: then this one does.
    api.nodes = [
        _node("cp1", ready=False),
        _node("cp2"),
        _node("a-agent", control=False),
    ]
    assert _run({}, 600, node="cp2").deleted_job == JOB


def test_one_delete_per_ten_minutes(api: Api) -> None:
    tracker: dict = {}
    out = _run(tracker, 450, last_action=900.0)
    assert not out.deleted_job and out.held
    assert api.deleted == []
    assert _run(tracker, 60, start=1500, last_action=900.0).deleted_job == JOB


def test_sightings_far_apart_are_not_one_wait(api: Api) -> None:
    tracker: dict = {}
    _run(tracker, 0, start=1000)
    assert not _run(tracker, 0, start=5000).deleted_job
    assert api.deleted == []


@pytest.mark.parametrize(
    "call",
    [("GET", JOBS + SELECT), ("GET", CR_PATH), ("GET", PODS + SELECT), ("GET", PVCS)],
    ids=["jobs", "cluster", "pods", "claims"],
)
def test_a_failed_read_deletes_nothing(api: Api, call: tuple[str, str]) -> None:
    api.fail.add(call)
    out = _run({}, 600)
    assert out.error
    assert api.deleted == []


def test_a_failed_job_delete_is_finished_on_the_next_tick(api: Api) -> None:
    api.fail.add(("DELETE", f"{JOBS}/{JOB}"))
    tracker: dict = {}
    out = _run(tracker, 300)
    assert out.error and not out.deleted_job
    api.fail.clear()
    assert _run(tracker, 0, start=1330).deleted_job == JOB
    assert api.paths == JOB_ONLY


# ── the half-made claim, once the primary is back ────────────────────────────

WAL = f"{JOINING}-wal"


def _abandoned(api: Api) -> None:
    """After the Job went: the primary Ready again, the claim left behind."""
    api.jobs = []
    api.pods = [_ready(PRIMARY)]


def test_the_abandoned_claim_is_deleted_once_the_primary_is_ready(api: Api) -> None:
    _abandoned(api)
    wal = _claim(JOINING, "initializing")
    wal["metadata"] |= {"name": WAL, "uid": f"uid-{WAL}"}
    api.claims.append(wal)
    tracker: dict = {}
    assert not _run(tracker, 270).deleted_claims
    assert api.deleted == []
    out = _run(tracker, 30, start=1300)
    # the data claim last: a delete that fails part way is found again
    assert out.deleted_claims == [WAL, JOINING]
    assert api.paths == [f"{PVCS}/{WAL}", f"{PVCS}/{JOINING}"]
    assert api.deleted[1][1]["preconditions"] == {
        "uid": f"uid-{JOINING}",
        "resourceVersion": "7",
    }


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.pods.clear(),
        lambda a: a.pods.__setitem__(0, _instance_pod(PRIMARY)),
        lambda a: a.pods.__setitem__(0, _ready(PRIMARY, deletionTimestamp="now")),
        lambda a: a.pods.append(_instance_pod(JOINING)),
        lambda a: a.pods.append(_join_pod("running")),
        lambda a: a.jobs.append(_job(succeeded=1)),
        lambda a: a.jobs.append(_job(f"{CLUSTER}-3-join", f"{CLUSTER}-3")),
        lambda a: a.claims.__setitem__(1, _claim(JOINING, "ready")),
        lambda a: a.claims.__setitem__(1, _claim(JOINING, "initializing", "primary")),
        lambda a: a.claims[1]["metadata"].__setitem__("deletionTimestamp", "now"),
        lambda a: a.cr["status"].__setitem__("targetPrimary", f"{CLUSTER}-3"),
        lambda a: a.cr["status"].__setitem__("currentPrimary", JOINING),
        lambda a: a.cr["status"].clear(),
        lambda a: a.cr["metadata"].__setitem__(
            "annotations", {"cnpg.io/hibernation": "on"}
        ),
    ],
    ids=[
        "primary-gone",
        "primary-not-ready",
        "primary-terminating",
        "instance-has-a-pod",
        "job-pod-still-there",
        "a-finished-job-mounts-it",
        "a-job-is-unfinished",
        "claim-ready",
        "claim-labelled-primary",
        "claim-being-deleted",
        "switchover",
        "claim-is-the-primarys",
        "no-primary",
        "hibernated",
    ],
)
def test_a_claim_is_kept_unless_the_primary_is_ready_and_nobody_owns_it(
    api: Api, change
) -> None:
    _abandoned(api)
    change(api)
    _run({}, 3600)
    assert [p for p in api.paths if p.startswith(PVCS)] == []


def test_a_wal_claim_added_to_a_working_replica_is_kept(api: Api) -> None:
    """A new ``initializing`` claim beside a ``ready`` data claim is not a
    half-made replica."""
    _abandoned(api)
    wal = _claim(JOINING, "initializing")
    wal["metadata"] |= {"name": WAL, "uid": f"uid-{WAL}"}
    api.claims[1] = _claim(JOINING, "ready", "replica")
    api.claims.append(wal)
    _run({}, 3600)
    assert api.deleted == []


def test_a_primary_lost_again_starts_the_claim_wait_again(api: Api) -> None:
    _abandoned(api)
    tracker: dict = {}
    _run(tracker, 270)
    api.pods.clear()
    assert _run(tracker, 0, start=1300).held
    api.pods = [_ready(PRIMARY)]
    assert not _run(tracker, 270, start=1330).deleted_claims


def test_only_one_node_deletes_the_claim(api: Api) -> None:
    _abandoned(api)
    assert _run({}, 600, node="cp2").held
    assert api.deleted == []


def test_the_tick_deletes_the_claim_after_the_primary_is_back(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    _abandoned(api)
    log = _tick(monkeypatch)
    assert log.lines == [
        ("info", "postgres_half_made_claim_seen"),
        ("warning", "postgres_half_made_claim_deleted"),
    ]


class _Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def info(self, event: str, **_: Any) -> None:
        self.lines.append(("info", event.rsplit(".", 1)[1]))

    def warning(self, event: str, **_: Any) -> None:
        self.lines.append(("warning", event.rsplit(".", 1)[1]))


def _tick(monkeypatch: pytest.MonkeyPatch, member: bool = True) -> _Log:
    monkeypatch.setattr(
        heartbeat.appliance_state, "detect_deployment_kind", lambda: "appliance"
    )
    monkeypatch.setattr(heartbeat, "_is_control_plane_member", lambda: member)
    monkeypatch.setattr(heartbeat, "_blocking_join", {})
    monkeypatch.setattr(heartbeat, "_blocking_join_deleted_at", None)
    monkeypatch.setattr(heartbeat, "_blocking_join_logged", "")
    monkeypatch.setenv("NODE_NAME", "cp1")
    log = _Log()
    for at in range(1000, 1391, 30):
        heartbeat.repair_join_blocked_primary(log, now=at)
    return log


def test_the_tick_says_what_it_saw_and_what_it_did_once(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = _tick(monkeypatch)
    assert log.lines == [
        ("warning", "postgres_primary_blocked_by_join"),
        ("warning", "postgres_primary_blocked_repaired"),
        ("info", "postgres_primary_blocked_held"),  # the claim is kept
    ]
    assert api.paths == JOB_ONLY


def test_the_tick_does_nothing_off_the_control_plane(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _tick(monkeypatch, member=False).lines == []
    assert api.deleted == []


def test_the_main_loop_runs_it_without_a_heartbeat() -> None:
    """No heartbeat is answered while the database is down, so the call must
    not hang off one: it sits in the loop, ahead of the register / heartbeat."""
    src = (
        pathlib.Path(__file__).resolve().parents[1]
        / "spatium_supervisor"
        / "__main__.py"
    ).read_text()
    loop = src[src.index("while not stop:") :]
    assert loop.index("repair_join_blocked_primary(log)") < loop.index(
        "heartbeat_once("
    )


def test_the_role_may_list_and_delete_jobs_and_nothing_more() -> None:
    root = pathlib.Path(__file__).resolve().parents[3]
    template = root / "charts/spatiumddi-appliance/templates/supervisor-rbac.yaml"
    plain = re.sub(r"\{\{.*?\}\}", "", template.read_text(), flags=re.DOTALL)
    grants = [
        (d["kind"], d["metadata"]["name"], set(rule["verbs"]))
        for d in yaml.safe_load_all(plain)
        if d
        for rule in d.get("rules", [])
        if "batch" in rule["apiGroups"]
    ]
    assert grants == [("Role", "spatium-supervisor-namespace", {"list", "delete"})]
