"""#6439: a replica ``join`` Job left behind without its volume claim must not
keep the database from ever getting another replica.

A node that leaves, or is replaced, while the database is being copied to it
loses the instance's claim and pod to the reclaim. If the Job stays, its next pod
waits for that claim for good, and while a Job is unfinished the operator builds
no other replica. If a finished Job stays, the operator takes it for the next
copy of that replica and starts the replica on an empty volume. So the reclaim
deletes the instance's Jobs along with its claims. What is left all the same goes
later: a finished Job at once, an unfinished one only once the claim has been
missing for minutes with the primary Ready; only from one node, and no volume.
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest
from spatium_supervisor import heartbeat, k8s_api

from .test_postgres_blocking_join_6325 import (  # noqa: F401  (api is a fixture)
    CLUSTER,
    CR_PATH,
    JOB,
    JOBS,
    JOINING,
    PODS,
    PRIMARY,
    PVCS,
    SELECT,
    Api,
    _claim,
    _instance_pod,
    _job,
    _join_pod,
    _Log,
    _node,
    _ready,
    api,
)
from .test_postgres_reclone_stuck_2132 import P1, P2, REWIND_LOOP, _Kube, _pod
from .test_postgres_reclone_stuck_2132 import _run as _run_reclone
from .test_postgres_storage_reclaim import _LIVE_PVCS, _LIVE_PVS, _world

THE_JOB = [f"{JOBS}/{JOB}"]
OTHER = f"{CLUSTER}-3"
DONE = f"{OTHER}-join"


@pytest.fixture
def left_behind(api: Api) -> Api:  # noqa: F811
    """What the seed's API held after a node left in the middle of a copy: the
    primary Ready, the Job with a second pod that no node takes, no claim."""
    api.pods = [_ready(PRIMARY), _join_pod("unscheduled")]
    api.claims = [_claim(PRIMARY, "ready", "primary")]
    return api


def _run(
    tracker: dict, seconds: int, start: int = 1000, node: str = "cp1"
) -> k8s_api.ClaimlessJobRepair:
    """Call every 30 s for ``seconds``; the last answer, or the one that
    deleted the Job."""
    for at in range(start, start + seconds + 1, 30):
        out = k8s_api.delete_claimless_replica_job(tracker, now=at, node_name=node)
        if out.deleted:
            return out
    return out


@pytest.mark.parametrize(
    "job_pods",
    [
        [_join_pod("unscheduled")],
        [_join_pod("failed")],
        [_join_pod("running", deleting=True), _join_pod("unscheduled")],
        [],
    ],
    ids=["not-scheduled", "failed", "the-old-one-still-goes", "none"],
)
def test_the_job_is_deleted_once_its_claim_has_been_gone_for_two_minutes(
    left_behind: Api, job_pods: list[dict]
) -> None:
    left_behind.pods = [_ready(PRIMARY), *job_pods]
    tracker: dict = {}
    out = _run(tracker, 90)
    assert (out.job, out.claim, out.seconds) == (JOB, JOINING, 90)
    assert not out.deleted and left_behind.deleted == []
    out = _run(tracker, 0, start=1120)
    assert out.deleted and out.job == JOB
    # That Job alone, as it was read, and its pod before it: no volume.
    assert left_behind.paths == THE_JOB
    options = left_behind.deleted[0][1]
    assert options["preconditions"] == {"uid": f"uid-{JOB}", "resourceVersion": "3"}
    assert options["propagationPolicy"] == "Foreground"
    assert _run(tracker, 600, start=1150).job == ""


def test_a_job_restored_from_a_snapshot_is_a_replicas_too(left_behind: Api) -> None:
    left_behind.jobs = [_job(role="snapshot-recovery")]
    assert _run({}, 120).deleted


def test_a_copy_that_has_its_claim_is_never_touched(left_behind: Api) -> None:
    left_behind.claims.append(_claim(JOINING, "initializing"))
    for form in ("unscheduled", "stuck", "init-running", "running", "failed"):
        left_behind.pods = [_ready(PRIMARY), _join_pod(form)]
        assert _run({}, 3600).job == ""
    assert left_behind.deleted == []


def test_a_claim_on_its_way_out_still_exists(left_behind: Api) -> None:
    """It waits for a pod that uses it, on a node that may only be away."""
    going = _claim(JOINING, "initializing", deletionTimestamp="2026-12-24T18:49:27Z")
    left_behind.claims.append(going)
    assert _run({}, 3600).job == ""
    assert left_behind.deleted == []


def test_a_job_whose_claim_comes_a_little_later_is_left_alone(left_behind: Api) -> None:
    """The operator makes the Job first and its claim right after. A look that
    falls in between, even several of them, is no reason to delete anything."""
    tracker: dict = {}
    out = _run(tracker, 90)
    assert out.job == JOB and not out.deleted
    left_behind.claims.append(_claim(JOINING, "initializing"))
    assert _run(tracker, 3600, start=1120).job == ""
    assert left_behind.deleted == [] and tracker == {}


def test_a_claim_that_comes_starts_the_wait_again(left_behind: Api) -> None:
    tracker: dict = {}
    _run(tracker, 90)
    left_behind.claims.append(_claim(JOINING, "initializing"))
    assert _run(tracker, 0, start=1120).job == ""
    left_behind.claims.pop()
    assert not _run(tracker, 90, start=1150).deleted
    assert _run(tracker, 0, start=1270).deleted


def test_a_claim_made_while_we_look_is_seen(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator makes a replica's Job first and its claim right after. Read
    the other way round, every copy would look like one without a claim."""
    asked: list[str] = []

    def request(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        answer = left_behind(method, path, **kw)
        asked.append(path)
        if path == JOBS + SELECT:
            left_behind.claims = [
                _claim(PRIMARY, "ready", "primary"),
                _claim(JOINING, "initializing"),
            ]
        return answer

    monkeypatch.setattr(k8s_api, "_request", request)
    assert _run({}, 0).job == ""
    assert asked == [JOBS + SELECT, PVCS]


def test_a_quiet_cluster_is_one_request(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    left_behind.jobs = [_job(role="initdb", succeeded=1)]
    asked: list[str] = []
    monkeypatch.setattr(
        k8s_api,
        "_request",
        lambda m, p, **k: (asked.append(p), left_behind(m, p, **k))[1],
    )
    _run({}, 0)
    assert asked == [JOBS + SELECT]


@pytest.mark.parametrize(
    "role", ["initdb", "import", "pgbasebackup", "full-recovery", "major-upgrade", None]
)
def test_a_job_that_builds_no_replica_is_not_ours(
    left_behind: Api, role: str | None
) -> None:
    left_behind.jobs = [_job(role=role)]  # type: ignore[arg-type]
    if role is None:
        del left_behind.jobs[0]["metadata"]["labels"]["cnpg.io/jobRole"]
    assert _run({}, 3600).job == ""
    assert left_behind.deleted == []


@pytest.mark.parametrize(
    "change",
    [
        lambda j: j["metadata"].__setitem__("deletionTimestamp", "now"),
        lambda j: j["metadata"]["labels"].pop("cnpg.io/instanceName"),
        lambda j: j["spec"]["template"]["spec"]["volumes"].pop(0),
    ],
    ids=["on-its-way-out", "of-no-instance", "mounts-no-such-claim"],
)
def test_a_job_that_waits_for_no_claim_is_left_alone(left_behind: Api, change) -> None:
    change(left_behind.jobs[0])
    assert _run({}, 3600).job == ""
    assert left_behind.deleted == []


def _annotate(**annotations: str) -> Any:
    named = {f"cnpg.io/{key}": value for key, value in annotations.items()}
    return lambda a: a.cr["metadata"].__setitem__("annotations", named)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (
            lambda a: a.cr["metadata"].__setitem__("deletionTimestamp", "now"),
            "the Cluster is being deleted",
        ),
        (_annotate(hibernation="on"), "hibernated, fenced or not being reconciled"),
        (_annotate(fencedInstances='["*"]'), "hibernated, fenced or not being"),
        (_annotate(reconciliationLoop="disabled"), "hibernated, fenced or not being"),
        (lambda a: a.cr["status"].clear(), "names no primary (being installed or"),
        (
            lambda a: a.cr["status"].__setitem__("targetPrimary", f"{CLUSTER}-3"),
            "a switchover or failover is under way",
        ),
        (
            lambda a: a.cr["status"].update(
                currentPrimary=JOINING, targetPrimary=JOINING
            ),
            "the unfinished Job builds the primary itself",
        ),
        (
            lambda a: a.pods.__setitem__(1, _join_pod("running")),
            "a pod of the Job is running",
        ),
        (
            lambda a: a.pods.__setitem__(0, _instance_pod(PRIMARY)),
            "the primary is not Ready",
        ),
        (lambda a: a.pods.pop(0), "the primary is not Ready"),
        (
            lambda a: a.pods.__setitem__(0, _ready(PRIMARY, deletionTimestamp="now")),
            "the primary is not Ready",
        ),
    ],
    ids=[
        "cluster-being-deleted",
        "hibernated",
        "fenced",
        "not-reconciled",
        "no-primary-yet",
        "switchover",
        "the-primarys-own-job",
        "its-pod-runs",
        "primary-not-ready",
        "primary-without-a-pod",
        "primary-terminating",
    ],
)
def test_held_and_the_wait_starts_again_afterwards(
    left_behind: Api, change, why: str
) -> None:
    tracker: dict = {}
    _run(tracker, 90)
    before = json.dumps([left_behind.cr, left_behind.pods])
    change(left_behind)
    out = _run(tracker, 3600, start=1120)
    assert why in out.held and out.job == JOB
    assert left_behind.deleted == [] and tracker == {}
    left_behind.cr, left_behind.pods = json.loads(before)
    assert not _run(tracker, 90, start=5000).deleted
    assert _run(tracker, 0, start=5120).deleted


def test_a_cluster_that_is_gone_is_nobodys(left_behind: Api, monkeypatch) -> None:
    def request(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        return (404, b"{}") if path == CR_PATH else left_behind(method, path, **kw)

    monkeypatch.setattr(k8s_api, "_request", request)
    out = _run({}, 600)
    assert (out.job, out.error) == ("", None) and left_behind.deleted == []


def test_only_the_first_ready_control_plane_node_acts(left_behind: Api) -> None:
    tracker: dict = {}
    out = _run(tracker, 600, node="cp2")
    assert out.held == "another control-plane node does the repair"
    assert left_behind.deleted == []
    # That node is gone: this one has waited as long, and acts at once.
    left_behind.nodes = [_node("cp1", ready=False), _node("cp2")]
    assert _run(tracker, 0, start=1630, node="cp2").deleted


def test_a_failed_read_now_and_then_does_not_start_the_wait_again(
    left_behind: Api,
) -> None:
    tracker: dict = {}
    _run(tracker, 90)
    left_behind.fail.add(("GET", PVCS))
    assert _run(tracker, 0, start=1120).error
    left_behind.fail.clear()
    assert _run(tracker, 0, start=1150).deleted


def test_sightings_far_apart_are_not_one_wait(left_behind: Api) -> None:
    tracker: dict = {}
    _run(tracker, 90)
    left_behind.fail.add(("GET", JOBS + SELECT))
    _run(tracker, 180, start=1120)
    left_behind.fail.clear()
    assert not _run(tracker, 90, start=1330).deleted
    assert _run(tracker, 0, start=1450).deleted


@pytest.mark.parametrize(
    "path",
    [JOBS + SELECT, PVCS, CR_PATH, PODS + SELECT, "/api/v1/nodes"],
    ids=["jobs", "claims", "cluster", "pods", "nodes"],
)
def test_a_failed_read_deletes_nothing(left_behind: Api, path: str) -> None:
    """Least of all an unread claim list, which would look like a gone claim."""
    left_behind.fail.add(("GET", path))
    out = _run({}, 600)
    assert out.error and not out.deleted
    assert left_behind.deleted == []


def test_a_job_that_changed_since_it_was_read_is_left_for_the_next_look(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    refusals = [409]

    def request(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        if method == "DELETE" and refusals:
            return refusals.pop(), b"the object has been modified"
        return left_behind(method, path, **kw)

    monkeypatch.setattr(k8s_api, "_request", request)
    tracker: dict = {}
    out = _run(tracker, 120)
    assert "status 409" in (out.error or "") and not out.deleted
    assert _run(tracker, 0, start=1150).deleted


# ── a finished Job whose copy is gone ────────────────────────────────────────


@pytest.fixture
def both_left(left_behind: Api) -> Api:
    """The same, with the finished Job of the copy made just before it: the
    operator removes finished Jobs only once every instance is up."""
    left_behind.jobs.append(_job(DONE, OTHER, succeeded=1))
    return left_behind


def test_a_finished_job_without_its_claim_goes_at_first_sight(both_left: Api) -> None:
    both_left.jobs.pop(0)
    tracker: dict = {}
    out = _run(tracker, 0)
    assert (out.finished, out.job, out.held, out.error) == ([DONE], "", "", None)
    # That Job alone, as it was read, and gone when the request returns.
    assert both_left.paths == [f"{JOBS}/{DONE}"] and tracker == {}
    options = both_left.deleted[0][1]
    assert options["preconditions"] == {"uid": f"uid-{DONE}", "resourceVersion": "3"}
    assert options["propagationPolicy"] == "Background"
    assert _run(tracker, 600, start=1030).finished == []


def test_the_finished_job_goes_before_the_unfinished_one(both_left: Api) -> None:
    """The other way round the operator would start on the missing replicas with
    the finished Job still there, and take it for the copy."""
    tracker: dict = {}
    out = _run(tracker, 0)
    assert (out.finished, out.job, out.deleted) == ([DONE], JOB, False)
    out = _run(tracker, 60, start=1030)
    assert (out.finished, out.deleted, out.seconds) == ([], False, 90)
    assert _run(tracker, 0, start=1120).deleted
    assert both_left.paths == [f"{JOBS}/{DONE}", *THE_JOB]


def test_the_same_when_both_are_due_in_one_look(both_left: Api) -> None:
    done = both_left.jobs.pop()
    tracker: dict = {}
    _run(tracker, 90)
    both_left.jobs.append(done)
    out = _run(tracker, 0, start=1120)
    assert out.finished == [DONE] and out.deleted
    assert both_left.paths == [f"{JOBS}/{DONE}", *THE_JOB]


def test_the_unfinished_one_waits_for_a_finished_one_that_cannot_be_deleted(
    both_left: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    refused = True

    def request(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        if refused and method == "DELETE" and path == f"{JOBS}/{DONE}":
            return 500, b"etcdserver: request timed out"
        return both_left(method, path, **kw)

    monkeypatch.setattr(k8s_api, "_request", request)
    tracker: dict = {}
    out = _run(tracker, 1200)
    assert "status 500" in (out.error or "")
    assert (out.finished, out.deleted, both_left.deleted) == ([], False, [])
    refused = False
    assert _run(tracker, 120, start=2230).deleted
    assert both_left.paths == [f"{JOBS}/{DONE}", *THE_JOB]


def test_only_the_node_that_acts_deletes_either(both_left: Api) -> None:
    out = _run({}, 600, node="cp2")
    assert out.held == "another control-plane node does the repair"
    assert out.finished == [] and both_left.deleted == []


def test_that_node_going_away_during_the_look_changes_nothing(
    both_left: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Who acts is asked once in a look. Asked again for the second Job, this
    node would delete that one with the finished one still there."""
    tracker: dict = {}
    _run(tracker, 90, node="cp2")

    def request(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        answer = both_left(method, path, **kw)
        if path == "/api/v1/nodes":
            both_left.nodes = [_node("cp1", ready=False), _node("cp2")]
        return answer

    monkeypatch.setattr(k8s_api, "_request", request)
    assert _run(tracker, 0, start=1120, node="cp2").held
    assert both_left.deleted == []
    assert _run(tracker, 0, start=1150, node="cp2").deleted
    assert both_left.paths == [f"{JOBS}/{DONE}", *THE_JOB]


def test_a_finished_job_that_has_its_claim_stays(both_left: Api) -> None:
    """Its replica is there. The operator removes the Job itself in time."""
    both_left.claims.append(_claim(OTHER, "ready"))
    assert _run({}, 90).finished == [] and both_left.deleted == []
    going = _claim(OTHER, "ready", deletionTimestamp="now")
    both_left.claims = [_claim(PRIMARY, "ready", "primary"), going]
    assert _run({}, 90).finished == [] and both_left.deleted == []


@pytest.mark.parametrize(
    "role", ["initdb", "import", "pgbasebackup", "full-recovery", "major-upgrade", None]
)
def test_a_finished_job_that_built_no_replica_is_not_ours(
    both_left: Api, role: str | None
) -> None:
    both_left.jobs = [
        _job(f"{name}-{role}", name, role=role, succeeded=1)  # type: ignore[arg-type]
        for name in (PRIMARY, OTHER)
    ]
    both_left.claims = []
    if role is None:
        for job in both_left.jobs:
            del job["metadata"]["labels"]["cnpg.io/jobRole"]
    assert _run({}, 600).finished == [] and both_left.deleted == []


def test_the_primarys_own_finished_job_is_never_touched(both_left: Api) -> None:
    """A replica that was promoted, or a first primary restored from a snapshot."""
    both_left.cr["status"].update(currentPrimary=OTHER, targetPrimary=OTHER)
    both_left.jobs = [
        _job(DONE, OTHER, succeeded=1),
        _job(f"{OTHER}-snapshot-recovery", OTHER, "snapshot-recovery", succeeded=1),
    ]
    assert _run({}, 600).finished == [] and both_left.deleted == []


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.cr["metadata"].__setitem__("deletionTimestamp", "now"),
        _annotate(hibernation="on"),
        _annotate(fencedInstances='["*"]'),
        _annotate(reconciliationLoop="disabled"),
        lambda a: a.cr["status"].clear(),
        lambda a: a.cr["status"].__setitem__("targetPrimary", OTHER),
    ],
    ids=["deleted", "hibernated", "fenced", "not-reconciled", "no-primary", "failover"],
)
def test_a_finished_job_stays_while_the_cluster_is_set_aside(
    both_left: Api, change
) -> None:
    change(both_left)
    assert _run({}, 600).finished == [] and both_left.deleted == []


def test_a_finished_job_goes_while_the_primary_is_away_too(both_left: Api) -> None:
    """The other repair deletes the unfinished one in that state, so the
    finished one has to be gone before."""
    both_left.pods = [_join_pod("unscheduled")]
    assert _both(both_left, 600, {}, {}) == [(300, "primary away")]
    assert both_left.paths == [f"{JOBS}/{DONE}", *THE_JOB]


# ── the reclaim takes an instance's Jobs along ───────────────────────────────

NODES = "/api/v1/nodes"


class _Lost:
    """The reclaim's cluster (#1058) with Jobs: ``ddipg-member-2`` is gone, and
    with it the volume of ``OTHER``. Every DELETE is kept with its options."""

    def __init__(self, *jobs: dict, **world: Any) -> None:
        self.gets = _world(pvcs=_LIVE_PVCS, pvs=_LIVE_PVS, **world)
        self.gets[JOBS + SELECT] = (200, {"items": list(jobs)})
        self.refuse: dict[str, int] = {}
        self.asked: list[str] = []
        self.deleted: list[tuple[str, dict]] = []

    def __call__(self, method, path, body=None, content_type=None, timeout=None):
        status = self.refuse.get(f"{method} {path}")
        if status == 0:
            raise RuntimeError(f"kubeapi {method} {path}: connection refused")
        if method == "DELETE":
            if status is None:
                self.deleted.append((path, json.loads(body) if body else {}))
            return status or 200, b"{}"
        self.asked.append(path)
        if status:
            return status, b"no"
        code, answer = self.gets.get(path, (404, {}))
        return code, json.dumps(answer).encode()

    @property
    def paths(self) -> list[str]:
        return [path for path, _ in self.deleted]


STORAGE = [f"{PVCS}/{OTHER}", f"{PODS}/{OTHER}"]


def _reclaim(monkeypatch: pytest.MonkeyPatch, lost: _Lost, **kw: Any):
    monkeypatch.setattr(k8s_api, "_request", lost)
    return k8s_api.reclaim_stranded_postgres_storage(**kw)


@pytest.mark.parametrize(
    ("status", "policy"), [({}, "Foreground"), ({"succeeded": 1}, "Background")]
)
def test_the_reclaim_deletes_the_instances_job_before_its_claim(
    monkeypatch: pytest.MonkeyPatch, status: dict, policy: str
) -> None:
    """With the claim gone first, the operator could take a finished Job for the
    next copy before the reclaim gets to it."""
    lost = _Lost(_job(DONE, OTHER, **status))
    out = _reclaim(monkeypatch, lost)
    assert (out.jobs, out.jobs_error, out.reclaimed, out.error) == (
        [DONE],
        "",
        [OTHER],
        None,
    )
    assert lost.paths == [f"{JOBS}/{DONE}", *STORAGE]
    options = lost.deleted[0][1]
    assert options["preconditions"] == {"uid": f"uid-{DONE}"}
    assert options["propagationPolicy"] == policy


@pytest.mark.parametrize(
    ("now", "gone"),
    [({"resourceVersion": "4"}, [DONE]), ({"uid": "a-later-one"}, [])],
    ids=["its-status-moved", "a-later-job-of-that-name"],
)
def test_the_reclaim_takes_that_job_whatever_its_state(
    monkeypatch: pytest.MonkeyPatch, now: dict, gone: list[str]
) -> None:
    """Its pod is being evicted at that moment, so the status may move between
    the read and the delete. Another Job of the same name is not it."""
    lost = _Lost(_job(DONE, OTHER))
    there = {**_job(DONE, OTHER)["metadata"], **now}

    def request(method: str, path: str, body: Any = None, **kw: Any):
        if method == "DELETE" and path == f"{JOBS}/{DONE}":
            asked = json.loads(body)["preconditions"]
            if any(there[key] != value for key, value in asked.items()):
                return 409, b"the object has been modified"
        return lost(method, path, body=body, **kw)

    monkeypatch.setattr(k8s_api, "_request", request)
    out = k8s_api.reclaim_stranded_postgres_storage()
    assert (out.jobs, out.reclaimed, out.error) == (gone, [OTHER], None)
    assert bool(out.jobs_error) is not bool(gone)


def test_the_reclaim_leaves_every_other_instances_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A copy that runs elsewhere goes on, and a Job without a claim that is not
    this instance's is left to the later look."""
    lost = _Lost(
        _job(),
        _job(f"{PRIMARY}-initdb", PRIMARY, "initdb", succeeded=1),
        _job(f"{CLUSTER}-9-join", f"{CLUSTER}-9", succeeded=1),
        _job(DONE, OTHER),
    )
    assert _reclaim(monkeypatch, lost).jobs == [DONE]
    assert lost.paths == [f"{JOBS}/{DONE}", *STORAGE]


def test_of_two_lost_instances_the_finished_job_goes_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The unfinished one's going lets the operator start again."""
    lost = _Lost(_job(), _job(DONE, OTHER, succeeded=1), nodes=("ddipg-seed",))
    assert _reclaim(monkeypatch, lost).jobs == [DONE, JOB]
    assert lost.paths[:2] == [f"{JOBS}/{DONE}", f"{JOBS}/{JOB}"]
    assert set(lost.paths[2:]) == {
        *STORAGE,
        f"{PVCS}/{JOINING}",
        f"{PODS}/{JOINING}",
    }


@pytest.mark.parametrize("status", [0, 403, 500])
@pytest.mark.parametrize("what", [f"GET {JOBS}{SELECT}", f"DELETE {JOBS}/{DONE}"])
def test_jobs_that_cannot_be_read_or_deleted_do_not_stop_the_reclaim(
    monkeypatch: pytest.MonkeyPatch, what: str, status: int
) -> None:
    lost = _Lost(_job(DONE, OTHER))
    lost.refuse[what] = status
    out = _reclaim(monkeypatch, lost)
    assert (out.jobs, out.reclaimed, out.error) == ([], [OTHER], None)
    assert ("refused" if status == 0 else f"status {status}") in out.jobs_error
    assert lost.paths == STORAGE


def test_one_job_that_cannot_be_deleted_keeps_no_other(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = f"{OTHER}-snapshot-recovery"
    lost = _Lost(
        _job(DONE, OTHER, succeeded=1), _job(snapshot, OTHER, "snapshot-recovery")
    )
    lost.refuse[f"DELETE {JOBS}/{DONE}"] = 409
    out = _reclaim(monkeypatch, lost)
    assert out.jobs == [snapshot] and "status 409" in out.jobs_error
    assert lost.paths == [f"{JOBS}/{snapshot}", *STORAGE]


def test_a_failed_claim_still_says_which_jobs_went(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for path in STORAGE:
        for status in (0, 500):
            lost = _Lost(_job(DONE, OTHER))
            lost.refuse[f"DELETE {path}"] = status
            out = _reclaim(monkeypatch, lost)
            assert out.error and out.jobs == [DONE]


@pytest.mark.parametrize(
    "world",
    [{"current": OTHER}, {"target": OTHER}],
    ids=["the-primary", "about-to-be-the-primary"],
)
def test_the_reclaim_never_touches_a_job_of_the_primary(
    monkeypatch: pytest.MonkeyPatch, world: dict
) -> None:
    lost = _Lost(
        _job(f"{OTHER}-initdb", OTHER, "initdb", succeeded=1),
        _job(f"{OTHER}-full-recovery", OTHER, "full-recovery", succeeded=1),
        _job(DONE, OTHER, succeeded=1),
        **world,
    )
    out = _reclaim(monkeypatch, lost)
    assert (out.deferred, out.jobs, lost.deleted) == ([OTHER], [], [])
    assert JOBS + SELECT not in lost.asked


def test_the_reclaim_touches_no_job_while_no_primary_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lost = _Lost(_job(DONE, OTHER))
    lost.gets[CR_PATH] = (200, {"spec": {"instances": 3}, "status": {}})
    out = _reclaim(monkeypatch, lost)
    assert (out.deferred, out.jobs, lost.deleted) == ([OTHER], [], [])


def test_the_reclaim_asks_for_jobs_only_when_it_reclaims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lost = _Lost(_job(DONE, OTHER))
    lost.gets[NODES] = (
        200,
        {"items": [_node(f"ddipg-{n}") for n in ("seed", "member-1", "member-2")]},
    )
    assert _reclaim(monkeypatch, lost).jobs == [] and lost.deleted == []
    assert JOBS + SELECT not in lost.asked


def test_a_job_on_its_way_out_is_not_deleted_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = _job(DONE, OTHER)
    job["metadata"]["deletionTimestamp"] = "now"
    lost = _Lost(job)
    out = _reclaim(monkeypatch, lost)
    assert (out.jobs, out.jobs_error, lost.paths) == ([], "", STORAGE)


# ── beside the other repairs ─────────────────────────────────────────────────


def _both(
    left: Api, seconds: int, ours: dict, theirs: dict, start: int = 1000
) -> list[tuple[int, str]]:
    """Both repairs, as the main loop calls them; who deleted a Job, and when."""
    did: list[tuple[int, str]] = []
    for at in range(start, start + seconds + 1, 30):
        if k8s_api.repair_join_blocked_primary(
            theirs, now=at, node_name="cp1"
        ).deleted_job:
            did.append((at - start, "primary away"))
        if k8s_api.delete_claimless_replica_job(ours, now=at, node_name="cp1").deleted:
            did.append((at - start, "claim gone"))
    return did


def test_each_state_belongs_to_one_repair_on_its_own_clock(left_behind: Api) -> None:
    # The primary is well: this one, and the other never starts to wait.
    ours: dict = {}
    theirs: dict = {}
    assert _both(left_behind, 3600, ours, theirs) == [(120, "claim gone")]
    assert ours == theirs == {}
    # The primary has no pod: the other one, after its own five minutes.
    left_behind.jobs = [_job()]
    left_behind.pods = [_join_pod("unscheduled")]
    assert _both(left_behind, 3600, ours, theirs) == [(300, "primary away")]


def test_the_primary_going_away_hands_the_job_over(left_behind: Api) -> None:
    """Neither wait is carried into the other, and neither is lost to it."""
    ours: dict = {}
    theirs: dict = {}
    assert _both(left_behind, 90, ours, theirs) == []
    primary = left_behind.pods.pop(0)
    assert _both(left_behind, 270, ours, theirs, start=1120) == []
    assert ours == {} and len(theirs) == 1
    left_behind.pods.insert(0, primary)
    assert _both(left_behind, 3600, ours, theirs, start=1420) == [(120, "claim gone")]


def test_a_stuck_replica_is_cloned_again_once_the_job_is_gone(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#2132's repair holds back while a ``join`` pod is there, and this Job's
    pod would be there for good."""
    waits = _join_pod("unscheduled")
    kube = _Kube(pods=[_pod(P1), _pod(P2, ready=False), waits], logs={P2: REWIND_LOOP})
    tracker: dict = {}
    _run_reclone(monkeypatch, kube, tracker, now=0)
    out = _run_reclone(monkeypatch, kube, tracker, now=6000)
    assert out.marked == [] and "in flight" in out.deferred_reason
    monkeypatch.setattr(k8s_api, "_request", left_behind)
    left_behind.pods = [_ready(PRIMARY), waits]
    assert _run({}, 120).deleted and waits not in left_behind.pods
    kube.pods.remove(waits)
    assert _run_reclone(monkeypatch, kube, tracker, now=6030).marked == [P2]


# ── the supervisor's own tick ────────────────────────────────────────────────


def _tick(
    monkeypatch: pytest.MonkeyPatch,
    *,
    kind: str = "appliance",
    member: bool = True,
    node: str = "cp1",
) -> _Log:
    monkeypatch.setattr(
        heartbeat.appliance_state, "detect_deployment_kind", lambda: kind
    )
    monkeypatch.setattr(heartbeat, "_is_control_plane_member", lambda: member)
    monkeypatch.setattr(heartbeat, "_claimless_job", {})
    monkeypatch.setattr(heartbeat, "_claimless_job_logged", "")
    monkeypatch.setattr(heartbeat, "_blocking_join_deleted_at", None)
    monkeypatch.setenv("NODE_NAME", node)
    log = _Log()
    for at in range(1000, 1391, 30):
        heartbeat.delete_claimless_replica_job(log, now=at)
    return log


def test_the_tick_says_what_it_saw_and_what_it_did_once(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = _tick(monkeypatch)
    assert log.lines == [
        ("info", "postgres_claimless_job_seen"),
        ("warning", "postgres_claimless_job_deleted"),
    ]
    assert left_behind.paths == THE_JOB
    # The other repair's ten minutes between two deletes are its own.
    assert heartbeat._blocking_join_deleted_at is None


def test_the_tick_says_once_why_it_does_nothing(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    left_behind.pods.pop(0)
    assert _tick(monkeypatch).lines == [("info", "postgres_claimless_job_held")]
    left_behind.fail.add(("GET", PVCS))
    assert _tick(monkeypatch).lines == [
        ("warning", "postgres_claimless_job_check_failed")
    ]
    assert left_behind.deleted == []


def test_the_tick_names_a_finished_job_that_went(
    both_left: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _tick(monkeypatch).lines == [
        ("warning", "postgres_finished_job_deleted"),
        ("info", "postgres_claimless_job_seen"),
        ("warning", "postgres_claimless_job_deleted"),
    ]
    assert both_left.paths == [f"{JOBS}/{DONE}", *THE_JOB]


@pytest.mark.parametrize(
    "where", [{"kind": "docker"}, {"member": False}, {"node": ""}], ids=str
)
def test_the_tick_does_nothing_off_a_control_plane_node(
    left_behind: Api, monkeypatch: pytest.MonkeyPatch, where: dict
) -> None:
    assert _tick(monkeypatch, **where).lines == []
    assert left_behind.deleted == []


def test_the_main_loop_runs_it_whatever_becomes_of_the_other_repair() -> None:
    """In a ``try`` of its own, ahead of the register and the heartbeat: the
    seed may be the node that is gone, and then nothing hangs off its heartbeat."""
    src = pathlib.Path(heartbeat.__file__).with_name("__main__.py").read_text()
    loop = src[src.index("while not stop:") :]
    other = loop.index("repair_join_blocked_primary(log)")
    this = loop.index("delete_claimless_replica_job(log)")
    assert other < loop.index("except Exception", other) < this
    assert this < loop.index("except Exception", this) < loop.index("heartbeat_once(")
