"""#6562: a lost node's copy of the database is set aside, so that the others start.

CloudNativePG makes no pod while one of the database's pods is Pending or on its
way out (1.30.1, ``allInstancesAreActive``). The pod on a lost node is that for as
long as the node is away: marked for deletion, which only the node itself can
finish, or Pending once somebody has removed it by force, because its volume is on
that node. So a live node that reboots does not get its copy back, and once the
second one has rebooted there is no database.

Giving the lost copy up would not do. The operator then makes a new one, whose Job
waits for a free node and holds up every other pod as well, and when the next live
node reboots that Job takes its place.

So, as soon as a live node waits for its copy, the lost one is set aside:

* Its volume claim gets the status ``detached``, the operator's word for a volume
  that is kept and not in use. The operator still counts the copy, so it makes no
  other one in its place, and it does not start it.
* Its pod loses its owner, so the operator no longer waits for it. The pod is not
  removed by force: it stays until the node is back and has stopped it, and until
  then the copy is not started again. No two ever run on one volume.

No copy is deleted. Once the node is back the claim gets its former status, and the copy
goes on with the data it has. Only one that was still being made is not a copy yet, and
its Job is gone. Given back as it was it would hold up every copy with a higher number,
until the repair of #6325 takes it away five minutes later. So its claim is deleted once
the node is back, and the operator makes the copy anew.

The primary's copy is never set aside. When its node is lost the operator makes
another copy the primary first, and picks the one that is furthest ahead.

#6609: and no node gets a second copy.

After a Replace the operator made a new copy, and its Job waited for a node that has
none. A live node that reboots is one for a few seconds. Once the copy was made there,
that node had two: one ran, the other waited and aged. When the older one got the node
first, while no other copy ran, the database was back at the day it was made.

* So the operator is not asked for a copy that no node is free for. After a Replace the
  claim of the lost copy stays, set aside, and keeps the place (:func:`keep_the_place`).
  Once a node is free it is deleted, and the operator makes the new copy there at once.
  Nothing may depend on a look in time here: with one member gone, the reboot of another
  one takes the kube API away, and the scheduler is back before any supervisor is.
* Where the Job of a new copy waits all the same, from before this version, or because
  the free node went away, the new claim is set aside and keeps the place, and the Job
  goes.
* Where a node has two copies already, the one that waits is set aside. Nothing but the
  data in them says which of the two is newer, so this one is not taken back and not
  deleted. The console names it, and a person decides.

It runs from the main loop, on every control-plane member: when it is needed the
database may be down, and then no heartbeat is answered.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NamedTuple
from urllib.parse import quote

from . import appliance_state, k8s_api

_DATABASE = "spatium-control-spatiumddi-postgresql"
_CLUSTER = f"/apis/postgresql.cnpg.io/v1/namespaces/spatium/clusters/{_DATABASE}"
_CLAIMS = "/api/v1/namespaces/spatium/persistentvolumeclaims"
_PODS = "/api/v1/namespaces/spatium/pods"
_JOBS = "/apis/batch/v1/namespaces/spatium/jobs"
_ITS = "?labelSelector=" + quote(f"cnpg.io/cluster={_DATABASE}")

_STATUS = "cnpg.io/pvcStatus"
_READY = "ready"
_INITIALIZING = "initializing"  # until the Job that makes the copy has finished
_DETACHED = "detached"
# On the claim of a copy that is set aside: the status it had before.
SET_ASIDE = "spatiumddi.org/set-aside"
# Or, on one that stays aside (#6609), why. The console is told the same. It has a key
# of its own: a supervisor that knows the other one only would give the copy back.
STAYS_ASIDE = "spatiumddi.org/stays-aside"
NO_NODE = "no-node"  # it is not made yet, and no node is free for it
EXTRA = "extra"  # the second one on its node, or set aside by hand, without a note

# A node that only reboots is Ready again well before this. The rollouts of the
# api, the worker and the web UI count a node as gone after the same time (#6516).
LOST_AFTER_S = 300
# How long a node must be back: one that comes and goes would hold the others up for
# five minutes more each time.
BACK_AFTER_S = 60
# How long the Job of a new copy may wait while a node without one is on its way up.
# A member that joins is Ready and has its label within about a minute.
COMING_WITHIN_S = 120

# The last failure logged, so that one that repeats is logged once.
_failure_logged = ""


def _annotations(obj: dict) -> dict:
    return obj["metadata"].get("annotations") or {}


def _going(obj: dict | None) -> bool:
    return bool(obj and obj["metadata"].get("deletionTimestamp"))


def _over(pod: dict | None) -> bool:
    """No pod, or one that has ended, as a reboot may leave it: that one never runs
    again, the operator has to make the next."""
    return pod is None or (pod.get("status") or {}).get("phase") in ("Succeeded", "Failed")


def _has_a_pod(claims: list[dict], pods: dict[str, dict]) -> bool:
    """One of the copy's own, or of a Job."""
    names = {claim["metadata"]["name"] for claim in claims}
    return any(
        (volume.get("persistentVolumeClaim") or {}).get("claimName") in names
        for pod in pods.values()
        for volume in pod["spec"].get("volumes") or []
    )


def _node_of(pod: dict | None) -> str:
    """Where the pod runs; "" when it has ended, or waits for its node."""
    return "" if pod is None or _over(pod) else str(pod["spec"].get("nodeName") or "")


def _seconds_since(stamp: Any, now: datetime) -> float:
    try:
        return max((now - datetime.fromisoformat(str(stamp))).total_seconds(), 0.0)
    except (TypeError, ValueError):
        return 0.0


class _Node(NamedTuple):
    ready: bool
    for_s: float
    labels: dict[str, str]
    closed: bool  # cordoned or in trouble: the scheduler places nothing new on it


def _nodes(now: datetime) -> dict[str, _Node]:
    """Each node by its hostname: whether it is Ready, and for how many seconds that
    has been so."""
    out: dict[str, _Node] = {}
    for node in k8s_api._get_items("/api/v1/nodes"):
        labels = node["metadata"].get("labels") or {}
        closed = any(
            str(taint.get("key")).startswith("node.kubernetes.io/")
            for taint in (node.get("spec") or {}).get("taints") or []
        )
        for cond in (node.get("status") or {}).get("conditions") or []:
            if cond.get("type") == "Ready":
                seconds = _seconds_since(cond.get("lastTransitionTime"), now)
                hostname = str(labels.get("kubernetes.io/hostname"))
                out[hostname] = _Node(cond.get("status") == "True", seconds, labels, closed)
    return out


def _hostnames(claims: list[dict]) -> set[str]:
    """The nodes that hold a copy's volumes; none before it has one."""
    out: set[str] = set()
    for claim in claims:
        hostnames, _, error = k8s_api._pvc_pinned_hostnames(claim)
        if error:
            raise RuntimeError(f"claim {claim['metadata']['name']}: {error}")
        out |= hostnames
    return out


def _mark(claims: list[dict]) -> str:
    """Why a copy stays aside, or the status it had before; "" when it is in use,
    whatever note was left on its claim."""
    for claim in claims:
        noted = _annotations(claim)
        if noted.get(_STATUS) == _DETACHED:
            return str(noted.get(STAYS_ASIDE) or noted.get(SET_ASIDE) or EXTRA)
    return ""


def _aside(*, before: str | None = None, stays: str | None = None) -> dict:
    """What the claim of a copy that is set aside gets: one of the two notes."""
    return {"annotations": {_STATUS: _DETACHED, SET_ASIDE: before, STAYS_ASIDE: stays}}


@dataclass
class _Copies:
    """The database's copies by name, as one pass finds them."""

    claims: dict[str, list[dict]]
    pods: dict[str, dict]  # by their own names, those of the Jobs too
    marks: dict[str, str]
    nodes: dict[str, _Node]
    where: dict[str, set[str]]  # the nodes that hold its volumes

    def on(self, copy: str, *, ready: bool, for_s: float = 0) -> bool:
        """Whether every node that holds the copy has been (not) Ready that long."""
        states = [self.nodes.get(hostname) for hostname in self.where[copy]]
        return bool(states) and all(s and s.ready is ready and s.for_s >= for_s for s in states)

    def stays_aside(self, copy: str) -> bool:
        return self.marks[copy] in (NO_NODE, EXTRA)

    def beside(self, copy: str) -> list[str]:
        """The other copies in use that have their volume on the same node."""
        return [
            other
            for other in sorted(self.claims)
            if other != copy
            and not self.stays_aside(other)
            and self.where[other] & self.where[copy]
        ]

    def running_beside(self, copy: str) -> str | None:
        return next((other for other in self.beside(copy) if _node_of(self.pods.get(other))), None)


def _database() -> dict | None:
    """The database as the operator has it. None while it is being installed or
    restored, and while the operator is told to leave it."""
    status, resp = k8s_api._request("GET", _CLUSTER)
    if status == 404:
        return None
    if status != 200:
        raise RuntimeError(f"kubeapi GET {_CLUSTER}: status {status}")
    cluster = json.loads(resp)
    if (
        _going(cluster)
        or _annotations(cluster).get("cnpg.io/hibernation") == "on"
        or _annotations(cluster).get("cnpg.io/reconciliationLoop") == "disabled"
        or not (cluster.get("status") or {}).get("currentPrimary")
    ):
        return None
    return cluster


def _primaries(database: dict) -> set[str]:
    """The copies the database's primary is or is to be."""
    names = database["status"]
    return {str(names["currentPrimary"]), str(names.get("targetPrimary"))}


def _patch(path: str, obj: dict, change: dict) -> bool:
    """Change the metadata of the object that was read. False when it has changed or
    gone since; the next pass looks again."""
    meta = obj["metadata"]
    path = f"{path}/{quote(meta['name'])}"
    status, resp = k8s_api._request(
        "PATCH",
        path,
        body=json.dumps(
            {"metadata": {"resourceVersion": meta["resourceVersion"], **change}}
        ).encode(),
        content_type="application/merge-patch+json",
    )
    if status in (404, 409):
        return False
    if status != 200:
        raise RuntimeError(f"kubeapi PATCH {path}: status {status}: {resp[:200]!r}")
    return True


def _jobs_of(copy: str, jobs: list[dict]) -> list[dict]:
    return [
        job
        for job in jobs
        if (job["metadata"].get("labels") or {}).get("cnpg.io/instanceName") == copy
        and not _going(job)
    ]


def _delete_job(job: dict, as_read: dict) -> None:
    path = f"{_JOBS}/{quote(job['metadata']['name'])}"
    k8s_api._delete_exact(path, as_read, propagationPolicy="Background")


def _delete_its_jobs(copy: str) -> bool:
    """Before a claim is set aside. A finished copy Job would have the operator mark it
    ready again, and an unfinished one keeps it from making any pod. Whether one had
    finished: then the copy is whole."""
    jobs = _jobs_of(copy, k8s_api._get_items(_JOBS + _ITS))
    for job in jobs:
        _delete_job(job, {"uid": job["metadata"]["uid"]})
    return any(k8s_api._job_finished(job) for job in jobs)


def _set_aside(copy: str, claims: list[dict], pod: dict | None, note: str = "") -> bool:
    """Whether there was something left to do. The claims go before the pod: a copy
    without a pod whose claim is still ready is one the operator starts."""
    done = made = False
    in_use = [claim for claim in claims if _annotations(claim).get(_STATUS) != _DETACHED]
    if in_use:
        made = _delete_its_jobs(copy)
    for claim in in_use:
        # As the operator has it: ready once the Job has finished, and no status is this one.
        before = _READY if made else _annotations(claim).get(_STATUS) or _INITIALIZING
        marks = _aside(stays=note) if note else _aside(before=before)
        if not _patch(_CLAIMS, claim, marks):
            return done
        done = True
    if pod and _going(pod) and pod["metadata"].get("ownerReferences"):
        done |= _patch(_PODS, pod, {"ownerReferences": None})
    elif pod and not _going(pod) and not pod["spec"].get("nodeName"):
        # It waits for the node, and has never run.
        k8s_api._delete_exact(f"{_PODS}/{quote(copy)}", {"uid": pod["metadata"]["uid"]})
        done = True
    return done


def _make_anew(claims: list[dict], pods: dict[str, dict], primaries: set[str]) -> bool:
    """A copy that was never finished: the operator makes another one once its claim is
    gone. Not while a pod still uses that, and not while the primary is away, which the
    copy was made from: it may have been finished without anybody hearing of it."""
    there = {name for name in primaries & set(pods) if not _going(pods[name])}
    if (
        _has_a_pod(claims, pods)
        or there != primaries
        or not all(k8s_api._is_ready_instance(pods[name]) for name in there)
    ):
        return False
    for claim in claims:
        meta = claim["metadata"]
        k8s_api._delete_exact(f"{_CLAIMS}/{quote(meta['name'])}", meta)
    return True


def keep_the_place(log: Any, claims: list[dict]) -> bool:
    """A Replace, or the node was deleted: the claims of the copy that was there keep the
    place of the next one. Whether they do; the caller comes again when one has changed
    since it was read."""
    unmarked = [claim for claim in claims if _mark([claim]) != NO_NODE]
    if not unmarked:
        return True
    copy = str(k8s_api._cnpg_instance_of(unmarked[0], _DATABASE))
    _delete_its_jobs(copy)
    if not all(_patch(_CLAIMS, claim, _aside(stays=NO_NODE)) for claim in unmarked):
        return False
    log.info(
        "supervisor.postgres.place_kept",
        copy=copy,
        reason="another copy is made once a node is free for it",
    )
    return True


def _take_back(claims: list[dict]) -> bool:
    done = False
    for claim in claims:
        before = _annotations(claim).get(SET_ASIDE)
        if before:
            done |= _patch(_CLAIMS, claim, {"annotations": {_STATUS: before, SET_ASIDE: None}})
    return done


def _nodes_that_are_back(log: Any, copies: _Copies, primaries: set[str]) -> None:
    """The copy of a lost node goes on once the node is there and has stopped it."""
    back = [
        copy
        for copy, mark in copies.marks.items()
        if mark
        and not copies.stays_aside(copy)
        and copies.on(copy, ready=True, for_s=BACK_AFTER_S)
        and not _going(copies.pods.get(copy))
    ]
    for copy in back:
        node = min(copies.where[copy])
        if copies.marks[copy] != _INITIALIZING:
            if _take_back(copies.claims[copy]):
                log.info("supervisor.postgres.copy_taken_back", copy=copy, node=node)
        elif _make_anew(copies.claims[copy], copies.pods, primaries):
            log.info(
                "supervisor.postgres.half_made_copy_deleted",
                copy=copy,
                node=node,
                reason="its node was lost while it was being made; the operator makes it anew",
            )


def _second_copies(log: Any, copies: _Copies, primaries: set[str]) -> None:
    """Of two copies on a node the one that waits for the other is set aside."""
    for copy, claims in copies.claims.items():
        pod = copies.pods.get(copy)
        if _over(pod) or _node_of(pod):
            continue
        running = copies.running_beside(copy)
        if copies.marks[copy] != EXTRA and (not running or copy in primaries):
            continue
        if _set_aside(copy, claims, pod, EXTRA):
            copies.marks[copy] = EXTRA
            log.warning(
                "supervisor.postgres.second_copy_set_aside",
                copy=copy,
                node=min(copies.where[copy], default=None),
                running=running,
                reason="a node runs one copy only; nothing is deleted until somebody has looked",
            )


def _nodes_without_a_copy(copies: _Copies, database: dict) -> tuple[list[str], list[str]]:
    """Those a new copy can be made on now, and the others, which may be on their way
    up."""
    in_use = [copy for copy in copies.claims if not copies.stays_aside(copy)]
    taken = {hostname for copy in in_use for hostname in copies.where[copy]}
    wanted = ((database["spec"].get("affinity") or {}).get("nodeSelector") or {}).items()
    free, coming = [], []
    for hostname, node in sorted(copies.nodes.items()):
        if hostname not in taken:
            fits = node.ready and not node.closed and wanted <= node.labels.items()
            (free if fits else coming).append(hostname)
    return free, coming


def _is_making_a_standby(job: dict) -> bool:
    """And not the first copy, nor one from a backup or another database: those Jobs
    have other roles, and nothing here may stop them."""
    role = (job["metadata"].get("labels") or {}).get("cnpg.io/jobRole")
    return role == "join" and not k8s_api._job_finished(job)


def _new_copies(log: Any, now: datetime, copies: _Copies, database: dict) -> None:
    """A new copy is made on a node that has none. Until there is one, its claim only
    keeps the place."""
    unmade = [
        copy
        for copy, claims in sorted(copies.claims.items())
        if copies.marks[copy] == NO_NODE
        or any(_annotations(claim).get(_STATUS) not in (_READY, _DETACHED) for claim in claims)
    ]
    if not unmade:
        return
    jobs = k8s_api._get_items(_JOBS + _ITS)
    free, coming = _nodes_without_a_copy(copies, database)
    primaries = _primaries(database)
    for copy in unmade:
        its = _jobs_of(copy, jobs)
        if not its or not all(_is_making_a_standby(job) for job in its) or copy in primaries:
            continue
        age = min(_seconds_since(job["metadata"].get("creationTimestamp"), now) for job in its)
        if copies.marks[copy] == NO_NODE:
            stop = True  # left over: the pass that kept the place could not delete it
        elif copies.where[copy]:
            stop = bool(copies.beside(copy))
        else:
            stop = age >= COMING_WITHIN_S or not (free or coming)
        # The claim before the Job: a claim that no Job is filling is deleted after a
        # while (#6325), and one that has changed since it was read may have a new Job.
        marks = _aside(stays=NO_NODE)
        if stop and all(_patch(_CLAIMS, claim, marks) for claim in copies.claims[copy]):
            copies.marks[copy] = NO_NODE
            for job in its:
                _delete_job(job, job["metadata"])  # not one that has finished since
            log.warning(
                "supervisor.postgres.new_copy_waits_for_a_node",
                copy=copy,
                node=min(copies.where[copy], default=None),
                reason="the operator starts no other copy while the Job of a new one waits",
            )

    # A claim that is still in use would go later, and leave the operator's next Job
    # without one (#6439).
    kept = [
        copy
        for copy in unmade
        if copies.marks[copy] == NO_NODE
        and not _jobs_of(copy, jobs)
        and not _has_a_pod(copies.claims[copy], copies.pods)
    ]
    # With a free node every place that is kept goes, not one for each: the operator
    # makes no copy at all while one that it counts does not answer. Without one, only
    # those that the database no longer wants.
    wanted = int(database["spec"]["instances"])
    if not free:
        kept = kept[: max(len(copies.claims) - wanted, 0)]
    for copy in kept:
        for claim in copies.claims.pop(copy):
            path = f"{_CLAIMS}/{quote(claim['metadata']['name'])}"
            k8s_api._delete_exact(path, claim["metadata"])
        log.info(
            "supervisor.postgres.new_copy_no_longer_waits", copy=copy, free=free, wanted=wanted
        )


def _lost_copies(log: Any, copies: _Copies, made: list[str], primaries: set[str]) -> str:
    """Once a live node waits for its copy, those on lost nodes are set aside. What
    stands in the way, when the primary is one of them."""
    waiting = [
        copy
        for copy in sorted(made)
        if _over(copies.pods.get(copy)) and copies.on(copy, ready=True)
    ]
    lost = [
        copy
        for copy in sorted(copies.claims)
        if waiting and copies.on(copy, ready=False, for_s=LOST_AFTER_S)
    ]
    failure = ""
    for copy in lost:
        node = min(copies.where[copy])
        if copy in primaries:
            failure = (
                f"{copy} on the lost node {node} is the primary: "
                f"{', '.join(waiting)} can only start once another copy has taken over"
            )
        elif _set_aside(copy, copies.claims[copy], copies.pods.get(copy)):
            log.warning(
                "supervisor.postgres.lost_copy_set_aside",
                copy=copy,
                node=node,
                waiting=waiting,
                reason="the operator starts no copy while it waits for the one on the lost node",
            )
    return failure


def _pass(log: Any, now: datetime) -> tuple[list[dict[str, object]], str]:
    """The copies that stay aside, for the console, and why a live one has to wait."""
    claims: dict[str, list[dict]] = {}
    for claim in k8s_api._get_items(_CLAIMS + _ITS):
        copy = k8s_api._cnpg_instance_of(claim, _DATABASE)
        if copy and not _going(claim):
            claims.setdefault(copy, []).append(claim)
    if len(claims) < 2:
        return [], ""
    pods = {pod["metadata"]["name"]: pod for pod in k8s_api._get_items(_PODS + _ITS)}
    made = [
        copy
        for copy, its in claims.items()
        if all(_annotations(claim).get(_STATUS) == _READY for claim in its)
    ]
    if len(made) == len(claims) and all(_node_of(pods.get(copy)) for copy in made):
        return [], ""

    copies = _Copies(
        claims,
        pods,
        marks={copy: _mark(its) for copy, its in claims.items()},
        nodes=_nodes(now),
        where={copy: _hostnames(its) for copy, its in claims.items()},
    )
    database = _database()
    if not database:
        return [], ""
    primaries = _primaries(database)
    _nodes_that_are_back(log, copies, primaries)
    _second_copies(log, copies, primaries)
    _new_copies(log, now, copies, database)
    failure = _lost_copies(log, copies, made, primaries)
    aside: list[dict[str, object]] = []
    for copy in sorted(claims):
        if copies.stays_aside(copy):
            told: dict[str, object] = {"instance": copy, "verdict": copies.marks[copy]}
            if copies.marks[copy] == EXTRA:
                told["node"] = min(copies.where[copy], default=None)
                told["beside"] = copies.running_beside(copy)
            aside.append(told)
    return aside, failure


def let_the_live_copies_start(log: Any, now: datetime | None = None) -> None:
    """One pass of the main loop. Two members may do it at once: each change names
    the version that was read, so the second one changes nothing."""
    global _failure_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not appliance_state.is_control_plane_member()
    ):
        appliance_state.postgres_instances = []
        return
    try:
        appliance_state.postgres_instances, failure = _pass(log, now or datetime.now(UTC))
    except (RuntimeError, OSError, ValueError) as exc:
        failure = str(exc)[:300]
    if failure and failure != _failure_logged:
        log.warning("supervisor.postgres.live_copy_waits", error=failure)
    _failure_logged = failure
