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

It runs from the main loop, on every control-plane member: when it is needed the
database may be down, and then no heartbeat is answered.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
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

# A node that only reboots is Ready again well before this. The rollouts of the
# api, the worker and the web UI count a node as gone after the same time (#6516).
LOST_AFTER_S = 300
# How long a node must be back: one that comes and goes would hold the others up for
# five minutes more each time.
BACK_AFTER_S = 60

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


def _set_aside_as(claims: list[dict]) -> str:
    """The status that a copy had before it was set aside; "" when it is in use, whatever
    note was left on its claim."""
    for claim in claims:
        noted = _annotations(claim)
        if noted.get(_STATUS) == _DETACHED and noted.get(SET_ASIDE):
            return str(noted[SET_ASIDE])
    return ""


def _has_a_pod(claims: list[dict], pods: dict[str, dict]) -> bool:
    """One of the copy's own, or of a Job."""
    names = {claim["metadata"]["name"] for claim in claims}
    return any(
        (volume.get("persistentVolumeClaim") or {}).get("claimName") in names
        for pod in pods.values()
        for volume in pod["spec"].get("volumes") or []
    )


def _nodes(now: datetime) -> dict[str, tuple[bool, float]]:
    """Whether each node, by its hostname, is Ready, and for how many seconds that
    has been so."""
    out: dict[str, tuple[bool, float]] = {}
    for node in k8s_api._get_items("/api/v1/nodes"):
        hostname = str((node["metadata"].get("labels") or {}).get("kubernetes.io/hostname"))
        for cond in (node.get("status") or {}).get("conditions") or []:
            if cond.get("type") == "Ready":
                try:
                    since = datetime.fromisoformat(str(cond.get("lastTransitionTime")))
                    seconds = max((now - since).total_seconds(), 0.0)
                except (TypeError, ValueError):
                    seconds = 0.0
                out[hostname] = cond.get("status") == "True", seconds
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


def _primaries() -> set[str]:
    """The copies the database's primary is or is to be. None at all while it is
    being installed or restored, and while the operator is told to leave it."""
    status, resp = k8s_api._request("GET", _CLUSTER)
    if status == 404:
        return set()
    if status != 200:
        raise RuntimeError(f"kubeapi GET {_CLUSTER}: status {status}")
    cluster = json.loads(resp)
    names = cluster.get("status") or {}
    if (
        _going(cluster)
        or _annotations(cluster).get("cnpg.io/hibernation") == "on"
        or _annotations(cluster).get("cnpg.io/reconciliationLoop") == "disabled"
        or not names.get("currentPrimary")
    ):
        return set()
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


def _set_aside(copy: str, claims: list[dict], pod: dict | None) -> bool:
    """Whether there was something left to do. The claims go before the pod: a copy
    without a pod whose claim is still ready is one the operator starts."""
    done = made = False
    in_use = [claim for claim in claims if _annotations(claim).get(_STATUS) != _DETACHED]
    if in_use:
        # A finished copy Job would have the operator mark the claim ready again,
        # and an unfinished one keeps it from making any pod.
        for job in k8s_api._get_items(_JOBS + _ITS):
            meta = job["metadata"]
            if (meta.get("labels") or {}).get("cnpg.io/instanceName") == copy and not _going(job):
                made |= k8s_api._job_finished(job)
                k8s_api._delete_exact(
                    f"{_JOBS}/{quote(meta['name'])}",
                    {"uid": meta["uid"]},
                    propagationPolicy="Background",
                )
    for claim in in_use:
        # As the operator has it: ready once the Job has finished, and no status is this one.
        before = _READY if made else _annotations(claim).get(_STATUS) or _INITIALIZING
        if not _patch(_CLAIMS, claim, {"annotations": {_STATUS: _DETACHED, SET_ASIDE: before}}):
            return done
        done = True
    if pod and _going(pod) and pod["metadata"].get("ownerReferences"):
        done |= _patch(_PODS, pod, {"ownerReferences": None})
    elif pod and not _going(pod) and not pod["spec"].get("nodeName"):
        # It waits for the lost node, and has never run.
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


def _take_back(claims: list[dict]) -> bool:
    done = False
    for claim in claims:
        before = _annotations(claim).get(SET_ASIDE)
        if before:
            done |= _patch(_CLAIMS, claim, {"annotations": {_STATUS: before, SET_ASIDE: None}})
    return done


def _pass(log: Any, now: datetime) -> None:
    copies: dict[str, list[dict]] = {}
    for claim in k8s_api._get_items(_CLAIMS + _ITS):
        copy = k8s_api._cnpg_instance_of(claim, _DATABASE)
        if copy and not _going(claim):
            copies.setdefault(copy, []).append(claim)
    if len(copies) < 2:
        return
    pods = {pod["metadata"]["name"]: pod for pod in k8s_api._get_items(_PODS + _ITS)}
    aside = {copy: was for copy, claims in copies.items() if (was := _set_aside_as(claims))}
    waiting = [
        copy
        for copy, claims in copies.items()
        if copy not in aside
        and _over(pods.get(copy))
        and all(_annotations(claim).get(_STATUS) == _READY for claim in claims)
    ]
    if not aside and not waiting:
        return

    nodes = _nodes(now)
    where = {copy: _hostnames(claims) for copy, claims in copies.items()}

    def on(copy: str, *, ready: bool, for_s: float) -> bool:
        """Whether every node that holds the copy has been (not) Ready that long."""
        states = [nodes.get(hostname) for hostname in where[copy]]
        return bool(states) and all(s and s[0] is ready and s[1] >= for_s for s in states)

    back = [
        copy
        for copy in aside
        if on(copy, ready=True, for_s=BACK_AFTER_S) and not _going(pods.get(copy))
    ]
    waiting = [copy for copy in waiting if on(copy, ready=True, for_s=0)]
    lost = [copy for copy in copies if waiting and on(copy, ready=False, for_s=LOST_AFTER_S)]
    primaries = _primaries() if back or lost else set()
    if not primaries:
        return
    for copy in back:
        node = min(where[copy])
        if aside[copy] != _INITIALIZING:
            if _take_back(copies[copy]):
                log.info("supervisor.postgres.copy_taken_back", copy=copy, node=node)
        elif _make_anew(copies[copy], pods, primaries):
            log.info(
                "supervisor.postgres.half_made_copy_deleted",
                copy=copy,
                node=node,
                reason="its node was lost while it was being made; the operator makes it anew",
            )
    for copy in sorted(set(lost) - primaries):
        if _set_aside(copy, copies[copy], pods.get(copy)):
            log.warning(
                "supervisor.postgres.lost_copy_set_aside",
                copy=copy,
                node=min(where[copy]),
                waiting=sorted(waiting),
                reason="the operator starts no copy while it waits for the one on the lost node",
            )
    for copy in primaries.intersection(lost):
        raise RuntimeError(
            f"{copy} on the lost node {min(where[copy])} is the primary: "
            f"{', '.join(sorted(waiting))} can only start once another copy has taken over"
        )


def let_the_live_copies_start(log: Any, now: datetime | None = None) -> None:
    """One pass of the main loop. Two members may do it at once: each change names
    the version that was read, so the second one changes nothing."""
    global _failure_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not appliance_state.is_control_plane_member()
    ):
        return
    failure = ""
    try:
        _pass(log, now or datetime.now(UTC))
    except (RuntimeError, OSError, ValueError) as exc:
        failure = str(exc)[:300]
        if failure != _failure_logged:
            log.warning("supervisor.postgres.live_copy_waits", error=failure)
    _failure_logged = failure
