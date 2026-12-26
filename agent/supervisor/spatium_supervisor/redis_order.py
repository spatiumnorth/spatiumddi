"""#6516: Redis' first copy gets its node back when a later one took it.

Redis runs one copy per control-plane node, each on a volume of its own, and a
node takes one copy. The StatefulSet starts them in order: while the first is
not Ready it makes and removes no other.

A control plane that asks for two copies and has one node (the backup of a
larger one was restored onto it) keeps the second copy Pending. When that node
reboots, the first copy is made anew, and the scheduler may place the second one
before it. From then on the first waits for the node that holds its volume, the
second follows a master that is not there, and Redis stays down, and the worker
with it. Asking for a single copy does not end it: the StatefulSet still waits
for the first one before it removes the second.

So the later copy is deleted: the pod, never a volume. It is not made again
before the first one is Ready.

It runs from the main loop, not from a heartbeat's answer, because the control
plane may not answer without Redis.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from . import appliance_state, k8s_api

_NAMESPACE = "/api/v1/namespaces/spatium"
_PODS = f"{_NAMESPACE}/pods?labelSelector=" + quote(
    "app.kubernetes.io/instance=spatium-control,app.kubernetes.io/component=redis"
)

# How long the first copy must have waited for a node. One that starts normally
# is placed within seconds.
WAITS_S = 60

# The last failure logged, so that one that repeats is logged once.
_failure_logged = ""


def _condition(obj: dict, kind: str) -> dict:
    for cond in (obj.get("status") or {}).get("conditions") or []:
        if cond.get("type") == kind:
            return cond
    return {}


def _age_s(stamp: Any, now: datetime) -> float:
    """Seconds since a Kubernetes timestamp, 0 for one that cannot be read."""
    try:
        return (now - datetime.fromisoformat(str(stamp))).total_seconds()
    except (TypeError, ValueError):
        return 0.0


def _ordinal(pod: dict) -> int:
    tail = str(pod["metadata"]["name"]).rpartition("-")[2]
    return int(tail) if tail.isdigit() else -1


def _claim_of(pod: dict) -> str:
    for volume in (pod.get("spec") or {}).get("volumes") or []:
        claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
        if claim:
            return str(claim)
    return ""


def _claim_hostnames(claim: str) -> set[str]:
    """The nodes that hold the claim's volume; none while it has no volume."""
    status, body = k8s_api._request("GET", f"{_NAMESPACE}/persistentvolumeclaims/{quote(claim)}")
    if status == 404:
        return set()
    if status != 200:
        raise RuntimeError(f"claim {claim}: kubeapi status {status}")
    hostnames, _, error = k8s_api._pvc_pinned_hostnames(json.loads(body))
    if error:
        raise RuntimeError(f"claim {claim}: {error}")
    return hostnames


def copy_in_the_way(pods: list[dict], now: datetime) -> tuple[dict, dict, str] | None:
    """``(the later copy, the first one, the node)`` when the first copy has
    waited for ``WAITS_S`` and a later one sits on the Ready node that holds the
    first one's volume, else ``None``."""
    copies = sorted((pod for pod in pods if _ordinal(pod) >= 0), key=_ordinal)
    if not copies:
        return None
    first, *later = copies
    unplaced = _condition(first, "PodScheduled")
    claim = _claim_of(first)
    if (
        not claim
        or first["metadata"].get("deletionTimestamp")
        or unplaced.get("status") != "False"
        or _age_s(unplaced.get("lastTransitionTime"), now) < WAITS_S
    ):
        return None
    placed = {
        pod["spec"]["nodeName"]: pod
        for pod in later
        if pod["spec"].get("nodeName") and not pod["metadata"].get("deletionTimestamp")
    }
    hostnames = _claim_hostnames(claim) if placed else set()
    if not hostnames:
        return None
    for node in k8s_api._get_items("/api/v1/nodes"):
        name = node["metadata"]["name"]
        hostname = (node["metadata"].get("labels") or {}).get("kubernetes.io/hostname")
        ready = _condition(node, "Ready").get("status") == "True"
        if ready and hostname in hostnames and name in placed:
            return placed[name], first, name
    return None


def give_first_copy_its_node(log: Any, now: datetime | None = None) -> None:
    """One pass of the main loop, on every control-plane member: the delete names
    the pod that was read, so a second one finds nothing to do."""
    global _failure_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not appliance_state.is_control_plane_member()
    ):
        return
    try:
        found = copy_in_the_way(k8s_api._get_items(_PODS), now or datetime.now(UTC))
        if found:
            later, first, node = found
            meta = later["metadata"]
            k8s_api._delete_exact(f"{_NAMESPACE}/pods/{quote(meta['name'])}", meta)
            log.warning(
                "supervisor.redis.first_copy_gets_its_node",
                removed=meta["name"],
                waiting=first["metadata"]["name"],
                node=node,
                reason="Redis starts its copies in order, and this node holds the first one's data",
            )
    except (RuntimeError, OSError) as exc:
        failure = str(exc)[:200]
        if failure != _failure_logged:
            log.warning("supervisor.redis.copy_order_check_failed", error=failure)
        _failure_logged = failure
        return
    _failure_logged = ""
