"""#6563: a change reaches the agents on the live nodes while a node is lost.

The DNS, DHCP and looking-glass agents are DaemonSets that replace one pod at a
time (``maxUnavailable: 1``). Only a node's own kubelet can confirm that a pod
there has stopped, so the pod of a node that is gone stays in the cluster's list,
and Kubernetes counts it as that one. It then replaces no other: a new agent key,
a new setting and a restart from the console all waited until the node was back.

So the supervisor takes that pod out of the list, as ``kubectl delete --force``
does. Kubernetes goes on with the live nodes by itself, one at a time, and makes
no pod for the lost node before it is back.

Why not a higher ``maxUnavailable`` in the chart: it would have to come down the
moment the node is back, or two live servers could stop at once.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from . import appliance_state, k8s_api
from .service_lifecycle import SUPERVISED_SERVICES

_PODS = "/api/v1/namespaces/spatium/pods"
_DAEMONSETS = "/apis/apps/v1/namespaces/spatium/daemonsets"

# How long a node must have been away. A reboot is over before that.
GONE_S = 300

# The last failure logged, so that one that repeats is logged once.
_failure_logged = ""


def _gone(node: dict, now: datetime) -> bool:
    for cond in (node.get("status") or {}).get("conditions") or []:
        if cond.get("type") == "Ready" and cond.get("status") != "True":
            try:
                since = datetime.fromisoformat(str(cond.get("lastTransitionTime")))
                return (now - since).total_seconds() >= GONE_S
            except (TypeError, ValueError):
                return False
    return False


def _waits(ds: dict) -> bool:
    """Whether a live node has no pod of the newest template yet, by the numbers of
    the DaemonSet controller, which leave out a node that is gone."""
    status = ds.get("status") or {}
    return status.get("observedGeneration") == ds["metadata"]["generation"] and status.get(
        "updatedNumberScheduled", 0
    ) < status.get("desiredNumberScheduled", 0)


def remove_lost_agent_pods(log: Any, now: datetime | None = None) -> None:
    """One pass of the main loop. Every control-plane member looks, one acts."""
    global _failure_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not appliance_state.is_control_plane_member()
    ):
        return
    now = now or datetime.now(UTC)
    try:
        nodes = k8s_api._get_items("/api/v1/nodes")
        gone = {node["metadata"]["name"] for node in nodes if _gone(node, now)}
        if gone and k8s_api.is_blocking_join_actor(os.environ.get("NODE_NAME", "").strip().lower()):
            waiting = {
                ds["metadata"]["uid"]: ds["metadata"]["name"]
                for ds in k8s_api._get_items(_DAEMONSETS)
                if ds["metadata"]["name"] in SUPERVISED_SERVICES and _waits(ds)
            }
            for pod in k8s_api._get_items(_PODS) if waiting else []:
                meta, node = pod["metadata"], pod["spec"].get("nodeName")
                owners = {ref.get("uid") for ref in meta.get("ownerReferences") or []}
                for uid in owners & waiting.keys() if node in gone else ():
                    k8s_api._delete_exact(
                        f"{_PODS}/{quote(meta['name'])}", meta, gracePeriodSeconds=0
                    )
                    log.warning(
                        "supervisor.agents.lost_pod_removed",
                        agent=waiting[uid],
                        pod=meta["name"],
                        node=node,
                        reason="the agents on the live nodes waited for it",
                    )
    except (RuntimeError, OSError) as exc:
        failure = str(exc)[:200]
        if failure != _failure_logged:
            log.warning("supervisor.agents.lost_pod_check_failed", error=failure)
        _failure_logged = failure
        return
    _failure_logged = ""
