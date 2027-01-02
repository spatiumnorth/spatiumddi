"""Take a node out of the MetalLB VIPs before the drain stops its web pod (#5764).

The web VIP's Service has ``externalTrafficPolicy: Local``. In MetalLB BGP
mode every node with a web pod announces the VIP's /32, and the router spreads
new connections over those nodes. When the drain evicts a node's web pod, the
pod stops serving, and two things react to the same EndpointSlice change:

* kube-proxy on that node drops the VIP's traffic at once, since the Service
  has no local endpoint left;
* the node's MetalLB speaker withdraws the /32, but the router hears of it
  only after MetalLB's FRRConfiguration window (up to 3 s), frr-k8s' fixed
  3 s reload debounce and the FRR reload: 4 to 9 s on the issue's rig.

In between, the router still sends a share of the new connections to a node
that drops them, and each one waits out a SYN retransmit (1 s, 3 s, 7 s) or
fails. Nothing the pod does can reorder the two.

So the drain takes the node out of MetalLB first. A Node labelled
``node.kubernetes.io/exclude-from-external-load-balancers`` announces nothing:
every speaker reprocesses every Service on that label change, the labelled
node's BGP speaker withdraws its /32s (in L2 mode another node takes the VIP
over), and its web pod keeps serving the connections that still arrive. After
``WITHDRAW_WAIT_S`` the drain evicts as before, and the label comes off once
the eviction loop ends. That is safe as soon as the web pod is gone: a node
with no local endpoint announces nothing, and the new web pod, which cannot
land on the cordoned node, is announced only once it is ready.

The label is set only when it can help and cannot hurt: the node runs a ready
web pod, which the drain is about to evict, a web pod on another node is ready
to take the VIP's traffic, and a MetalLB speaker runs on the node. A one-node
appliance never meets the second condition, so its drain is unchanged.

The label takes every MetalLB VIP off the node for the length of the drain,
not only the web VIP: a DNS or DHCP relay VIP whose pods run on this node
alone (DaemonSets, which the drain leaves in place) goes quiet a minute or so
earlier than the reboot that follows would take it.

Only a label this module set is ever removed. Its value is ``LABEL_VALUE``, so
an operator's own exclusion (any other value) is left alone, before and after.
A label left behind would keep the node out of every VIP for good, so it
carries an expiry (``EXPIRES_ANNOTATION``, Unix seconds) and the
``release_expired_lb_exclusions`` beat removes an expired one: the case of a
worker lost mid-drain, whose ``finally`` never ran.

Failure policy: never fail the drain. Every problem here falls back to the
drain as it was before (evict at once) and is recorded in the step's detail.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import structlog

from app.services.appliance import k8s

logger = structlog.get_logger(__name__)

LABEL = "node.kubernetes.io/exclude-from-external-load-balancers"
LABEL_VALUE = "spatium-drain"
EXPIRES_ANNOTATION = "spatium.io/lb-exclusion-expires"

# Long enough for the withdrawal to reach the router: MetalLB's
# FRRConfiguration window (up to 3 s), frr-k8s' reload debounce (3 s) and the
# reload. The issue measured 4 to 9 s from the speaker's trigger to the
# router's drop.
WITHDRAW_WAIT_S = 15.0
# The expiry outlasts the wait, the drain's whole timeout and this margin; the
# drain's own ``finally`` normally removes the label long before.
EXPIRY_MARGIN_S = 300.0

_RESTORE_ATTEMPTS = 3
_RESTORE_RETRY_S = 2.0

_WEB_COMPONENT = "frontend"
# Where the spatiumddi-metallb chart installs MetalLB (and where the Fleet
# screen reads its pods).
METALLB_NAMESPACE = "metallb-system"


def _labels(obj: dict[str, Any]) -> dict[str, str]:
    return (obj.get("metadata") or {}).get("labels") or {}


def _is_web_pod(pod: dict[str, Any]) -> bool:
    return _labels(pod).get("app.kubernetes.io/component") == _WEB_COMPONENT


def _is_speaker_pod(pod: dict[str, Any]) -> bool:
    # Named the way the Fleet screen counts speakers (``metallb-speaker`` in the
    # pod name, ``_metallb_pod_status`` in the supervisor router).
    name = (pod.get("metadata") or {}).get("name") or ""
    return "metallb-speaker" in name and k8s.pod_is_owned_by_daemonset(pod)


def _is_ready(pod: dict[str, Any]) -> bool:
    if (pod.get("metadata") or {}).get("deletionTimestamp"):
        return False
    status = pod.get("status") or {}
    if status.get("phase") != "Running":
        return False
    return any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in status.get("conditions") or []
    )


def _node_of(pod: dict[str, Any]) -> str | None:
    return (pod.get("spec") or {}).get("nodeName")


def _skip_reason(node_name: str) -> str | None:
    """Why the node must keep its announcements, or None to withdraw them.

    Raises ``k8s.KubeapiUnavailableError`` when a read fails."""
    # The release's own namespace holds the web pods of every node.
    web = [p for p in k8s.list_pods() if _is_web_pod(p) and _is_ready(p)]
    if not any(_node_of(p) == node_name for p in web):
        return "no ready web pod on the node"
    if not any(_node_of(p) not in (None, node_name) for p in web):
        return "no ready web pod on another node to take the VIP"
    speakers = k8s.list_pods(METALLB_NAMESPACE)
    if not any(_is_speaker_pod(p) and _node_of(p) == node_name for p in speakers):
        return "no MetalLB speaker on the node"
    status, node = k8s.get_node(node_name)
    if status != 200 or node is None:
        return f"node read returned {status}"
    value = _labels(node).get(LABEL)
    if value is not None and value != LABEL_VALUE:
        return f"the node already carries {LABEL}={value!r}, which is not ours: left alone"
    return None


async def withdraw(node_name: str, *, drain_timeout_s: float) -> dict[str, Any]:
    """Label the node out of MetalLB and wait for the withdrawal.

    Returns the step-detail record. ``skipped`` means nothing was written;
    otherwise the caller must call ``restore`` once the eviction loop ends,
    even when the write failed (it may have landed all the same) or this wait
    was cut short. ``excluded`` is True when the label was set and the wait
    ran."""
    try:
        reason = _skip_reason(node_name)
    except Exception as exc:  # noqa: BLE001 - never fail the drain
        reason = f"cluster read failed: {exc}"
    if reason is not None:
        return {"excluded": False, "skipped": reason}
    expires = int(time.time() + WITHDRAW_WAIT_S + drain_timeout_s + EXPIRY_MARGIN_S)
    patch = {
        "metadata": {
            "labels": {LABEL: LABEL_VALUE},
            "annotations": {EXPIRES_ANNOTATION: str(expires)},
        }
    }
    try:
        status, error = k8s.patch_node(node_name, patch)
    except Exception as exc:  # noqa: BLE001 - never fail the drain
        status, error = 0, str(exc)
    if error is not None:
        logger.warning("lb_exclusion_not_set", node=node_name, status=status, error=error)
        return {"excluded": False, "error": f"label not set: {error}"}
    logger.info("lb_exclusion_set", node=node_name, wait_s=WITHDRAW_WAIT_S, expires=expires)
    await asyncio.sleep(WITHDRAW_WAIT_S)
    return {"excluded": True, "wait_s": WITHDRAW_WAIT_S, "expires": expires}


def _removal_patch() -> dict[str, Any]:
    return {"metadata": {"labels": {LABEL: None}, "annotations": {EXPIRES_ANNOTATION: None}}}


async def restore(node_name: str) -> dict[str, Any]:
    """Remove the label ``withdraw`` set, if it still carries our value.

    Retries a failed read or write a few times; what is still left after that
    is the beat's, at the label's expiry."""
    error: str | None = None
    for attempt in range(_RESTORE_ATTEMPTS):
        if attempt:
            await asyncio.sleep(_RESTORE_RETRY_S)
        try:
            status, node = k8s.get_node(node_name)
        except Exception as exc:  # noqa: BLE001 - never fail the drain
            error = f"node read failed: {exc}"
            continue
        if status == 404:
            return {"restored": False, "note": "node gone"}
        if status != 200 or node is None:
            error = f"node read returned {status}"
            continue
        if _labels(node).get(LABEL) != LABEL_VALUE:
            return {"restored": False, "note": "no label of ours on the node"}
        try:
            _status, error = k8s.patch_node(node_name, _removal_patch())
        except Exception as exc:  # noqa: BLE001 - never fail the drain
            error = str(exc)
        if error is None:
            logger.info("lb_exclusion_removed", node=node_name)
            return {"restored": True}
    logger.warning("lb_exclusion_not_removed", node=node_name, error=error)
    return {"restored": False, "error": f"{error}; the beat removes it at its expiry"}


def release_expired(now: float | None = None) -> list[str]:
    """Remove every exclusion of ours whose expiry has passed (the beat).

    A label with no readable expiry counts as expired. Returns the nodes
    cleared; an unreachable kubeapi clears nothing."""
    now = time.time() if now is None else now
    try:
        status, nodes = k8s.list_nodes(f"{LABEL}={LABEL_VALUE}")
    except k8s.KubeapiUnavailableError:
        return []
    if status != 200:
        return []
    cleared: list[str] = []
    for node in nodes:
        meta = node.get("metadata") or {}
        name = meta.get("name")
        if not name or _labels(node).get(LABEL) != LABEL_VALUE:
            continue
        raw = (meta.get("annotations") or {}).get(EXPIRES_ANNOTATION)
        try:
            expires = float(raw) if raw is not None else 0.0
        except ValueError:
            expires = 0.0
        if expires > now:
            continue
        _status, error = k8s.patch_node(name, _removal_patch())
        if error is None:
            logger.warning("lb_exclusion_expired_removed", node=name, expires=raw)
            cleared.append(name)
        else:
            logger.warning("lb_exclusion_expired_not_removed", node=name, error=error)
    return cleared
