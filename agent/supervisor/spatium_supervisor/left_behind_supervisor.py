"""#6607: a control-plane node that was off during an upgrade gets its supervisor back.

All supervisors come from one DaemonSet and run one image. It changes when the seed
starts the new release, and Kubernetes then replaces the pod of a node that is off
before any other. That node comes back on its old release, which does not have the new
image, and the pod never pulls it (``imagePullPolicy: Never``). So the new pod waited
for good, the node sent no heartbeat, and nobody on it carried out the upgrade that
would have brought the image.

The supervisors of the other nodes set the image of such a pod to the newest one that
the DaemonSet had before and the node has. Kubernetes allows that on a pod that exists,
and the DaemonSet controller goes by a pod's revision, not by its image, so it leaves
the pod alone. The node's supervisor starts, and Fleet can upgrade the node.

Once the node has the newest image, a pod with an older one is deleted, and the
DaemonSet makes the next. The node's upgrade brings that image a minute or two before
the node restarts. The restart alone would not do: after a power cut it is still the
same pod.

Every control-plane member acts, not one for all as in the other repairs: that one is
the first Ready node by name, which may be the very node without a supervisor. Two may
do it at once: a change names the version of the pod that was read, a deletion the pod.

It takes one node whose supervisor has this step. In the first upgrade into such a
release that may be the seed alone, and the chart sees to it that the seed gets the new
supervisor: a node without the image does not use up the DaemonSet's ``maxUnavailable``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from . import appliance_state, k8s_api

_NAME = "spatium-supervisor"  # the DaemonSet, and the container in its pods
_ITS = "?labelSelector=" + quote(f"app.kubernetes.io/name={_NAME}")
_PODS = "/api/v1/namespaces/spatium/pods"
_REVISIONS = "/apis/apps/v1/namespaces/spatium/controllerrevisions"
_REVISION = "controller-revision-hash"

# How long a pod must have waited. k3s may still be reading in the images of the
# release that a node has just started. It is counted from the pod's start, which a
# pod keeps over a reboot: one that waits right after a reboot gets no such time. It
# then runs an older image until the newest one has come in.
WAITED_S = 60

# The pods, by uid, whose node has no image they could run: said once for each.
_told: set[str] = set()
# The last failure logged, so that one that repeats is logged once.
_failure_logged = ""


def _image(spec: dict) -> str:
    return next((c.get("image") or "" for c in spec["containers"] if c["name"] == _NAME), "")


def _waits(pod: dict, now: datetime) -> bool:
    status = pod.get("status") or {}
    states = [c.get("state") or {} for c in status.get("containerStatuses") or []]
    if not any((s.get("waiting") or {}).get("reason") == "ErrImageNeverPull" for s in states):
        return False
    try:
        since = datetime.fromisoformat(str(status.get("startTime")))
        return (now - since).total_seconds() >= WAITED_S
    except (TypeError, ValueError):
        return False


def _images_there() -> dict[str, set[str]]:
    """The images each Ready node has, by the node's name. A node on a release before
    #6745 names only its 50 biggest."""
    out: dict[str, set[str]] = {}
    for node in k8s_api._get_items("/api/v1/nodes"):
        status = node.get("status") or {}
        ready = [c for c in status.get("conditions") or [] if c.get("type") == "Ready"]
        if any(c.get("status") == "True" for c in ready):
            images = status.get("images") or []
            out[node["metadata"]["name"]] = {n for i in images for n in i.get("names") or []}
    return out


def _set_image(pod: dict, image: str) -> bool:
    """False when the pod has changed or gone since it was read."""
    meta = pod["metadata"]
    path = f"{_PODS}/{quote(meta['name'])}"
    status, resp = k8s_api._request(
        "PATCH",
        path,
        body=json.dumps(
            {
                "metadata": {"resourceVersion": meta["resourceVersion"]},
                "spec": {"containers": [{"name": _NAME, "image": image}]},
            }
        ).encode(),
        content_type="application/strategic-merge-patch+json",
    )
    if status in (404, 409):
        return False
    if status != 200:
        raise RuntimeError(f"kubeapi PATCH {path}: status {status}: {resp[:200]!r}")
    return True


def _pass(log: Any, now: datetime) -> None:
    pods = [
        pod
        for pod in k8s_api._get_items(_PODS + _ITS)
        if not pod["metadata"].get("deletionTimestamp")
    ]
    if len({_image(pod["spec"]) for pod in pods}) < 2 and not any(_waits(p, now) for p in pods):
        return
    revisions = sorted(k8s_api._get_items(_REVISIONS + _ITS), key=lambda r: -r["revision"])
    if not revisions:
        return
    revision = revisions[0]["metadata"]["labels"][_REVISION]
    newest, *older = [_image(r["data"]["spec"]["template"]["spec"]) for r in revisions]
    older = [image for image in older if image != newest]
    there = _images_there()
    for pod in pods:
        meta, image, node = pod["metadata"], _image(pod["spec"]), pod["spec"].get("nodeName")
        # A pod of an older revision is the DaemonSet's to replace.
        if node not in there or meta["labels"].get(_REVISION) != revision:
            continue
        said = {"node": node, "pod": meta["name"], "image": image}
        if newest in there[node]:
            if image in older:
                k8s_api._delete_exact(f"{_PODS}/{quote(meta['name'])}", {"uid": meta["uid"]})
                log.info("supervisor.left_behind.pod_renewed", **said, new_image=newest)
        elif _waits(pod, now):
            has = next((i for i in older if i in there[node]), "")
            if has and has != image and _set_image(pod, has):
                log.warning(
                    "supervisor.left_behind.older_image_set",
                    **said,
                    older_image=has,
                    reason="the node has no newer one until it is upgraded",
                )
            elif not has and meta["uid"] not in _told:
                _told.add(meta["uid"])
                log.warning("supervisor.left_behind.no_image", **said)


def start_left_behind_supervisors(log: Any, now: datetime | None = None) -> None:
    """One pass of the main loop."""
    global _failure_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not appliance_state.is_control_plane_member()
    ):
        return
    failure = ""
    try:
        _pass(log, now or datetime.now(UTC))
    except (RuntimeError, OSError) as exc:
        failure = str(exc)[:200]
        if failure != _failure_logged:
            log.warning("supervisor.left_behind.check_failed", error=failure)
    _failure_logged = failure
