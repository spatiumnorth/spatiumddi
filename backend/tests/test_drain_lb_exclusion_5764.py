"""The drain takes its node out of the MetalLB VIPs before it evicts (#5764).

In MetalLB BGP mode, evicting a node's web pod stopped its endpoint at once,
so kube-proxy on that node dropped new VIP connections at once, while the
router heard of the withdrawal 4 to 9 s later. The drain now labels the node
``node.kubernetes.io/exclude-from-external-load-balancers`` first, waits for
the withdrawal, evicts, and takes the label off again however the eviction
loop ends. The label is ours only by its value, an expiry annotation bounds
it, and a beat removes an expired one, so no path leaves a node out of the
VIPs for good.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from app.services.appliance import k8s
from app.services.upgrades import lb_exclusion, per_node

LABEL = lb_exclusion.LABEL
EXPIRES = lb_exclusion.EXPIRES_ANNOTATION


def _pod(name: str, namespace: str, node: str, *, owner: str, ready: bool = True) -> dict[str, Any]:
    return {
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {},
            "ownerReferences": [{"kind": owner, "controller": True}],
        },
        "spec": {"nodeName": node},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
        },
    }


def _web(node: str, *, ready: bool = True) -> dict[str, Any]:
    pod = _pod(f"spatium-frontend-{node}", "spatium", node, owner="ReplicaSet", ready=ready)
    pod["metadata"]["labels"]["app.kubernetes.io/component"] = "frontend"
    return pod


def _speaker(node: str) -> dict[str, Any]:
    return _pod(f"spatium-metallb-speaker-{node}", "metallb-system", node, owner="DaemonSet")


class _Cluster:
    """Three nodes as kubeapi answers the drain of node-1, with one log of every
    call (the waits included) so a test can read their order."""

    def __init__(
        self,
        *,
        labels: dict[str, str] | None = None,
        other_web_ready: bool = True,
        speaker_on_node_1: bool = True,
        set_status: int = 200,
        evict_status: int = 201,
    ) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.labels: dict[str, str] = dict(labels or {})
        self.annotations: dict[str, str] = {}
        self.web = [_web("node-1"), _web("node-2", ready=other_web_ready)]
        self.web.append(_web("node-3", ready=other_web_ready))
        nodes = ["node-1", "node-2", "node-3"] if speaker_on_node_1 else ["node-2", "node-3"]
        self.speakers = [_speaker(n) for n in nodes]
        # node-1's own pods: its web pod and an api pod, until they are evicted.
        self.on_node = [self.web[0], _pod("spatium-api-1", "spatium", "node-1", owner="ReplicaSet")]
        self.set_status = set_status
        self.evict_status = evict_status
        self.removal_status = 200

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(k8s, "list_pods", self.list_pods)
        monkeypatch.setattr(k8s, "list_pods_on_node", self.list_pods_on_node)
        monkeypatch.setattr(k8s, "evict_pod", self.evict_pod)
        monkeypatch.setattr(k8s, "get_node", self.get_node)
        monkeypatch.setattr(k8s, "patch_node", self.patch_node)
        monkeypatch.setattr(per_node, "_POLL_INTERVAL_S", 0.0)
        monkeypatch.setattr(asyncio, "sleep", self.sleep)

    async def sleep(self, seconds: float, *_a: Any, **_k: Any) -> None:
        if seconds:
            self.calls.append(("sleep", seconds))

    def list_pods(self, namespace: str | None = None) -> list[dict[str, Any]]:
        return list(self.speakers if namespace == lb_exclusion.METALLB_NAMESPACE else self.web)

    def list_pods_on_node(self, node_name: str) -> list[dict[str, Any]]:
        self.calls.append(("list_pods_on_node", node_name))
        return list(self.on_node)

    def evict_pod(self, name: str, namespace: str, **_kw: Any) -> tuple[int, str | None]:
        self.calls.append(("evict", name))
        if self.evict_status in (200, 201):
            self.on_node = [p for p in self.on_node if p["metadata"]["name"] != name]
            return self.evict_status, None
        return (
            self.evict_status,
            "Cannot evict pod as it would violate the pod's disruption budget.",
        )

    def get_node(self, name: str) -> tuple[int, dict[str, Any] | None]:
        meta = {"name": name, "labels": dict(self.labels), "annotations": dict(self.annotations)}
        return 200, {"metadata": meta}

    def patch_node(self, name: str, patch: dict[str, Any]) -> tuple[int, str | None]:
        meta = patch.get("metadata") or {}
        value = (meta.get("labels") or {}).get(LABEL)
        removal = LABEL in (meta.get("labels") or {}) and value is None
        self.calls.append(("unlabel" if removal else "label", name, value, dict(meta)))
        status = self.removal_status if removal else self.set_status
        if status not in (200, 201):
            return status, f"kubeapi status {status}: forbidden"
        for key, val in (meta.get("labels") or {}).items():
            if val is None:
                self.labels.pop(key, None)
            else:
                self.labels[key] = val
        for key, val in (meta.get("annotations") or {}).items():
            if val is None:
                self.annotations.pop(key, None)
            else:
                self.annotations[key] = val
        return status, None

    def first(self, kind: str) -> int:
        return next(i for i, c in enumerate(self.calls) if c[0] == kind)

    def kinds(self) -> list[Any]:
        return [c[0] for c in self.calls]


@pytest.mark.asyncio
async def test_drain_takes_the_node_out_of_metallb_before_the_first_eviction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = _Cluster()
    cluster.install(monkeypatch)
    before = time.time()

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    label, sleep, evict = cluster.first("label"), cluster.first("sleep"), cluster.first("evict")
    unlabel = cluster.first("unlabel")
    # Label, then the wait for the withdrawal, then the first eviction; the
    # label comes off only after the loop saw the node empty.
    assert label < sleep < evict < unlabel
    assert cluster.calls[sleep] == ("sleep", lb_exclusion.WITHDRAW_WAIT_S)
    assert lb_exclusion.WITHDRAW_WAIT_S >= 10.0
    assert cluster.calls[label][1:3] == ("node-1", lb_exclusion.LABEL_VALUE)
    expires = float(cluster.calls[label][3]["annotations"][EXPIRES])
    assert expires >= before + lb_exclusion.WITHDRAW_WAIT_S + 5.0
    last_listing = max(i for i, c in enumerate(cluster.calls) if c[0] == "list_pods_on_node")
    assert last_listing < unlabel
    assert LABEL not in cluster.labels and EXPIRES not in cluster.annotations
    assert step.detail["lb_exclusion"]["excluded"] is True
    assert step.detail["lb_exclusion"]["restored"] is True
    assert step.detail["evicted_count"] == 2


@pytest.mark.asyncio
async def test_drain_takes_the_label_off_when_it_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster = _Cluster(evict_status=429)
    cluster.install(monkeypatch)

    step = await per_node._step_drain("node-1", timeout_s=0.05)

    assert step.ok is False and "timed out" in step.error
    assert cluster.kinds().count("unlabel") == 1
    assert LABEL not in cluster.labels and EXPIRES not in cluster.annotations


@pytest.mark.asyncio
async def test_drain_takes_the_label_off_when_the_eviction_loop_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = _Cluster()
    cluster.install(monkeypatch)

    def _boom(*_a: Any, **_k: Any) -> tuple[int, str | None]:
        raise RuntimeError("worker lost its connection")

    monkeypatch.setattr(k8s, "evict_pod", _boom)

    with pytest.raises(RuntimeError):
        await per_node._step_drain("node-1", timeout_s=5.0)

    assert LABEL not in cluster.labels and EXPIRES not in cluster.annotations


@pytest.mark.asyncio
async def test_drain_takes_the_label_off_when_cancelled_during_the_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A drive stopped mid-wait (a worker shutting down) still takes it off."""
    cluster = _Cluster()
    cluster.install(monkeypatch)

    async def _cancelled(seconds: float, *_a: Any, **_k: Any) -> None:
        if seconds == lb_exclusion.WITHDRAW_WAIT_S:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", _cancelled)

    with pytest.raises(asyncio.CancelledError):
        await per_node._step_drain("node-1", timeout_s=5.0)

    assert "evict" not in cluster.kinds()
    assert LABEL not in cluster.labels and EXPIRES not in cluster.annotations


@pytest.mark.asyncio
async def test_drain_leaves_an_operators_exclusion_label_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = _Cluster(labels={LABEL: "true"})
    cluster.install(monkeypatch)

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    assert "label" not in cluster.kinds() and "unlabel" not in cluster.kinds()
    assert "sleep" not in cluster.kinds()
    assert cluster.labels[LABEL] == "true"
    assert "not ours" in step.detail["lb_exclusion"]["skipped"]
    assert step.detail["evicted_count"] == 2


@pytest.mark.asyncio
async def test_drain_takes_over_its_own_leftover_label(monkeypatch: pytest.MonkeyPatch) -> None:
    """A label left by a drain whose worker was lost is ours: the drain run again
    sets it (a fresh expiry), waits, evicts and takes it off."""
    cluster = _Cluster(labels={LABEL: lb_exclusion.LABEL_VALUE})
    cluster.install(monkeypatch)

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    assert cluster.first("label") < cluster.first("evict") < cluster.first("unlabel")
    assert LABEL not in cluster.labels


@pytest.mark.asyncio
async def test_drain_never_labels_a_node_whose_web_pod_has_no_ready_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A one-node appliance (or a cluster whose other web pods are not ready):
    the VIP has nowhere else to go, so the drain is what it was."""
    cluster = _Cluster(other_web_ready=False)
    cluster.install(monkeypatch)

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    assert cluster.kinds()[0] == "list_pods_on_node"
    assert "label" not in cluster.kinds() and "sleep" not in cluster.kinds()
    assert step.detail["lb_exclusion"] == {
        "excluded": False,
        "skipped": "no ready web pod on another node to take the VIP",
    }


@pytest.mark.asyncio
async def test_drain_never_labels_a_node_without_a_metallb_speaker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = _Cluster(speaker_on_node_1=False)
    cluster.install(monkeypatch)

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    assert "label" not in cluster.kinds() and "sleep" not in cluster.kinds()
    assert step.detail["lb_exclusion"]["skipped"] == "no MetalLB speaker on the node"


@pytest.mark.asyncio
async def test_drain_goes_on_when_the_label_cannot_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster = _Cluster(set_status=403)
    cluster.install(monkeypatch)

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    assert "sleep" not in cluster.kinds() and "unlabel" not in cluster.kinds()
    assert step.detail["lb_exclusion"]["excluded"] is False
    assert "label not set" in step.detail["lb_exclusion"]["error"]
    assert step.detail["evicted_count"] == 2


@pytest.mark.asyncio
async def test_drain_without_kubeapi_reads_skips_the_label(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster = _Cluster()
    cluster.install(monkeypatch)

    def _down(*_a: Any, **_k: Any) -> list[dict[str, Any]]:
        raise k8s.KubeapiUnavailableError("kubeapi list pods status 503")

    monkeypatch.setattr(k8s, "list_pods", _down)

    step = await per_node._step_drain("node-1", timeout_s=5.0)

    assert step.ok is True
    assert "label" not in cluster.kinds()
    assert step.detail["lb_exclusion"]["skipped"].startswith("cluster read failed")


@pytest.mark.asyncio
async def test_restore_leaves_a_label_that_is_no_longer_ours(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = _Cluster(labels={LABEL: "true"})
    cluster.install(monkeypatch)

    result = await lb_exclusion.restore("node-1")

    assert result["restored"] is False
    assert "unlabel" not in cluster.kinds()
    assert cluster.labels[LABEL] == "true"


@pytest.mark.asyncio
async def test_restore_retries_then_leaves_the_label_to_the_beat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = _Cluster(labels={LABEL: lb_exclusion.LABEL_VALUE})
    cluster.install(monkeypatch)
    cluster.removal_status = 500

    result = await lb_exclusion.restore("node-1")

    assert result["restored"] is False
    assert "beat" in result["error"]
    assert cluster.kinds().count("unlabel") == 3


def test_release_expired_removes_only_our_expired_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1_000_000.0

    def _node(name: str, value: str, expires: str | None) -> dict[str, Any]:
        annotations = {} if expires is None else {EXPIRES: expires}
        return {"metadata": {"name": name, "labels": {LABEL: value}, "annotations": annotations}}

    nodes = [
        _node("expired", lb_exclusion.LABEL_VALUE, str(int(now - 1))),
        _node("fresh", lb_exclusion.LABEL_VALUE, str(int(now + 100))),
        _node("no-expiry", lb_exclusion.LABEL_VALUE, None),
        _node("garbled", lb_exclusion.LABEL_VALUE, "soon"),
        _node("operator", "true", None),
    ]
    selectors: list[str | None] = []
    patched: list[tuple[str, dict[str, Any]]] = []

    def _list_nodes(label_selector: str | None = None) -> tuple[int, list[dict[str, Any]]]:
        selectors.append(label_selector)
        return 200, nodes

    def _patch(name: str, patch: dict[str, Any]) -> tuple[int, str | None]:
        patched.append((name, patch))
        return 200, None

    monkeypatch.setattr(k8s, "list_nodes", _list_nodes)
    monkeypatch.setattr(k8s, "patch_node", _patch)

    cleared = lb_exclusion.release_expired(now=now)

    assert selectors == [f"{LABEL}={lb_exclusion.LABEL_VALUE}"]
    assert cleared == ["expired", "no-expiry", "garbled"]
    for _name, patch in patched:
        assert patch == {"metadata": {"labels": {LABEL: None}, "annotations": {EXPIRES: None}}}


def test_release_expired_clears_nothing_without_kubeapi(monkeypatch: pytest.MonkeyPatch) -> None:
    def _down(label_selector: str | None = None) -> tuple[int, list[dict[str, Any]]]:
        raise k8s.KubeapiUnavailableError("ServiceAccount not mounted; kubeapi unreachable")

    monkeypatch.setattr(k8s, "list_nodes", _down)

    assert lb_exclusion.release_expired() == []


def test_a_beat_releases_expired_labels_every_minute(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.celery_app import celery_app
    from app.tasks import upgrade_orchestrator

    entry = celery_app.conf.beat_schedule["upgrade-lb-exclusion-release"]
    assert entry["task"] == "app.tasks.upgrade_orchestrator.release_expired_lb_exclusions"
    assert entry["schedule"].run_every.total_seconds() == 60.0

    monkeypatch.setattr(lb_exclusion, "release_expired", lambda: ["node-1"])
    assert upgrade_orchestrator.release_expired_lb_exclusions() == ["node-1"]
