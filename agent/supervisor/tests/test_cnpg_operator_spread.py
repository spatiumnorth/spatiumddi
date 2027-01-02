"""#2240: ensure_cnpg_operator_spread keeps the CNPG operator's two
replicas on different nodes once the cluster has three.

The operator IS Postgres failover: while it is gone nothing promotes a new
primary. #590 gave it two replicas, 20 s fast-evict tolerations and a
PREFERRED hostname anti-affinity, and firstboot installs it on the seed while
the seed is the only node, so both replicas start there. Preferred
anti-affinity is IgnoredDuringExecution and Kubernetes never rebalances
running pods, so they stay on the seed as members join: a seven-node cluster
lost both at once when the seed was killed, and the failover waited for their
rescheduling. ``ensure_coredns_ha`` (#633) is the same lesson for CoreDNS.

A REQUIRED rule cannot be the chart's default: on one node the second replica
could never schedule. And the operator rolls with two replicas, a surge of
one and none unavailable, so a pod-template change needs a THIRD eligible
node for its surge pod while the old pods still hold two (the #750 deadlock
otherwise). So the supervisor adds the required term once three nodes are
registered, defers the rollout while fewer than three are schedulable, and
removes the term again below three.

#5682: removing the term starts a rollout as well, and the old pods still
carry the required term, which keeps every new operator pod off their nodes.
After a demote to one node the surge pod was refused there and the
Deployment's 25% maxUnavailable (zero of two) kept the old pod: one Running,
two Pending, for good. So below three nodes the same patch lets the
Deployment stop both old pods first (maxUnavailable 100%), and the patch that
adds the term at three nodes puts the default back.

These tests pin that, the exact patch (a JSON merge-patch that adds or
deletes only the required term and sets or deletes only maxUnavailable, so
the chart's own preferred term and every other field stay as Helm rendered
them), that a converged Deployment gets no write in either shape, the
selector against the chart's own term, the RBAC grant, and that kubeapi
errors surface.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from spatium_supervisor import k8s_api

_NODES_PATH = "/api/v1/nodes"
_OPERATOR_PATH = "/apis/apps/v1/namespaces/spatium/deployments/spatium-bootstrap-cloudnative-pg"

_TERM = {
    "topologyKey": "kubernetes.io/hostname",
    "labelSelector": {"matchLabels": {"app.kubernetes.io/name": "cloudnative-pg"}},
}

# What charts/spatiumddi-appliance/values.yaml renders (#590).
_CHART_PREFERRED = {
    "podAntiAffinity": {
        "preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 100, "podAffinityTerm": dict(_TERM)},
        ]
    }
}


def _with_required(term: dict | None = None) -> dict:
    aff = json.loads(json.dumps(_CHART_PREFERRED))
    aff["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"] = [
        term if term is not None else dict(_TERM)
    ]
    return aff


#: The strategy the API server defaults a Deployment to when the chart sets
#: none, as the operator Deployment reads on a live appliance.
_DEFAULT_STRATEGY = {
    "type": "RollingUpdate",
    "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"},
}
#: What the reconciler leaves below three nodes (#5682).
_SMALL_STRATEGY = {
    "type": "RollingUpdate",
    "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "100%"},
}
_FREE_BOTH = {"rollingUpdate": {"maxUnavailable": "100%"}}
_PUT_DEFAULT_BACK = {"rollingUpdate": {"maxUnavailable": None}}


def _deploy(affinity: dict | None, strategy: dict | None = None) -> str:
    tmpl_spec: dict = {"containers": [{"name": "manager"}]}
    if affinity is not None:
        tmpl_spec["affinity"] = affinity
    spec: dict = {"replicas": 2, "template": {"spec": tmpl_spec}}
    if strategy is not None:
        spec["strategy"] = strategy
    return json.dumps({"spec": spec})


def _template_patch(required: list | None) -> dict:
    return {
        "spec": {
            "affinity": {
                "podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": required}
            }
        }
    }


class _Recorder:
    """Fake ``_request``: the node list, the operator Deployment GET, PATCH."""

    def __init__(
        self,
        get_status: int,
        get_body: str,
        patch_status: int = 200,
        *,
        nodes: int = 1,
        schedulable: int | None = None,
        nodes_status: int = 200,
    ):
        self._get = (get_status, get_body)
        self._patch_status = patch_status
        self._nodes = nodes
        self._schedulable = nodes if schedulable is None else schedulable
        self._nodes_status = nodes_status
        self.calls: list[tuple[str, str, bytes | None, str | None]] = []

    def _node_list(self) -> str:
        items = []
        for i in range(self._nodes):
            ready = "True" if i < self._schedulable else "False"
            items.append(
                {
                    "metadata": {"name": f"n{i}"},
                    "spec": {},
                    "status": {"conditions": [{"type": "Ready", "status": ready}]},
                }
            )
        return json.dumps({"items": items})

    def __call__(self, method, path, body=None, content_type=None, timeout=None):
        self.calls.append((method, path, body, content_type))
        if method == "GET" and path == _NODES_PATH:
            if self._nodes_status != 200:
                return (self._nodes_status, "forbidden")
            return (200, self._node_list())
        if method == "GET":
            assert path == _OPERATOR_PATH
            return self._get
        return (self._patch_status, "{}")

    @property
    def patches(self) -> list[tuple[str, dict, str | None]]:
        return [
            (path, json.loads(body), ctype)
            for method, path, body, ctype in self.calls
            if method == "PATCH" and body is not None
        ]


def _run(monkeypatch, rec: _Recorder) -> tuple[bool, str | None]:
    monkeypatch.setattr(k8s_api, "_request", rec)
    return k8s_api.ensure_cnpg_operator_spread()


# ── Below three nodes: the chart's preferred rule is the target ─────────────


@pytest.mark.parametrize("nodes", [1, 2])
def test_below_three_nodes_the_chart_template_is_left_alone(monkeypatch, nodes) -> None:
    """One node: a required rule could never place the second replica. Two
    nodes: the surge pod of the rollout a template change starts would find
    no free node while the old pods hold both (#750). Either way the pod
    template is not touched. Only maxUnavailable is set (#5682), which is
    not part of the pod template and restarts nothing."""
    rec = _Recorder(200, _deploy(_CHART_PREFERRED, _DEFAULT_STRATEGY), nodes=nodes)
    assert _run(monkeypatch, rec) == (True, None)
    [(path, body, ctype)] = rec.patches
    assert path == _OPERATOR_PATH
    assert ctype == "application/merge-patch+json"
    assert body == {"spec": {"strategy": _FREE_BOTH}}


@pytest.mark.parametrize("nodes", [1, 2])
def test_below_three_nodes_the_converged_shape_gets_no_write(monkeypatch, nodes) -> None:
    """Reconciled every seed heartbeat: once the term is gone and
    maxUnavailable reads 100%, nothing is written, so nothing rolls."""
    rec = _Recorder(200, _deploy(_CHART_PREFERRED, _SMALL_STRATEGY), nodes=nodes)
    assert _run(monkeypatch, rec) == (False, None)
    assert rec.patches == []


# ── Three nodes and more: the required term is added ────────────────────────


@pytest.mark.parametrize("nodes", [3, 5, 7])
def test_three_or_more_nodes_get_the_required_spread(monkeypatch, nodes) -> None:
    rec = _Recorder(200, _deploy(_CHART_PREFERRED), nodes=nodes)
    assert _run(monkeypatch, rec) == (True, None)
    [(path, body, ctype)] = rec.patches
    assert path == _OPERATOR_PATH
    assert ctype == "application/merge-patch+json"
    # Only the required term travels: a merge-patch leaves the chart's
    # preferred term, the tolerations and every other field as Helm rendered
    # them, so a later helm upgrade has nothing of its own to revert.
    assert body == {
        "spec": {
            "template": {
                "spec": {
                    "affinity": {
                        "podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [_TERM]}
                    }
                }
            }
        }
    }


def test_an_operator_template_with_no_affinity_still_gets_the_term(monkeypatch) -> None:
    rec = _Recorder(200, _deploy(None), nodes=3)
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    aff = body["spec"]["template"]["spec"]["affinity"]
    assert aff == {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [_TERM]}}


def test_an_already_spread_template_is_converged(monkeypatch) -> None:
    """Reconciled every seed heartbeat: the converged state writes nothing,
    so there is no pod-template change and no rollout."""
    rec = _Recorder(200, _deploy(_with_required()), nodes=3)
    assert _run(monkeypatch, rec) == (False, None)
    assert rec.patches == []


@pytest.mark.parametrize("strategy", [None, _SMALL_STRATEGY])
def test_the_rollout_is_deferred_while_a_node_is_down(monkeypatch, strategy) -> None:
    """Three registered but two Ready: the surge pod has no free node, so
    the change waits for the next heartbeat instead of authoring a stuck
    rollout. Not an error: nothing is wrong. A maxUnavailable of 100% left
    from below three waits with the term (#5682)."""
    rec = _Recorder(200, _deploy(_CHART_PREFERRED, strategy), nodes=3, schedulable=2)
    assert _run(monkeypatch, rec) == (False, None)
    assert rec.patches == []


def test_a_term_that_is_not_ours_is_replaced(monkeypatch) -> None:
    """The reconciler owns the required term outright, as ``ensure_coredns_ha``
    owns its template: a hand-edited or stale term is "not what we send"."""
    foreign = {"topologyKey": "topology.kubernetes.io/zone", "labelSelector": {}}
    rec = _Recorder(200, _deploy(_with_required(foreign)), nodes=3)
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    terms = body["spec"]["template"]["spec"]["affinity"]["podAntiAffinity"][
        "requiredDuringSchedulingIgnoredDuringExecution"
    ]
    assert terms == [_TERM]


# ── The cluster shrinks: the term is removed, never deferred ────────────────


@pytest.mark.parametrize("nodes,schedulable", [(2, 2), (2, 1), (1, 1)])
def test_the_term_is_removed_below_three_nodes(monkeypatch, nodes, schedulable) -> None:
    """``null`` deletes the key under a JSON merge-patch, back to the chart's
    own template. Never deferred.

    #5682: the rollout that removal starts replaces pods that still carry
    the required term, and a required term keeps every new operator pod off
    the node its pod runs on. After a demote to one node the surge pod was
    refused there while maxUnavailable 25% (zero of two) kept the old pod:
    one Running, two Pending, for good. So the same patch lets the
    Deployment stop both old pods first."""
    rec = _Recorder(
        200,
        _deploy(_with_required(), _DEFAULT_STRATEGY),
        nodes=nodes,
        schedulable=schedulable,
    )
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    assert body == {"spec": {"strategy": _FREE_BOTH, "template": _template_patch(None)}}


def test_a_rollout_an_older_supervisor_left_stuck_is_freed(monkeypatch) -> None:
    """#5682 as it was found: one node, the term already gone from the
    template, maxUnavailable still 25%. An older supervisor took that for
    converged and the rollout stayed stuck. The strategy alone is patched:
    the old pods may all stop, and the pod template is not touched."""
    rec = _Recorder(200, _deploy(_CHART_PREFERRED, _DEFAULT_STRATEGY), nodes=1)
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    assert body == {"spec": {"strategy": _FREE_BOTH}}
    assert "template" not in body["spec"]


@pytest.mark.parametrize("nodes", [1, 2])
def test_a_recreate_strategy_is_left_alone(monkeypatch, nodes) -> None:
    """Recreate stops every old pod before it starts a new one already, and
    the API refuses a rollingUpdate block next to it: only the term moves."""
    recreate = {"type": "Recreate"}
    rec = _Recorder(200, _deploy(_with_required(), recreate), nodes=nodes)
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    assert body == {"spec": {"template": _template_patch(None)}}

    rec = _Recorder(200, _deploy(_CHART_PREFERRED, recreate), nodes=nodes)
    assert _run(monkeypatch, rec) == (False, None)
    assert rec.patches == []


# ── Back to three nodes: the term returns and the default comes back ───────


@pytest.mark.parametrize("nodes", [3, 5])
def test_the_spread_coming_back_puts_the_default_strategy_back(monkeypatch, nodes) -> None:
    """With three schedulable nodes the surge pod always has a node without
    an operator pod, so the rollout that adds the term, and every later one,
    keeps an operator running throughout. ``null`` deletes maxUnavailable,
    and the API server defaults it to 25% again."""
    rec = _Recorder(200, _deploy(_CHART_PREFERRED, _SMALL_STRATEGY), nodes=nodes)
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    assert body == {"spec": {"strategy": _PUT_DEFAULT_BACK, "template": _template_patch([_TERM])}}


def test_a_spread_cluster_left_at_100_percent_gets_the_default_without_a_rollout(
    monkeypatch,
) -> None:
    rec = _Recorder(200, _deploy(_with_required(), _SMALL_STRATEGY), nodes=3, schedulable=2)
    assert _run(monkeypatch, rec) == (True, None)
    [(_path, body, _ctype)] = rec.patches
    assert body == {"spec": {"strategy": _PUT_DEFAULT_BACK}}


def test_a_strategy_that_is_not_ours_is_left_alone_from_three_nodes(monkeypatch) -> None:
    """From three nodes only the value this reconciler sets is taken back;
    any other maxUnavailable stands as Helm or an operator set it."""
    mine_not = {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 1}}
    rec = _Recorder(200, _deploy(_with_required(), mine_not), nodes=3)
    assert _run(monkeypatch, rec) == (False, None)
    assert rec.patches == []


# ── The whole lifecycle, applied as the API server would ───────────────────


class _Cluster(_Recorder):
    """A fake whose PATCH changes the Deployment it serves, with the API
    server's defaulting of a deleted maxUnavailable back to 25%."""

    def __init__(self, deployment: str, nodes: int):
        super().__init__(200, deployment, nodes=nodes)
        self.dep = json.loads(deployment)

    def __call__(self, method, path, body=None, content_type=None, timeout=None):
        if method == "GET" and path == _OPERATOR_PATH:
            self.calls.append((method, path, body, content_type))
            return (200, json.dumps(self.dep))
        if method == "PATCH":
            self.calls.append((method, path, body, content_type))
            self.dep = k8s_api._merge_patch(self.dep, json.loads(body))
            rolling = self.dep["spec"].setdefault("strategy", {}).setdefault("rollingUpdate", {})
            rolling.setdefault("maxUnavailable", "25%")
            return (200, "{}")
        return super().__call__(method, path, body, content_type, timeout)


def test_three_to_one_to_three_writes_each_shape_once(monkeypatch) -> None:
    """A demote to one node, its heartbeats, then the grow back: one patch
    per change of shape, none in between (no write, so no restart, on every
    reconcile), and the pod template changes only when the term does."""
    cluster = _Cluster(_deploy(_with_required(), _DEFAULT_STRATEGY), nodes=3)
    monkeypatch.setattr(k8s_api, "_request", cluster)

    assert k8s_api.ensure_cnpg_operator_spread() == (False, None)
    cluster._nodes = cluster._schedulable = 1
    assert k8s_api.ensure_cnpg_operator_spread() == (True, None)
    for _ in range(3):
        assert k8s_api.ensure_cnpg_operator_spread() == (False, None)
    spec = cluster.dep["spec"]
    assert spec["strategy"]["rollingUpdate"]["maxUnavailable"] == "100%"
    assert "requiredDuringSchedulingIgnoredDuringExecution" not in (
        spec["template"]["spec"]["affinity"]["podAntiAffinity"]
    )

    cluster._nodes = cluster._schedulable = 3
    assert k8s_api.ensure_cnpg_operator_spread() == (True, None)
    for _ in range(3):
        assert k8s_api.ensure_cnpg_operator_spread() == (False, None)
    spec = cluster.dep["spec"]
    assert spec["strategy"]["rollingUpdate"] == {"maxSurge": "25%", "maxUnavailable": "25%"}
    assert spec["template"]["spec"]["affinity"]["podAntiAffinity"][
        "requiredDuringSchedulingIgnoredDuringExecution"
    ] == [_TERM]
    assert len(cluster.patches) == 2


# ── No operator, and errors ─────────────────────────────────────────────────


def test_no_operator_deployment_is_a_no_op(monkeypatch) -> None:
    """A 404 is an appliance whose bootstrap chart runs no operator; there is
    nothing to spread and nothing wrong."""
    rec = _Recorder(404, '{"kind":"Status","code":404}', nodes=3)
    assert _run(monkeypatch, rec) == (False, None)
    assert rec.patches == []


def test_kubeapi_errors_surface(monkeypatch) -> None:
    changed, err = _run(monkeypatch, _Recorder(500, "boom", nodes=3))
    assert changed is False and err is not None and "500" in err

    changed, err = _run(monkeypatch, _Recorder(200, _deploy(None), nodes=3, nodes_status=403))
    assert changed is False and err is not None and "node count unavailable" in err

    changed, err = _run(monkeypatch, _Recorder(200, _deploy(_CHART_PREFERRED), 422, nodes=3))
    assert changed is False and err is not None and "422" in err

    changed, err = _run(monkeypatch, _Recorder(200, "not json", nodes=3))
    assert changed is False and err is not None


def test_no_nodes_is_not_trusted(monkeypatch) -> None:
    """A cluster we run inside has at least one Node; zero is a bad read, and
    acting on it would turn the bad read into a template change."""
    rec = _Recorder(200, _deploy(_with_required()), nodes=0)
    changed, err = _run(monkeypatch, rec)
    assert changed is False and err is not None
    assert rec.patches == []


# ── The term matches the chart, and the supervisor may send it ─────────────


def _repo_file(rel: str) -> Path:
    """Walk up to the repo root. RAISES rather than skipping, like
    ``test_helmchartconfig_noop._firstboot``: a cross-tree test that quietly
    skips reports a clean pass while checking nothing."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / rel
        if candidate.is_file():
            return candidate
    raise AssertionError(f"could not find {rel} above {__file__}")


def test_the_required_term_selects_what_the_charts_own_term_selects() -> None:
    """The operator pods carry the labels the chart's nameOverride renders
    (#277). If that ever changed, a required term with a stale selector would
    match no pod and spread nothing; pin it to the chart's own preferred
    term."""
    values = yaml.safe_load(_repo_file("charts/spatiumddi-appliance/values.yaml").read_text())
    [preferred] = values["cnpg"]["affinity"]["podAntiAffinity"][
        "preferredDuringSchedulingIgnoredDuringExecution"
    ]
    assert preferred["podAffinityTerm"] == k8s_api._CNPG_OPERATOR_SPREAD_TERM
    assert k8s_api._CNPG_OPERATOR_SPREAD_TERM == _TERM
    # The Deployment the reconciler reads is the one the chart renders: the
    # spatium-bootstrap release, the subchart's nameOverride.
    assert values["cnpg"]["nameOverride"] == "cloudnative-pg"
    assert k8s_api._CNPG_OPERATOR_PATH == _OPERATOR_PATH
    assert values["cnpg"]["replicaCount"] == 2


def test_the_supervisor_may_read_and_patch_only_the_operator_deployment() -> None:
    """Without get + patch the GET 403s every heartbeat and nothing spreads
    (the #272 CNPG lesson); the grant is pinned to the one Deployment."""
    text = _repo_file("charts/spatiumddi-appliance/templates/supervisor-rbac.yaml").read_text()
    role = text[text.index("name: spatium-supervisor-cnpg") :]
    role = role[: role.index("kind: RoleBinding")]
    assert '- apiGroups: ["apps"]' in role
    assert 'resources: ["deployments"]' in role
    assert 'resourceNames: ["spatium-bootstrap-cloudnative-pg"]' in role
    rule = role[role.index('resourceNames: ["spatium-bootstrap-cloudnative-pg"]') :]
    assert 'verbs: ["get", "patch"]' in rule.splitlines()[1]
