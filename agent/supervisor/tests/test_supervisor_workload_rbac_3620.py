"""#3620 — the supervisor's namespace Role must let the Fleet workloads list
and restart picker through the kubeapi proxy, and grant nothing broader."""

from __future__ import annotations

import pathlib
import re

import yaml

_ROOT = pathlib.Path(__file__).resolve().parents[3]
_TEMPLATE = _ROOT / "charts/spatiumddi-appliance/templates/supervisor-rbac.yaml"


def _role_rules() -> list[dict]:
    plain = re.sub(r"\{\{.*?\}\}", "", _TEMPLATE.read_text(), flags=re.S)
    docs = [d for d in yaml.safe_load_all(plain) if d]
    role = next(
        d
        for d in docs
        if d.get("kind") == "Role" and d["metadata"]["name"] == "spatium-supervisor-namespace"
    )
    assert role["metadata"]["namespace"] == "spatium"
    return role["rules"]


# #5631: rollout-history objects, granted for the agent-key prune only.
_HISTORY = {"replicasets", "controllerrevisions"}


def _apps_workload_verbs() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in _role_rules():
        if r.get("apiGroups") != ["apps"] or r.get("resourceNames"):
            continue
        for res in r["resources"]:
            if res in _HISTORY:
                continue
            out.setdefault(res, set()).update(r["verbs"])
    return out


def test_workloads_get_list_patch_and_nothing_more() -> None:
    assert _apps_workload_verbs() == {
        "deployments": {"get", "list", "patch"},
        "statefulsets": {"get", "list", "patch"},
        "daemonsets": {"get", "list", "patch"},
    }


def test_no_other_apps_group_grant_in_the_namespace_role() -> None:
    for r in _role_rules():
        if "apps" in r.get("apiGroups", []):
            if set(r["resources"]) <= _HISTORY:
                continue
            assert set(r["resources"]) <= {"deployments", "statefulsets", "daemonsets"}
            assert not set(r["verbs"]) & {"create", "update", "delete", "deletecollection", "*"}


def test_history_prune_grant_is_list_and_delete_only() -> None:
    """#5631: replicasets / controllerrevisions get exactly list + delete."""
    verbs: dict[str, set[str]] = {}
    for r in _role_rules():
        if r.get("apiGroups") == ["apps"]:
            for res in r["resources"]:
                if res in _HISTORY:
                    verbs.setdefault(res, set()).update(r["verbs"])
    assert verbs == {
        "replicasets": {"list", "delete"},
        "controllerrevisions": {"list", "delete"},
    }
