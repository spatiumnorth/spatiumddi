"""#5631 - rollout history that still holds an agent key as a literal env
value is pruned once the releases have rolled out; the live objects stay."""

from __future__ import annotations

import json

import pytest

from spatium_supervisor import heartbeat, k8s_api

SECRET = "s3cr3t-key-value"


def _tpl(env: list[dict]) -> dict:
    return {"spec": {"containers": [{"name": "c", "env": env}]}}


LITERAL = [{"name": "LG_AGENT_KEY", "value": SECRET}]
REF = [{"name": "LG_AGENT_KEY", "valueFrom": {"secretKeyRef": {"name": "x", "key": "k"}}}]


def _rs(name, env, *, replicas=0, rev="1", owner="api"):
    return {
        "metadata": {
            "name": name,
            "annotations": {"deployment.kubernetes.io/revision": rev},
            "ownerReferences": [{"kind": "Deployment", "name": owner}],
        },
        "spec": {"replicas": replicas, "template": _tpl(env)},
        "status": {"replicas": replicas},
    }


def _cr(name, env, rev, owner="dns-bind9", kind="DaemonSet"):
    return {
        "metadata": {"name": name, "ownerReferences": [{"kind": kind, "name": owner}]},
        "revision": rev,
        "data": {"spec": {"template": _tpl(env)}},
    }


class _Fake:
    def __init__(self, ns: dict[str, dict[str, list[dict]]]) -> None:
        self.ns = ns
        self.deleted: list[str] = []

    def __call__(self, method, path, **kw):
        parts = path.split("/")
        namespace, kind = parts[5], parts[6]
        if method == "GET":
            return 200, json.dumps({"items": self.ns.get(namespace, {}).get(kind, [])}).encode()
        self.deleted.append(f"{namespace}/{kind}/{parts[7]}")
        return 200, b"{}"


def _run(monkeypatch, ns):
    fake = _Fake(ns)
    monkeypatch.setattr(k8s_api, "_request", fake)
    return k8s_api.prune_literal_agent_key_history(), fake


DEP = {"metadata": {"name": "api", "annotations": {"deployment.kubernetes.io/revision": "3"}}}


def test_deletes_old_replicaset_and_controllerrevisions(monkeypatch) -> None:
    (deleted, err), fake = _run(
        monkeypatch,
        {
            "spatium": {
                "deployments": [DEP],
                "replicasets": [
                    _rs("api-old", LITERAL, rev="2"),
                    _rs("api-new", REF, replicas=1, rev="3"),
                ],
                "controllerrevisions": [
                    _cr("ds-1", [{"name": "DNS_AGENT_KEY", "value": SECRET}], 1),
                    _cr("ds-2", [{"name": "DNS_AGENT_KEY", "value": SECRET}], 2),
                    _cr("ds-3", REF, 3),
                ],
            }
        },
    )
    assert err is None
    assert sorted(fake.deleted) == [
        "spatium/controllerrevisions/ds-1",
        "spatium/controllerrevisions/ds-2",
        "spatium/replicasets/api-old",
    ]
    assert {d[1] for d in deleted} == {"api-old", "ds-1", "ds-2"}


def test_keeps_current_objects_even_with_a_literal(monkeypatch) -> None:
    (deleted, _), fake = _run(
        monkeypatch,
        {
            "spatium": {
                "deployments": [DEP],
                "replicasets": [
                    _rs("api-cur", LITERAL, rev="3"),
                    _rs("api-up", LITERAL, replicas=1, rev="2"),
                ],
                "controllerrevisions": [_cr("ds-9", LITERAL, 9)],
            }
        },
    )
    assert fake.deleted == [] and deleted == []


def test_keeps_valuefrom_and_other_namespaces(monkeypatch) -> None:
    (deleted, _), fake = _run(
        monkeypatch,
        {
            "spatium": {"replicasets": [_rs("a", REF)], "controllerrevisions": [_cr("c", REF, 1)]},
            "other": {"replicasets": [_rs("b", LITERAL)]},
        },
    )
    assert fake.deleted == []


def test_fresh_install_is_a_noop(monkeypatch) -> None:
    (deleted, err), fake = _run(monkeypatch, {"spatium": {}})
    assert (deleted, err, fake.deleted) == ([], None, [])


def test_heartbeat_logs_names_never_values(monkeypatch) -> None:
    monkeypatch.setattr(heartbeat, "_last_key_history_prune_at", None)
    _, fake = None, _Fake(
        {"spatium": {"replicasets": [_rs("api-old", LITERAL, rev="2")], "deployments": [DEP]}}
    )
    monkeypatch.setattr(k8s_api, "_request", fake)
    events: list[tuple] = []

    class _Log:
        def info(self, *a, **kw):
            events.append((a, kw))

        warning = info

    heartbeat._prune_literal_agent_key_history(_Log())
    assert events and SECRET not in repr(events)
    assert events[0][1]["name"] == "api-old" and events[0][1]["env"] == ["LG_AGENT_KEY"]
    # throttled: a second tick inside the interval does no work
    fake.deleted.clear()
    heartbeat._prune_literal_agent_key_history(_Log())
    assert fake.deleted == []
