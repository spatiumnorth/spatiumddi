"""The supervisor writes the trusted reverse proxy into the control release
(#6129), and writes nothing when there is nothing to change.

``frontend.trustedProxyCidrs`` becomes the frontend's env, so a write is a
rolling restart of the web UI and a helm revision: only a change may cause one.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml

from spatium_supervisor import k8s_api


def _yaml(doc: dict) -> str:
    return yaml.safe_dump(doc, sort_keys=True, default_flow_style=False)


_CHART = _yaml({"frontend": {"replicas": 1}})


class _Stateful:
    """kubeapi stand-in: the HelmChart is fixed, and a write to the
    HelmChartConfig becomes what the next read returns."""

    def __init__(self, *, chart: str | None = None, config: str | None = None) -> None:
        self.chart = chart
        self.config = config

    def __call__(self, method, path, body=None, content_type=None):
        if method == "GET":
            doc = self.config if "/helmchartconfigs/" in path else self.chart
            if doc is None:
                return (404, "")
            return (200, json.dumps({"spec": {"valuesContent": doc}}))
        self.config = json.loads(body)["spec"]["valuesContent"]
        return (200 if method == "PATCH" else 201, "{}")

    @property
    def written_values(self) -> dict:
        return yaml.safe_load(self.config or "") or {}


def _apply(kube: _Stateful, cidrs: list[str] | None, monkeypatch: Any) -> bool:
    monkeypatch.setattr(k8s_api, "_request", kube)
    ok, err = k8s_api.apply_control_plane_overrides(1, "", trusted_proxy_cidrs=cidrs)
    assert err is None, err
    return ok


def test_a_value_is_written_once(monkeypatch: Any) -> None:
    kube = _Stateful(chart=_CHART)
    assert _apply(kube, ["192.0.2.5/32", "2001:db8::9/128"], monkeypatch) is True
    frontend = kube.written_values["frontend"]
    assert frontend["trustedProxyCidrs"] == "192.0.2.5/32,2001:db8::9/128"
    # The next heartbeat with the same list writes nothing: no restart.
    assert _apply(kube, ["192.0.2.5/32", "2001:db8::9/128"], monkeypatch) is False


def test_clearing_writes_an_empty_string_over_its_own_value(monkeypatch: Any) -> None:
    kube = _Stateful(chart=_CHART)
    _apply(kube, ["192.0.2.5/32"], monkeypatch)
    assert _apply(kube, [], monkeypatch) is True
    assert kube.written_values["frontend"]["trustedProxyCidrs"] == ""
    assert _apply(kube, [], monkeypatch) is False


def test_nothing_set_owns_nothing(monkeypatch: Any) -> None:
    """An install that never used the setting keeps firstboot's values."""
    kube = _Stateful(chart=_CHART)
    _apply(kube, [], monkeypatch)
    assert "trustedProxyCidrs" not in kube.written_values.get("frontend", {})


def test_a_hand_set_value_survives_an_empty_or_unsent_setting(monkeypatch: Any) -> None:
    hand = _yaml({"frontend": {"trustedProxyCidrs": "192.0.2.99"}})
    for desired in ([], None):
        kube = _Stateful(chart=_CHART, config=hand)
        _apply(kube, desired, monkeypatch)
        assert kube.written_values["frontend"]["trustedProxyCidrs"] == "192.0.2.99"


def test_an_older_control_plane_leaves_the_written_value(monkeypatch: Any) -> None:
    kube = _Stateful(chart=_CHART)
    _apply(kube, ["192.0.2.5/32"], monkeypatch)
    assert _apply(kube, None, monkeypatch) is False


def test_an_unparseable_entry_never_reaches_the_release(monkeypatch: Any) -> None:
    kube = _Stateful(chart=_CHART)
    _apply(kube, ["192.0.2.5/32", "nope;"], monkeypatch)
    assert kube.written_values["frontend"]["trustedProxyCidrs"] == "192.0.2.5/32"
    assert _apply(kube, ["nope"], monkeypatch) is False
    assert kube.written_values["frontend"]["trustedProxyCidrs"] == "192.0.2.5/32"


def test_an_entry_is_never_widened_or_given_a_zone(monkeypatch: Any) -> None:
    kube = _Stateful(chart=_CHART)
    _apply(kube, ["192.0.2.5/32", "198.51.100.7/24", "fe80::1%eth0"], monkeypatch)
    assert kube.written_values["frontend"]["trustedProxyCidrs"] == "192.0.2.5/32"


def _deployment(value: str, manager: str) -> dict:
    owned = {'k:{"name":"FRONTEND_TRUSTED_PROXY_CIDRS"}': {"f:value": {}}}
    fields = {
        "f:spec": {
            "f:template": {
                "f:spec": {"f:containers": {'k:{"name":"frontend"}': {"f:env": owned}}}
            }
        }
    }
    env = [{"name": "FRONTEND_TRUSTED_PROXY_CIDRS", "value": value}]
    return {
        "metadata": {"managedFields": [{"manager": manager, "fieldsV1": fields}]},
        "spec": {"template": {"spec": {"containers": [{"name": "frontend", "env": env}]}}},
    }


@pytest.mark.parametrize(
    ("live", "manager", "desired", "removed"),
    [
        # helm would fail every upgrade on this one.
        ("192.0.2.99", "kubectl-set", ["192.0.2.5/32"], True),
        # helm's own value, on its way to being changed by helm.
        ("192.0.2.99/32", "helm", ["192.0.2.5/32"], False),
        # Same value: a server-side apply does not conflict.
        ("192.0.2.5/32", "kubectl-set", ["192.0.2.5/32"], False),
        # Setting empty: a hand-set value stays.
        ("192.0.2.99", "kubectl-set", [], False),
    ],
)
def test_a_hand_set_env_is_removed_so_helm_can_set_it(
    live: str, manager: str, desired: list[str], removed: bool, monkeypatch: Any
) -> None:
    kube = _Stateful(chart=_CHART)
    patches: list[dict] = []

    def request(method, path, body=None, content_type=None):
        if "/deployments/" not in path:
            return kube(method, path, body, content_type)
        if method == "PATCH":
            assert content_type == "application/strategic-merge-patch+json"
            patches.append(json.loads(body))
            return (200, "{}")
        return (200, json.dumps(_deployment(live, manager)))

    # The list is already in the release: only the env was changed by hand.
    _apply(kube, desired, monkeypatch)
    wrote = _apply(request, desired, monkeypatch)  # type: ignore[arg-type]
    assert bool(patches) is removed
    # Removing the variable is followed by a helm run that puts it back.
    assert wrote is removed
    if removed:
        container = patches[0]["spec"]["template"]["spec"]["containers"][0]
        assert container["env"] == [{"name": "FRONTEND_TRUSTED_PROXY_CIDRS", "$patch": "delete"}]
