"""A HelmChartConfig the api creates runs its release under ``retry`` (#6605).

The CRD defaults an omitted ``failurePolicy`` to ``reinstall``, and a Config's
policy overrides its HelmChart's. A Rolling Upgrade's hold creates the
``spatium-bootstrap`` one, so without a policy a helm run refused in the middle of
the run would uninstall the supervisor on every node.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.appliance import k8s


@pytest.mark.parametrize(
    ("live", "sent"),
    [
        (None, ("POST", {"failurePolicy": "retry", "valuesContent": "new: 1\n"})),
        # An existing one keeps the policy it has: firstboot's pin sets it.
        ("old: 1\n", ("PATCH", {"valuesContent": "new: 1\n"})),
        ("new: 1\n", None),
    ],
)
def test_only_the_create_carries_the_policy(
    monkeypatch: pytest.MonkeyPatch, live: str | None, sent: tuple[str, dict[str, str]] | None
) -> None:
    writes: list[tuple[str, dict[str, str]]] = []

    def request(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        if method == "GET":
            if live is None:
                return 404, b""
            return 200, json.dumps({"spec": {"valuesContent": live}}).encode()
        writes.append((method, json.loads(kw["body"])["spec"]))
        return 201 if method == "POST" else 200, b"{}"

    monkeypatch.setattr(k8s, "get_config", lambda: SimpleNamespace(namespace="spatium"))
    monkeypatch.setattr(k8s, "_request", request)

    assert k8s.upsert_helmchartconfig("spatium-bootstrap", "new: 1\n") == (True, None)
    assert writes == ([sent] if sent else [])
