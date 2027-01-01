"""Pod logs of a multi-container pod (#6471).

kubeapi refuses a log request that names no container when the pod has more
than one, so the support bundle, the diagnostics bundle and the appliance's
log view held that refusal instead of the API and Redis logs.
"""

from __future__ import annotations

import io
import zipfile
from typing import Any

import pytest

from app.services.appliance import diagnostics, k8s
from app.services.appliance.containers import get_container_logs
from app.services.support_bundle import collect
from app.services.support_bundle.scrub import Scrubber

TSIG = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"


def _pod(
    name: str,
    containers: list[str],
    inits: tuple[str, ...] = (),
    restarted: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "metadata": {"name": name, "labels": {"app.kubernetes.io/name": "spatiumddi"}},
        "spec": {
            "containers": [{"name": c} for c in containers],
            "initContainers": [{"name": c} for c in inits],
        },
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {"name": c, "ready": True, "restartCount": int(c in restarted)} for c in containers
            ],
        },
    }


PODS = [
    _pod("api-1", ["api", "tls-proxy"], inits=("wait-for-migrate",), restarted=("api",)),
    _pod("redis-0", ["redis", "sentinel"], inits=("render-config",)),
    _pod("worker-1", ["worker"]),
]


@pytest.fixture
def kubeapi(monkeypatch: pytest.MonkeyPatch) -> set[tuple[str, str]]:
    """A kubeapi that refuses what the real one refuses. Containers listed in
    the returned set fail to read."""
    broken: set[tuple[str, str]] = set()

    def _logs(
        name: str,
        *,
        tail: int = 200,
        container: str | None = None,
        previous: bool = False,
        **_: Any,
    ) -> str:
        spec = next(p for p in PODS if p["metadata"]["name"] == name)["spec"]
        if container is None:
            if len(spec["containers"]) > 1:
                raise k8s.KubeapiUnavailableError(
                    "kubeapi pod logs status 400: a container name must be specified"
                )
            container = spec["containers"][0]["name"]
        if (name, container) in broken:
            raise k8s.KubeapiUnavailableError("kubeapi pod logs status 400: waiting to start")
        run = "previous" if previous else "current"
        return f'{run} log of {name}/{container}\nsecret "{TSIG}";\n'

    monkeypatch.setattr(k8s, "list_pods", lambda *_a, **_k: PODS)
    monkeypatch.setattr(k8s, "get_pod_logs", _logs)
    monkeypatch.setattr(collect.settings, "appliance_mode", True)
    return broken


EXPECTED = {
    "api-1.log": "current log of api-1/api",
    "api-1.previous.log": "previous log of api-1/api",
    "api-1.tls-proxy.log": "current log of api-1/tls-proxy",
    "api-1.wait-for-migrate.log": "current log of api-1/wait-for-migrate",
    "redis-0.log": "current log of redis-0/redis",
    "redis-0.sentinel.log": "current log of redis-0/sentinel",
    "redis-0.render-config.log": "current log of redis-0/render-config",
    "worker-1.log": "current log of worker-1/worker",
}


def test_the_support_bundle_holds_every_container(
    kubeapi: set[tuple[str, str]],
) -> None:
    errors: list[str] = []
    out = collect.collect_container_logs(Scrubber(enabled=False), errors)
    assert set(out) == set(EXPECTED)
    for name, first_line in EXPECTED.items():
        assert out[name].splitlines()[0] == first_line
        assert TSIG not in out[name]
    assert errors == []


def test_a_log_that_cannot_be_read_is_reported(kubeapi: set[tuple[str, str]]) -> None:
    kubeapi.add(("redis-0", "sentinel"))
    errors: list[str] = []
    out = collect.collect_container_logs(Scrubber(enabled=False), errors)
    assert out["redis-0.sentinel.log"].startswith("[unable to fetch logs:")
    assert len(errors) == 1
    assert errors[0].startswith("pods: redis-0.sentinel.log:")


def test_the_diagnostics_bundle_holds_every_container(
    kubeapi: set[tuple[str, str]],
) -> None:
    with zipfile.ZipFile(io.BytesIO(diagnostics.generate_diagnostic_bundle())) as zf:
        logs = {n.removeprefix("pods/"): zf.read(n).decode() for n in zf.namelist() if "pods/" in n}
    assert set(logs) == set(EXPECTED)
    for name, first_line in EXPECTED.items():
        assert logs[name].splitlines()[0] == first_line


def test_a_read_that_names_no_container_gets_the_main_one(
    kubeapi: set[tuple[str, str]],
) -> None:
    """The appliance's own log route names none."""
    assert get_container_logs("redis-0").startswith("current log of redis-0/redis")
    assert get_container_logs("api-1").startswith("current log of api-1/api")
    assert get_container_logs("worker-1").startswith("current log of worker-1/worker")
