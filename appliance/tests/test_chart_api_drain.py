"""The #5763 gate actually fails when it should.

``.github/scripts/chart-api-drain.py`` refuses a render in which the api
Deployment stops a listener before the pod's endpoint has left every node.
Every page load passes nginx's boot gate (``auth_request`` to the api
Service's ``/health/live``), and the gate turns a refused or timed-out answer
into the 503 "starting" page. uvicorn closed its listener on SIGTERM while the
Service still sent the pod new connections, so on a three-node appliance each
api pod stop failed page loads for 2 to 7 s, and a rollout restart stops all
three pods. The Charts job runs the script over every render
(``.github/scripts/charts-render-check.sh``); its rules are pinned here
because ``appliance/tests`` is the hermetic pytest job with PyYAML that runs
on every PR.

Every passing case is paired with a case that must FAIL. The chart's own
template is read as a file: its api and tls-proxy sleeps and its grace must
pass the same rules.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_chart_api_drain.py -v
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github" / "scripts" / "chart-api-drain.py"
TEMPLATE = REPO / "charts" / "spatiumddi" / "templates" / "api.yaml"

_spec = importlib.util.spec_from_file_location("chart_api_drain", SCRIPT)
drain = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(drain)

UVICORN_S = 20


def _sleep(seconds):
    if seconds is None:
        return None
    return {"preStop": {"exec": {"command": ["sleep", str(seconds)]}}}


def _deployment(api=7, tls=5, grace=35, tls_proxy=True, component="api", api_hook=None):
    api_c = {"name": "api", "image": "ghcr.io/spatiumnorth/spatiumddi-api:test"}
    hook = api_hook if api_hook is not None else _sleep(api)
    if hook:
        api_c["lifecycle"] = hook
    containers = [api_c]
    if tls_proxy:
        tls_c = {"name": "tls-proxy", "image": "ghcr.io/spatiumnorth/spatiumddi-frontend:test"}
        if tls is not None:
            tls_c["lifecycle"] = _sleep(tls)
        containers.append(tls_c)
    pod = {"containers": containers}
    if grace is not None:
        pod["terminationGracePeriodSeconds"] = grace
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": f"rel-spatiumddi-{component}",
                         "labels": {"app.kubernetes.io/component": component}},
            "spec": {"replicas": 3, "template": {"spec": pod}}}


def _problems(*docs):
    return drain.check(list(docs), "render", UVICORN_S)


def test_the_chart_shape_passes():
    problems, checked = _problems(_deployment())
    assert problems == []
    assert checked == 1


def test_an_api_without_a_prestop_fails():
    problems, _ = _problems(_deployment(api=None))
    assert len(problems) == 1
    assert "api container needs a preStop sleep" in problems[0]
    assert "#5763" in problems[0]


@pytest.mark.parametrize("api", [0, 3, 4])
def test_an_api_that_sleeps_less_than_the_endpoint_takes_fails(api):
    problems, _ = _problems(_deployment(api=api, tls_proxy=False))
    assert any("less than the 5 s" in p for p in problems)


def test_an_api_without_a_tls_proxy_needs_only_its_own_sleep():
    assert _problems(_deployment(api=5, tls_proxy=False, grace=30))[0] == []


def test_a_tls_proxy_without_a_prestop_fails():
    problems, _ = _problems(_deployment(tls=None))
    assert len(problems) == 1
    assert "tls-proxy container needs a preStop sleep" in problems[0]


@pytest.mark.parametrize(("api", "tls"), [(5, 5), (7, 7), (7, 8)])
def test_a_tls_proxy_that_outlasts_the_api_fails(api, tls):
    problems, _ = _problems(_deployment(api=api, tls=tls, grace=60))
    assert any("must stop after the proxy" in p for p in problems)


def test_a_tls_proxy_that_sleeps_less_than_the_endpoint_takes_fails():
    problems, _ = _problems(_deployment(api=7, tls=3))
    assert len(problems) == 1
    assert "tls-proxy sleeps 3 s" in problems[0]


@pytest.mark.parametrize(("grace", "ok"), [(None, False), (30, False), (31, False),
                                           (32, True), (35, True)])
def test_the_grace_counts_the_sleep(grace, ok):
    # 7 s sleep + 20 s uvicorn + 5 s headroom = 32; no grace at all is the
    # Kubernetes default of 30 s.
    problems, _ = _problems(_deployment(grace=grace))
    assert (problems == []) is ok, problems
    if not ok:
        assert "at least 32" in problems[0]


def test_the_native_sleep_action_is_read():
    hook = {"preStop": {"sleep": {"seconds": 7}}}
    assert _problems(_deployment(api_hook=hook))[0] == []


@pytest.mark.parametrize("hook", [
    {"preStop": {"exec": {"command": ["/bin/sh", "-c", "sleep 7"]}}},
    {"preStop": {"exec": {"command": ["sleep", "7s"]}}},
    {"preStop": {"httpGet": {"path": "/drain", "port": "http"}}},
])
def test_a_prestop_that_is_not_a_plain_sleep_is_refused(hook):
    problems, _ = _problems(_deployment(api_hook=hook))
    assert len(problems) == 1
    assert "not a plain sleep" in problems[0]


def test_other_deployments_are_not_read():
    problems, checked = _problems(_deployment(api=None, component="worker"))
    assert problems == []
    assert checked == 0


def test_uvicorn_graceful_shutdown_is_read_from_the_api_image():
    assert drain.uvicorn_graceful_s() == UVICORN_S


def _run(tmp_path, docs, *flags):
    path = tmp_path / "render.yaml"
    path.write_text(yaml.safe_dump_all(docs))
    return subprocess.run([sys.executable, str(SCRIPT), *flags, str(path)],
                          capture_output=True, text=True, check=False)


def test_require_fails_a_render_without_an_api(tmp_path):
    out = _run(tmp_path, [_deployment(component="worker")], "--require")
    assert out.returncode == 1
    assert "no api Deployment was checked" in out.stderr
    assert _run(tmp_path, [_deployment()], "--require").returncode == 0


def test_a_failing_render_exits_non_zero(tmp_path):
    out = _run(tmp_path, [_deployment(api=None)])
    assert out.returncode == 1
    assert out.stderr.startswith("FAIL ")


def _template_numbers():
    text = TEMPLATE.read_text(encoding="utf-8")
    sleeps = [int(n) for n in re.findall(r'command: \["sleep", "(\d+)"\]', text)]
    grace = re.search(r"^\s*terminationGracePeriodSeconds:\s*(\d+)\s*$", text, re.M)
    return sleeps, int(grace.group(1)) if grace else None


def test_the_chart_template_drains_its_api():
    # The api container comes first in the template, the tls-proxy second.
    sleeps, grace = _template_numbers()
    assert len(sleeps) == 2, f"{TEMPLATE}: expected the api's and the tls-proxy's preStop sleeps"
    api, tls = sleeps
    assert _problems(_deployment(api=api, tls=tls, grace=grace))[0] == []
