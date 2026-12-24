"""The #6289 startup-probe gate actually fails when it should.

``.github/scripts/chart-api-startup-probe.py`` refuses a render (or manifest)
in which the api or the slot-image mirror has a liveness probe and no startup
probe of at least 10 minutes. The Charts job runs it over every render of both
charts and over ``k8s/base/api.yaml``. The manifest case below needs no helm,
so it also holds ``k8s/base`` to the rule here.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_chart_api_startup_probe.py -v
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent.parent
SCRIPT = ROOT / ".github" / "scripts" / "chart-api-startup-probe.py"

LIVE = {"httpGet": {"path": "/health/live", "port": 8000}, "periodSeconds": 30}


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False
    )


def _manifest(tmp_path: Path, startup: dict | None, name: str = "api") -> str:
    container: dict = {"name": name, "livenessProbe": LIVE}
    if startup is not None:
        container["startupProbe"] = startup
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": f"rel-{name}"},
        "spec": {"template": {"spec": {"containers": [container]}}},
    }
    f = tmp_path / "render.yaml"
    f.write_text(yaml.safe_dump(doc))
    return str(f)


def _startup(threshold: int = 120, path: str = "/health/live") -> dict:
    return {
        "httpGet": {"path": path, "port": 8000},
        "periodSeconds": 5,
        "failureThreshold": threshold,
    }


def test_the_raw_manifests_api_has_the_startup_probe() -> None:
    r = _run("--require", str(ROOT / "k8s" / "base" / "api.yaml"))
    assert r.returncode == 0, r.stderr


def test_ten_minutes_passes(tmp_path: Path) -> None:
    r = _run("--require", _manifest(tmp_path, _startup()))
    assert r.returncode == 0, r.stderr


def test_no_startup_probe_fails_for_the_api_and_the_mirror(tmp_path: Path) -> None:
    for name in ("api", "slot-image-mirror"):
        r = _run(_manifest(tmp_path, None, name))
        assert r.returncode == 1
        assert f"container {name}: liveness probe with no startup probe" in r.stderr


def test_a_shorter_budget_or_another_path_fails(tmp_path: Path) -> None:
    r = _run(_manifest(tmp_path, _startup(threshold=60)))
    assert r.returncode == 1 and "allows 300 s" in r.stderr
    r = _run(_manifest(tmp_path, _startup(path="/health/ready")))
    assert r.returncode == 1 and "does not ask /health/live" in r.stderr


def test_require_refuses_a_render_without_an_api(tmp_path: Path) -> None:
    f = tmp_path / "empty.yaml"
    f.write_text("apiVersion: v1\nkind: ConfigMap\n")
    assert _run(str(f)).returncode == 0
    assert _run("--require", str(f)).returncode == 1
