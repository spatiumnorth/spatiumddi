"""#6218: a changed agent key restarts the appliance's api and worker.

``/etc/spatiumddi/.env`` holds the DNS / DHCP / Looking Glass agent keys. After
one is changed and the box rebooted, the api is already running (it read the
old key) by the time the control chart writes the new one into its Secret. The
pod template has to change with the key, or nothing restarts it.

The chart cases render with helm, which the CI runner has; they are skipped on
a machine without it (never in CI).

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_agent_key_restart_6218.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
CHART = ROOT / "charts" / "spatiumddi"
FIRSTBOOT = ROOT / "appliance" / "mkosi.extra" / "usr" / "local" / "bin" / "spatiumddi-firstboot"

KINDS = ("dnsAgents", "dhcpAgents", "lookingGlass")
ANNOTATION = "checksum/agent-keys"

needs_helm = pytest.mark.skipif(
    shutil.which("helm") is None and not os.environ.get("CI"), reason="helm not installed"
)


def _templates(*sets: str, flag: bool = True, keys: dict[str, str] | None = None) -> dict:
    """Pod-template annotations of the api and worker Deployments."""
    keys = {"dnsAgents": "d1", "dhcpAgents": "h1", "lookingGlass": "l1"} if keys is None else keys
    args = [f"--set-string={kind}.agentKey.value={value}" for kind, value in keys.items()]
    if flag:
        args.append("--set=restartOnAgentKeyChange=true")
    args += [f"--set-string={s}" for s in sets]
    out = subprocess.run(
        ["helm", "template", "rel", str(CHART), *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    found = {}
    for doc in yaml.safe_load_all(out):
        if doc and doc.get("kind") == "Deployment":
            component = doc["metadata"]["labels"].get("app.kubernetes.io/component")
            if component in ("api", "worker"):
                found[component] = doc["spec"]["template"]["metadata"].get("annotations") or {}
    assert set(found) == {"api", "worker"}
    return found


@needs_helm
@pytest.mark.parametrize("kind", KINDS)
def test_each_changed_key_changes_the_api_and_worker_templates(kind: str) -> None:
    keys = {"dnsAgents": "d1", "dhcpAgents": "h1", "lookingGlass": "l1"}
    before = _templates(keys=keys)
    after = _templates(keys={**keys, kind: "changed"})
    for component in ("api", "worker"):
        assert before[component][ANNOTATION] != after[component][ANNOTATION]


@needs_helm
def test_unchanged_keys_leave_the_templates_alone() -> None:
    # An ordinary boot renders the same template, so nothing rolls.
    assert _templates() == _templates()


@needs_helm
def test_an_install_that_does_not_ask_renders_no_annotation() -> None:
    for component in _templates(flag=False).values():
        assert ANNOTATION not in component
    for component in _templates(flag=False, keys={}).values():
        assert ANNOTATION not in component


@needs_helm
def test_a_key_from_an_existing_secret_is_not_taken_from_values() -> None:
    sets = ("dnsAgents.agentKey.existingSecret=mine",)
    keys = {"dnsAgents": "d1", "dhcpAgents": "h1"}
    before = _templates(*sets, keys=keys)
    after = _templates(*sets, keys={**keys, "dnsAgents": "unused"})
    assert before == after
    only = _templates(*sets, keys={"dnsAgents": "d1"})
    assert all(ANNOTATION not in component for component in only.values())


@needs_helm
def test_pod_annotations_are_kept_beside_the_checksum() -> None:
    found = _templates("api.podAnnotations.a=1", "worker.podAnnotations.b=2")
    assert found["api"]["a"] == "1" and ANNOTATION in found["api"]
    assert found["worker"]["b"] == "2" and ANNOTATION in found["worker"]


def test_the_appliance_asks_for_the_restart() -> None:
    script = FIRSTBOOT.read_text()
    start = script.index("_render_control_helmchart() {")
    body = script[start : script.index("\n}\n", start) + 3]
    env = {
        "PATH": os.environ["PATH"],
        "SPATIUMDDI_VERSION": "1.2.3",
        "APP_KEY_SECRET": "keys",
        "CHART_APP_SECRET": "chart",
        "CHART_TGZ": "/nonexistent",
    }
    out = subprocess.run(
        ["bash", "-c", f"{body}\n_render_control_helmchart"],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    ).stdout
    charts = [d for d in yaml.safe_load_all(out) if d and d["kind"] == "HelmChart"]
    values = yaml.safe_load(charts[0]["spec"]["valuesContent"])
    assert values["restartOnAgentKeyChange"] is True
