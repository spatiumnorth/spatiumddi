"""The #5722 gate actually fails when it should.

``.github/scripts/chart-frontend-drain.py`` refuses a render in which a web
(frontend) Deployment with more than one replica stops its pods without
draining them first. Each web pod runs on its node's host network behind the
control-plane VIP (``externalTrafficPolicy: Local``), and MetalLB announces the
VIP from every node whose pod is ready OR still serving. nginx closed its
listeners the moment it was told to stop while its pod was still "serving",
so the node kept the VIP and new connections sent there were refused: one
``rollout restart`` of a three-node appliance in BGP mode failed 12 new
connections in 43 s, and in L2 mode, where the VIP sits on one node, every
connection fails while that node's pod stops. The Charts job runs the script
over every render (``.github/scripts/charts-render-check.sh``); its rules are
pinned here because ``appliance/tests`` is the hermetic pytest job with PyYAML
that runs on every PR.

Every passing case is paired with a case that must FAIL, among them two shapes
that were tried on a live cluster and failed: a preStop sleep with no drain
mark (the sleeping pod keeps passing its readiness probe and MetalLB keeps
announcing it), and a drain written into the pod template only above one
replica (the first promotion then rolled the seed's only web pod, which
refused ports 80 and 443 for 33 s; #2450). The two nginx templates (the
image's and the appliance's TLS ConfigMap) are read as files: both must answer
``/nginx-health`` with 503 while the drain mark exists. The chart's own preStop
hook is run under ``/bin/sh``.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_chart_frontend_drain.py -v
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github" / "scripts" / "chart-frontend-drain.py"
IMAGE_TEMPLATE = REPO / "frontend" / "default.conf.template"
APPLIANCE_TEMPLATE = REPO / "charts" / "spatiumddi" / "templates" / "frontend-tls-config.yaml"
DEPLOYMENT_TEMPLATE = REPO / "charts" / "spatiumddi" / "templates" / "frontend.yaml"
VALUES = REPO / "charts" / "spatiumddi" / "values.yaml"

_spec = importlib.util.spec_from_file_location("chart_frontend_drain", SCRIPT)
drain = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(drain)

HOOK = ["/bin/sh", "-c", "s=$(cat /etc/spatium/frontend-drain/seconds 2>/dev/null); "
        "if [ ${s:-0} -gt 0 ] 2>/dev/null; then touch /tmp/spatium-draining; sleep $s; fi"]
HEALTH_OK = 'location = /nginx-health {\n  if (-f /tmp/spatium-draining) {\n    return 503 "draining\\n";\n  }\n  return 200 "ok\\n";\n}\n'
HEALTH_PLAIN = 'location = /nginx-health {\n  return 200 "ok\\n";\n}\n'
CM = "rel-spatiumddi-frontend-drain"


def _deployment(replicas=3, hook=HOOK, period=2, failures=2, grace=None, ready=15,
                path="/nginx-health", mount=True, sub_path=None):
    probe = {"httpGet": {"path": path, "port": "http"}, "initialDelaySeconds": 3,
             "periodSeconds": period, "timeoutSeconds": 5}
    if failures is not None:
        probe["failureThreshold"] = failures
    container = {"name": "frontend", "image": "ghcr.io/spatiumnorth/spatiumddi-frontend:test",
                 "readinessProbe": probe}
    if hook is not None:
        container["lifecycle"] = {"preStop": {"exec": {"command": hook}}}
    pod = {"hostNetwork": True, "containers": [container]}
    if mount:
        m = {"name": "frontend-drain", "mountPath": "/etc/spatium/frontend-drain", "readOnly": True}
        if sub_path:
            m["subPath"] = sub_path
        container["volumeMounts"] = [m]
        pod["volumes"] = [{"name": "frontend-drain", "configMap": {"name": CM}}]
    if grace is not None:
        pod["terminationGracePeriodSeconds"] = grace
    spec = {"replicas": replicas, "selector": {"matchLabels": {"app.kubernetes.io/component": "frontend"}},
            "template": {"spec": pod}}
    if ready is not None:
        spec["minReadySeconds"] = ready
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "rel-spatiumddi-frontend",
                         "labels": {"app.kubernetes.io/component": "frontend"}},
            "spec": spec}


def _drain_cm(seconds="20"):
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": CM},
            "data": {"seconds": seconds}}


def _configmap(conf=HEALTH_OK):
    return {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "rel-spatiumddi-frontend-tls-conf"},
            "data": {"default.conf.template": "server {\n" + conf + "}\n"}}


def _run(*docs, require=False):
    text = yaml.safe_dump_all(list(docs))
    args = [sys.executable, str(SCRIPT), *(["--require"] if require else []), "-"]
    r = subprocess.run(args, input=text, capture_output=True, text=True, check=False)
    return r.returncode, r.stdout + r.stderr


def test_three_replicas_that_drain_pass():
    rc, out = _run(_deployment(), _drain_cm(), _configmap(), require=True)
    assert rc == 0, out
    assert "(1 checked)" in out


def test_three_replicas_with_no_drain_at_all_fail():
    """The chart before #5722."""
    rc, out = _run(_deployment(hook=None, ready=None, period=10, failures=None, mount=False))
    assert rc == 1
    assert "does not create /tmp/spatium-draining and then sleep" in out
    assert "does not mount the frontend-drain ConfigMap" in out
    assert "minReadySeconds 0" in out


def test_a_sleep_with_no_drain_mark_fails():
    """Tried by hand on the live cluster (minReadySeconds 20 + preStop sleep 15): still
    failed connections, because the sleeping pod passes readiness and MetalLB keeps
    announcing its node until nginx stops."""
    rc, out = _run(_deployment(hook=["sleep", "20"]), _drain_cm())
    assert rc == 1
    assert "A sleep alone is not enough" in out


def test_a_drain_written_into_the_pod_template_fails():
    """The first build of this fix: the hook's length in the pod template, the hook
    rendered only above one replica. The first promotion then rolled the seed's only
    web pod, and the seed refused ports 80 and 443 for 33 s (#2450)."""
    rc, out = _run(_deployment(hook=["/bin/sh", "-c", "touch /tmp/spatium-draining && sleep 20"]),
                   _drain_cm())
    assert rc == 1
    assert "does not read the drain's length from /etc/spatium/frontend-drain/seconds" in out


def test_a_drain_mark_with_no_sleep_fails():
    rc, out = _run(_deployment(hook=["/bin/sh", "-c", "touch /tmp/spatium-draining"]), _drain_cm())
    assert rc == 1
    assert "does not create /tmp/spatium-draining and then sleep" in out


def test_a_sub_path_mount_fails():
    """The kubelet never updates a subPath mount: a promotion could not turn the drain on."""
    rc, out = _run(_deployment(sub_path="seconds"), _drain_cm())
    assert rc == 1
    assert "with subPath" in out


def test_a_drain_configmap_missing_from_the_render_fails():
    rc, out = _run(_deployment())
    assert rc == 1
    assert "which is not in the render" in out


def test_a_probe_too_slow_for_the_sleep_fails():
    """As shipped the probe runs every 10 s and fails after 3: the pod would leave
    the Service only after nginx had stopped."""
    rc, out = _run(_deployment(period=10, failures=3), _drain_cm())
    assert rc == 1
    assert "fails at the earliest 30 s" in out


def test_a_probe_on_another_path_fails():
    rc, out = _run(_deployment(path="/"), _drain_cm())
    assert rc == 1
    assert "not /nginx-health" in out


def test_a_drain_that_eats_nginx_stop_fails():
    """The grace period (30 s when unset) counts the sleep."""
    rc, out = _run(_deployment(), _drain_cm("25"))
    assert rc == 1
    assert "terminationGracePeriodSeconds 30 leaves nginx 5 s" in out


def test_no_min_ready_fails():
    rc, out = _run(_deployment(ready=None), _drain_cm())
    assert rc == 1
    assert "minReadySeconds 0" in out


def test_three_replicas_whose_configmap_says_zero_fail():
    rc, out = _run(_deployment(), _drain_cm("0"))
    assert rc == 1
    assert "says 0 s: the pods do not drain" in out


def test_one_replica_drains_zero_and_passes():
    """The same pod template as three replicas (#2450), with nothing to drain."""
    rc, out = _run(_deployment(replicas=1, ready=None), _drain_cm("0"))
    assert rc == 0, out
    assert "(0 checked)" in out


def test_one_replica_with_a_drain_fails():
    rc, out = _run(_deployment(replicas=1, ready=None), _drain_cm("20"))
    assert rc == 1
    assert "renders one replica but drains 20 s" in out


def test_one_replica_with_min_ready_fails():
    rc, out = _run(_deployment(replicas=1), _drain_cm("0"))
    assert rc == 1
    assert "renders one replica with minReadySeconds 15" in out


def test_require_fails_a_render_with_no_shared_frontend():
    rc, out = _run(_deployment(replicas=1, ready=None), _drain_cm("0"), require=True)
    assert rc == 1
    assert "no frontend Deployment with more than one replica was checked" in out


def test_a_tls_configmap_without_the_drain_fails():
    rc, out = _run(_deployment(), _drain_cm(), _configmap(HEALTH_PLAIN))
    assert rc == 1
    assert "answers /nginx-health without the drain" in out


@pytest.mark.parametrize("path", [IMAGE_TEMPLATE, APPLIANCE_TEMPLATE],
                         ids=["image-template", "appliance-tls-configmap"])
def test_both_nginx_templates_answer_503_while_draining(path):
    assert drain.health_drains(path.read_text(encoding="utf-8")), (
        f"{path.name}: location = /nginx-health must return 503 while "
        f"{drain.MARK} exists, before its 200 (#5722)")


def _chart_hook() -> str:
    text = DEPLOYMENT_TEMPLATE.read_text(encoding="utf-8")
    hook = re.search(r'command: \["/bin/sh", "-c", "([^"]+)"\]', text)
    assert hook, "frontend.yaml: no one-line preStop command"
    return hook.group(1)


@pytest.mark.parametrize("content, marks", [("0", False), ("1", True), (None, False),
                                            ("x", False), ("", False)],
                         ids=["zero", "one-second", "no-file", "not-a-number", "empty"])
def test_the_chart_hook_drains_only_when_the_configmap_says_so(tmp_path, content, marks):
    """The hook the chart renders, run under /bin/sh with its two paths moved into
    tmp_path: it marks and sleeps only for a whole number above 0, and always exits 0."""
    seconds = tmp_path / "seconds"
    mark = tmp_path / "draining"
    if content is not None:
        seconds.write_text(content + "\n", encoding="utf-8")
    script = _chart_hook().replace(drain.DRAIN_FILE, str(seconds)).replace(drain.MARK, str(mark))
    t0 = time.monotonic()
    r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=False)
    took = time.monotonic() - t0
    assert r.returncode == 0, r.stderr
    assert mark.exists() is marks
    if marks:
        assert took >= 1.0
    else:
        assert took < 1.0


def test_the_hook_reads_what_the_chart_mounts_and_the_defaults_fit():
    """The chart's hook reads the file the gate expects and creates the mark both
    templates test, and the chart's defaults satisfy the gate's sums with the pod's
    default 30 s grace period (the render check proves the rendered numbers)."""
    hook = _chart_hook()
    assert drain.DRAIN_FILE in hook and f"touch {drain.MARK}" in hook
    assert drain.DRAIN_DIR in DEPLOYMENT_TEMPLATE.read_text(encoding="utf-8")
    values = yaml.safe_load(VALUES.read_text(encoding="utf-8"))["frontend"]
    sleep_s = int(values["preStopSleepSeconds"])
    assert "terminationGracePeriodSeconds" not in values
    assert drain.GRACE_DEFAULT_S >= sleep_s + drain.NGINX_STOP_S
    assert int(values["minReadySeconds"]) >= drain.MIN_READY_S
    assert 2 * 2 + drain.WITHDRAW_S <= sleep_s
