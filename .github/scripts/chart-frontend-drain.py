#!/usr/bin/env python3
"""A web (frontend) pod that shares its traffic with other replicas drains before it stops (#5722).

Each web pod of a multi-node appliance runs on its node's host network behind
the control-plane VIP's LoadBalancer Service (``externalTrafficPolicy:
Local``), and MetalLB 0.15 announces the VIP from every node whose local
endpoint is ready OR serving (``EndpointCanServe``). nginx closes its
listeners the moment it is told to stop, while a terminating pod stays
"serving" until its readiness probe fails, so before #5722 a stopping pod's
node kept the VIP after its ports had closed: in BGP mode its /32 stayed at
the router for 6 to 24 s and the new connections hashed to it were refused
(one ``rollout restart`` failed 12 new connections in 43 s, a rolling upgrade
84); in L2 mode the VIP sits on one node, so every new connection failed. A
preStop sleep alone does not help: a sleeping pod still passes its readiness
probe, so MetalLB keeps announcing it until nginx stops.

Every frontend Deployment, whatever its replica count, must (its pod template
may not change with the count: chart-template-stable.py, #2450):

* mount the frontend-drain ConfigMap as a directory at ``DRAIN_DIR``, never
  with ``subPath``: the kubelet updates the file in a running pod, so a
  promotion turns the seed pod's drain on without rolling it;
* run a preStop hook that reads ``DRAIN_FILE`` and, when it holds a number
  above 0, creates the drain mark (``/tmp/spatium-draining``) and sleeps that
  long;
* probe readiness on ``/nginx-health``, the route nginx answers 503 while the
  mark exists.

The ConfigMap's ``seconds`` (N) is the drain:

* one replica: N is 0 and there is no ``minReadySeconds`` (nothing else could
  take the traffic, so a drain would only add downtime);
* more than one replica: N > 0, and
  ``periodSeconds x failureThreshold + WITHDRAW_S <= N`` (the probe fails, and
  MetalLB takes the node off the router, well inside the sleep; frr-k8s waits a
  fixed 3 s before it reloads FRR), ``terminationGracePeriodSeconds`` (30 when
  unset) ``>= N + NGINX_STOP_S`` (the grace counts the sleep), and
  ``minReadySeconds >= MIN_READY_S`` (a roll waits on each new pod until its
  node is announced again, so the next node does not drain first).

Every ConfigMap in the render that carries the appliance's TLS nginx template
(``frontend-tls-conf``) must answer ``/nginx-health`` with 503 while the mark
exists, before its 200. The image's own template is read by
``appliance/tests/test_chart_frontend_drain.py``.

``--require`` fails when no frontend with more than one replica was checked,
so a render that is meant to carry one cannot pass by rendering none.

Usage: chart-frontend-drain.py [--require] <manifest.yaml|-> [<manifest.yaml|-> ...]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

MARK = "/tmp/spatium-draining"
HEALTH = "/nginx-health"
DRAIN_DIR = "/etc/spatium/frontend-drain"
DRAIN_FILE = DRAIN_DIR + "/seconds"
DRAIN_CM_SUFFIX = "frontend-drain"
WITHDRAW_S = 10
NGINX_STOP_S = 10
MIN_READY_S = 10
GRACE_DEFAULT_S = 30
_COMPONENT = "app.kubernetes.io/component"


def _name(doc: dict[str, Any]) -> str:
    return str((doc.get("metadata") or {}).get("name") or "<unnamed>")


def _component(doc: dict[str, Any]) -> str:
    return str(((doc.get("metadata") or {}).get("labels") or {}).get(_COMPONENT) or "")


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _health_block(conf: str) -> str | None:
    """The body of ``location = /nginx-health { ... }``, brace-matched, or None."""
    m = re.search(r"location\s+=\s+/nginx-health\s*\{", conf)
    if not m:
        return None
    depth, i = 1, m.end()
    while depth and i < len(conf):
        depth += {"{": 1, "}": -1}.get(conf[i], 0)
        i += 1
    return conf[m.end() : i - 1]


def health_drains(conf: str) -> bool:
    """True when the health route answers 503 while the mark exists, before its 200."""
    block = _health_block(conf)
    if block is None:
        return False
    mark = re.search(r"if\s*\(\s*-f\s+" + re.escape(MARK) + r"\s*\)\s*\{\s*return\s+503\b", block)
    ok = re.search(r"return\s+200\b", block)
    return bool(mark and ok and mark.start() < ok.start())


def _frontend_container(spec: dict[str, Any]) -> dict[str, Any] | None:
    for c in spec.get("containers") or []:
        if c.get("name") == "frontend":
            return c
    return None


def _drain_volume(pod: dict[str, Any], c: dict[str, Any]) -> tuple[str | None, str]:
    """The ConfigMap the container mounts at DRAIN_DIR, and what is wrong with the mount."""
    volumes = {v.get("name"): v for v in pod.get("volumes") or []}
    for m in c.get("volumeMounts") or []:
        if str(m.get("mountPath") or "").rstrip("/") != DRAIN_DIR:
            continue
        cm = ((volumes.get(m.get("name")) or {}).get("configMap") or {}).get("name")
        if not cm or not str(cm).endswith(DRAIN_CM_SUFFIX):
            return None, f"mounts {DRAIN_DIR} from something other than the {DRAIN_CM_SUFFIX} ConfigMap"
        if m.get("subPath"):
            return None, (f"mounts {DRAIN_DIR} with subPath: the kubelet never updates a subPath "
                          "mount, so a promotion could not turn the drain on without a roll")
        return str(cm), ""
    return None, f"does not mount the {DRAIN_CM_SUFFIX} ConfigMap at {DRAIN_DIR}"


def check_deployment(d: dict[str, Any], where: str, drains: dict[str, int | None]) -> tuple[list[str], bool]:
    """The problems of one frontend Deployment, and whether it shares its traffic."""
    spec = d.get("spec") or {}
    replicas = _int(spec.get("replicas", 1), 1)
    pod = (spec.get("template") or {}).get("spec") or {}
    c = _frontend_container(pod)
    name = f"{where}: Deployment {_name(d)!r}"
    if c is None:
        return [f"{name} has no container named 'frontend'"], False
    problems: list[str] = []
    pre = (((c.get("lifecycle") or {}).get("preStop") or {}).get("exec") or {}).get("command")
    cmd = " ".join(str(x) for x in pre) if isinstance(pre, list) else ""
    if MARK not in cmd or not re.search(r"\bsleep\b", cmd):
        problems.append(
            f"{name}: its preStop hook ({cmd or 'none'!r}) does not create {MARK} and then "
            "sleep: a stopping pod's node keeps the VIP after nginx has closed its ports, "
            "and the new connections sent there fail. A sleep alone is not enough, because "
            "a sleeping pod still passes its readiness probe (#5722)"
        )
    elif DRAIN_FILE not in cmd:
        problems.append(
            f"{name}: its preStop hook ({cmd!r}) does not read the drain's length from "
            f"{DRAIN_FILE}: the replica count would then have to change the pod template, "
            "and a template that changes with the count rolls the seed's only web pod at "
            "the first promotion (#2450, #5722)"
        )
    cm, why = _drain_volume(pod, c)
    if cm is None:
        problems.append(f"{name} {why} (#5722)")
        seconds = None
    elif cm not in drains:
        problems.append(f"{name} mounts ConfigMap {cm!r}, which is not in the render (#5722)")
        seconds = None
    else:
        seconds = drains[cm]
        if seconds is None:
            problems.append(f"{name}: ConfigMap {cm!r} has no whole number under 'seconds' (#5722)")
    probe = c.get("readinessProbe") or {}
    path = ((probe.get("httpGet") or {}).get("path")) or ""
    if path != HEALTH:
        problems.append(
            f"{name}: the readiness probe reads {path or 'no http path'!r}, not {HEALTH}, "
            "the route nginx answers 503 while the pod drains (#5722)"
        )
    ready = _int(spec.get("minReadySeconds", 0), 0)
    if replicas <= 1:
        if seconds:
            problems.append(
                f"{name} renders one replica but drains {seconds} s: with no other pod to "
                "take its traffic a drain only adds downtime (#5722)"
            )
        if ready:
            problems.append(
                f"{name} renders one replica with minReadySeconds {ready}: one replica "
                "keeps the stop and roll it had (#5722)"
            )
        return problems, False

    if seconds == 0:
        problems.append(
            f"{name} renders {replicas} replicas but its {DRAIN_CM_SUFFIX} ConfigMap says "
            "0 s: the pods do not drain, so a stopping pod's node keeps the VIP after "
            "nginx has closed its ports (#5722)"
        )
    if seconds:
        period = _int(probe.get("periodSeconds", 10), 10)
        failures = _int(probe.get("failureThreshold", 3), 3)
        if path == HEALTH and period * failures + WITHDRAW_S > seconds:
            problems.append(
                f"{name}: the readiness probe fails at the earliest {period * failures} s "
                f"({period} s x {failures}) after the drain mark, and MetalLB needs about "
                f"{WITHDRAW_S} s more to take the node off the router, but nginx stops after "
                f"{seconds} s (#5722)"
            )
        grace = _int(pod.get("terminationGracePeriodSeconds", GRACE_DEFAULT_S), GRACE_DEFAULT_S)
        if grace < seconds + NGINX_STOP_S:
            problems.append(
                f"{name}: terminationGracePeriodSeconds {grace} leaves nginx "
                f"{max(grace - seconds, 0)} s after the {seconds} s drain; the grace counts "
                f"the preStop sleep, so it must be at least {seconds + NGINX_STOP_S} (#5722)"
            )
    if ready < MIN_READY_S:
        problems.append(
            f"{name}: minReadySeconds {ready} lets a roll drain the next node before "
            f"MetalLB announces the VIP from the new pod's node again; at least "
            f"{MIN_READY_S} (#5722)"
        )
    return problems, True


def check(docs: list[dict[str, Any]], where: str) -> tuple[list[str], int]:
    """The problems in one render, and how many frontends with more than one replica it checked."""
    problems: list[str] = []
    checked = 0
    drains: dict[str, int | None] = {}
    for d in docs:
        if d.get("kind") == "ConfigMap" and _name(d).endswith(DRAIN_CM_SUFFIX):
            raw = str((d.get("data") or {}).get("seconds", "")).strip()
            drains[_name(d)] = int(raw) if raw.isdigit() else None
    for d in docs:
        kind = d.get("kind")
        if kind == "Deployment" and _component(d) == "frontend":
            found, shared = check_deployment(d, where, drains)
            problems += found
            checked += shared
        elif kind == "ConfigMap" and _name(d).endswith("frontend-tls-conf"):
            for key, conf in (d.get("data") or {}).items():
                if _health_block(str(conf)) is not None and not health_drains(str(conf)):
                    problems.append(
                        f"{where}: ConfigMap {_name(d)!r} ({key}) answers {HEALTH} without "
                        f"the drain: it must return 503 while {MARK} exists, before its "
                        "200, or a draining pod never leaves the Service (#5722)"
                    )
    return problems, checked


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", help="rendered manifests, or - for stdin")
    parser.add_argument("--require", action="store_true")
    args = parser.parse_args(argv)

    problems: list[str] = []
    checked = 0
    for arg in args.files:
        text = sys.stdin.read() if arg == "-" else Path(arg).read_text(encoding="utf-8")
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        found, n = check(docs, arg)
        problems += found
        checked += n
    if args.require and not checked:
        problems.append("no frontend Deployment with more than one replica was checked")
    for problem in problems:
        print(f"FAIL {problem}", file=sys.stderr)
    if not problems:
        print(f"   frontends with more than one replica drain before they stop ({checked} checked)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
