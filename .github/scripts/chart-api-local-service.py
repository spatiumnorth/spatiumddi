#!/usr/bin/env python3
"""The node-local api Service exists on the appliance and nowhere else (#3645).

``<release>-api-local`` is a second ClusterIP Service over the api pods with
``internalTrafficPolicy: Local``: a caller on a node reaches only that node's
api pod, so the plain-http supervisor hop never crosses the node LAN. It is the appliance's
(``api.service.nodeLocal``, set by firstboot and the supervisor); the umbrella default, Docker Compose and a BYO-Kubernetes install
must render exactly the one api Service they always did. The frontend keeps the
cluster-wide ``*-api`` Service in every render: an api pod that is down or
being rolled on its node must not take that node's UI with it.

Default: every file must have NO ``*-api-local`` Service. ``--present``: every
file must have exactly one, with ``internalTrafficPolicy: Local``, the api selector and
ports 8000 + 8443 (the TLS sidecar, #4430, which is as appliance-only as the Service). Both: the frontend's ``API_UPSTREAM_HOST`` is the plain ``*-api``.

It is that Service's full name, in the pod's own namespace, and the pod keeps
its Service links: from the two the frontend image takes the Service's cluster
address, so that nginx needs no DNS to reach the api (#7661).

Usage: chart-api-local-service.py [--present] <manifest.yaml> [...]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml


def check(path: Path, present: bool) -> list[str]:
    docs = [d for d in yaml.safe_load_all(path.read_text()) if isinstance(d, dict)]
    local = [
        d
        for d in docs
        if d.get("kind") == "Service" and d["metadata"]["name"].endswith("-api-local")
    ]
    main = [
        d
        for d in docs
        if d.get("kind") == "Service"
        and d["metadata"]["name"].endswith("-api")
        and (d["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == "api"
    ]
    problems: list[str] = []
    if not main:
        problems.append(f"{path}: no api Service rendered")
    for svc in main:
        if (svc["spec"].get("internalTrafficPolicy") or "Cluster") != "Cluster":
            problems.append(f"{path}: the main api Service must stay Cluster-routed")
    if not present:
        if local:
            problems.append(f"{path}: renders a node-local api Service it must not (#3645)")
    else:
        if len(local) != 1:
            return problems + [f"{path}: expected one node-local api Service, found {len(local)}"]
        spec = local[0]["spec"]
        if spec.get("internalTrafficPolicy") != "Local":
            problems.append(f"{path}: node-local api Service lacks internalTrafficPolicy: Local")
        if main and spec.get("selector") != main[0]["spec"].get("selector"):
            problems.append(f"{path}: node-local api Service selects different pods")
        if [p.get("port") for p in spec.get("ports", [])] != [8000, 8443]:
            problems.append(f"{path}: node-local api Service must expose 8000 and 8443 (#4430)")
        for svc in main:
            if [p.get("port") for p in svc["spec"].get("ports", [])] != [8000, 8443]:
                problems.append(f"{path}: the api Service must expose 8000 and 8443 (#4430)")
    # #4430 — the TLS sidecar is exactly as appliance-only as the Service.
    sidecars = [
        c
        for d in docs
        if d.get("kind") == "Deployment" and d["metadata"]["name"].endswith("-api")
        for c in d["spec"]["template"]["spec"]["containers"]
        if c.get("name") == "tls-proxy"
    ]
    conf = [
        d
        for d in docs
        if d.get("kind") == "ConfigMap" and d["metadata"]["name"].endswith("-api-tls-conf")
    ]
    if present:
        if len(sidecars) != 1 or len(conf) != 1:
            problems.append(f"{path}: expected one api tls-proxy sidecar + its ConfigMap (#4430)")
        else:
            if not all(c.get("resources", {}).get("requests") for c in sidecars):
                problems.append(f"{path}: the tls-proxy sidecar needs resource requests")
            if "listen 8443 ssl" not in conf[0]["data"]["default.conf.template"]:
                problems.append(f"{path}: the tls-proxy ConfigMap does not listen on 8443 ssl")
    elif sidecars or conf:
        problems.append(f"{path}: renders the api TLS sidecar it must not (#4430)")
    want = main[0]["metadata"]["name"] if main else ""
    for d in docs:
        if d.get("kind") != "Deployment" or not d["metadata"]["name"].endswith("-frontend"):
            continue
        if d["spec"]["template"]["spec"].get("enableServiceLinks") is False:
            problems.append(f"{path}: the frontend needs its Service links (#7661)")
        full = f"{want}.{d['metadata'].get('namespace')}.svc.cluster.local"
        for c in d["spec"]["template"]["spec"]["containers"]:
            for e in c.get("env", []):
                if e.get("name") == "API_UPSTREAM_HOST":
                    host = e.get("value", "").split(".")[0]
                    if host != want:
                        problems.append(
                            f"{path}: frontend API_UPSTREAM_HOST is {host!r}, expected {want!r}"
                        )
                    elif e.get("value") != full:
                        problems.append(
                            f"{path}: frontend API_UPSTREAM_HOST is {e.get('value')!r}, not the "
                            f"full name {full!r} (#7661)"
                        )
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+")
    parser.add_argument("--present", action="store_true")
    args = parser.parse_args(argv)
    problems: list[str] = []
    for arg in args.files:
        problems += check(Path(arg), args.present)
    for problem in problems:
        print(f"FAIL {problem}", file=sys.stderr)
    if not problems:
        state = "carry" if args.present else "omit"
        print(f"   api renders {state} the node-local Service ({len(args.files)} checked)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
