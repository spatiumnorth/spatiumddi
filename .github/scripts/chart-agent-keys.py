#!/usr/bin/env python3
"""The api / worker agent-key refs must agree with the Secrets rendered (#5111).

A rollback boot into a chart that does not render the agent-key Secrets (1.0.1)
deletes them, and the next boot into the newer chart starts the kept api /
worker pods before helm re-creates them. An ``optional`` ref starts the
container with an empty key in that window and never restarts it. So, on the
RENDERED manifest:

* a DNS_AGENT_KEY / DHCP_AGENT_KEY / LG_AGENT_KEY ref whose Secret the render carries must
  NOT be optional (the kubelet then holds the container until the Secret
  exists), and that Secret must carry ``helm.sh/resource-policy: keep``;
* a ref whose Secret is not in the render (an operator's existingSecret, or a
  helm template with nothing to generate) must stay optional, or the pod could
  never start.

Usage: chart-agent-keys.py [--require] <rendered.yaml>
  --require: fail when the render has no api / worker key ref to check.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

NAMES = ("DNS_AGENT_KEY", "DHCP_AGENT_KEY", "LG_AGENT_KEY")


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a != "--require"]
    require = "--require" in argv[1:]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(args[0])
    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    secrets = {
        d["metadata"]["name"]: d for d in docs if d.get("kind") == "Secret"
    }
    checked = 0
    bad: list[str] = []
    for d in docs:
        if d.get("kind") != "Deployment":
            continue
        comp = d["metadata"].get("labels", {}).get("app.kubernetes.io/component")
        if comp not in ("api", "worker"):
            continue
        for c in d["spec"]["template"]["spec"]["containers"]:
            for e in c.get("env") or []:
                if e["name"] not in NAMES:
                    continue
                ref = (e.get("valueFrom") or {}).get("secretKeyRef")
                if not ref:
                    continue
                checked += 1
                optional = bool(ref.get("optional"))
                sec = secrets.get(ref["name"])
                who = f"{comp} {e['name']} -> {ref['name']}"
                if sec is not None:
                    if optional:
                        bad.append(f"{who}: optional, but the chart renders that Secret")
                    policy = (sec["metadata"].get("annotations") or {}).get(
                        "helm.sh/resource-policy"
                    )
                    if policy != "keep":
                        bad.append(f"{who}: Secret lacks helm.sh/resource-policy: keep")
                elif not optional:
                    bad.append(f"{who}: required, but the chart does not render that Secret")
    if require and not checked:
        bad.append("no api / worker agent-key ref found in the render")
    if bad:
        print(f"✗ {path.name}: agent-key refs / Secrets disagree (#5111):", file=sys.stderr)
        for b in bad:
            print(f"    {b}", file=sys.stderr)
        return 1
    print(f"agent keys: {checked} api / worker ref(s) consistent with the rendered Secrets")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
