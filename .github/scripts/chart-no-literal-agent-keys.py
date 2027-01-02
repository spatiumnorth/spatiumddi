#!/usr/bin/env python3
"""Refuse a rendered workload that carries an agent key as a literal env value.

A pre-shared agent key (``DNS_AGENT_KEY``, ``SPATIUM_AGENT_KEY``,
``LG_AGENT_KEY``, ...) given as ``env.value`` is printed in clear by anything
that reads the workload spec (``kubectl get -o yaml``, ``describe``, a captured
manifest), while a ``valueFrom.secretKeyRef`` carries only the Secret's name.
Every container and init container of every workload kind is checked, on the
RENDER, so a template that quietly reverts to ``value:`` fails here.
"""

from __future__ import annotations

import sys
from typing import Any

import yaml

_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}


def _pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    spec = doc.get("spec") or {}
    if doc["kind"] == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    return (spec.get("template") or {}).get("spec") or {}


def problems(docs: list[Any]) -> list[str]:
    out: list[str] = []
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") not in _KINDS:
            continue
        pod = _pod_spec(doc)
        for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            for e in c.get("env") or []:
                name = str(e.get("name", ""))
                if name.endswith("_AGENT_KEY") and "value" in e:
                    out.append(
                        f"{doc['kind']}/{doc['metadata']['name']} container "
                        f"{c.get('name')}: {name} is a literal env value; "
                        "read it with valueFrom.secretKeyRef"
                    )
    return out


def main(argv: list[str]) -> int:
    bad: list[str] = []
    for path in argv:
        with open(path) as fh:
            bad += problems([d for d in yaml.safe_load_all(fh) if d])
    for line in bad:
        print(f"FAIL: {line}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: chart-no-literal-agent-keys.py RENDER.yaml...", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
