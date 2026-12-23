#!/usr/bin/env python3
"""An api process with a liveness probe must carry a startup probe (#6289).

The api (and the slot-image mirror, the same program) imports the whole
application and runs its startup before it binds the port. On a node short of
CPU that took 132-144 s, past the 100-130 s the liveness probe allows, so the
kubelet killed it at about the moment it was ready, for as long as the load
lasted. Kubernetes runs no liveness probe until a startup probe has passed
once, so the startup probe's budget is what a start gets.

Checks every Deployment container named ``api`` or ``slot-image-mirror`` whose
liveness probe asks ``/health/live``. ``--require`` additionally fails when
none was found, so a render cannot silently stop exercising the templates.

Usage: chart-api-startup-probe.py [--require] <manifest.yaml> [...]
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

import yaml

_NAMES = {"api", "slot-image-mirror"}
_MIN_BUDGET_SECONDS = 10 * 60


def check(docs: list[Any]) -> tuple[list[str], int]:
    problems: list[str] = []
    seen = 0
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
            continue
        pod = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
        for c in pod.get("containers") or []:
            live = ((c.get("livenessProbe") or {}).get("httpGet") or {}).get("path")
            if c.get("name") not in _NAMES or live != "/health/live":
                continue
            seen += 1
            where = f"Deployment/{doc['metadata'].get('name', '?')} container {c['name']}"
            probe = c.get("startupProbe")
            if not probe:
                problems.append(f"{where}: liveness probe with no startup probe (#6289)")
                continue
            if (probe.get("httpGet") or {}).get("path") != "/health/live":
                problems.append(f"{where}: startup probe does not ask /health/live (#6289)")
            # Kubernetes' own defaults when a field is absent.
            budget = int(probe.get("initialDelaySeconds", 0)) + int(
                probe.get("periodSeconds", 10)
            ) * int(probe.get("failureThreshold", 3))
            if budget < _MIN_BUDGET_SECONDS:
                problems.append(
                    f"{where}: startup probe allows {budget} s, "
                    f"below {_MIN_BUDGET_SECONDS} s (#6289)"
                )
    return problems, seen


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require", action="store_true")
    parser.add_argument("manifests", nargs="+")
    args = parser.parse_args()
    problems: list[str] = []
    seen = 0
    for path in args.manifests:
        with open(path, encoding="utf-8") as stream:
            found, n = check(list(yaml.safe_load_all(stream)))
        problems.extend(f"{path}: {line}" for line in found)
        seen += n
    if args.require and not seen:
        problems.append("no api container with a /health/live liveness probe was rendered")
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        return 1
    print(f"{seen} api container(s) with a startup probe")
    return 0


if __name__ == "__main__":
    sys.exit(main())
