#!/usr/bin/env python3
"""Refuse an api whose several-node pods keep the one-node pod off their node (#5582).

Required pod anti-affinity is symmetric: the term a RUNNING pod carries keeps
every pod it selects off that pod's node, whatever the incoming pod's own spec
says. On the appliance a demote to one node replaces the several-node api pod
that is left with the one-node render's pod, on the one node there is. While
the old pod's term selected the new pod, the old pod had to stop before its
successor could even be scheduled, and the API was away until that one had
started.

So the term of the several-node render has to select that render's own pods,
which still keep to one per node, and not the one-node render's pod. And the
one-node pod may carry no required term of its own: an older chart that is
rolled back to stops its one pod first when it finds one (#3780).

Reads two ``helm template`` streams rendered from the same values, at one
replica and at several. A component missing from either render is a failure,
because a guard that cannot find its subject must not read as a pass. Exit 0
when every named component holds; exit 1 with one line per failure.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

import yaml

_COMPONENT = "app.kubernetes.io/component"


def pod_template(path: str, component: str) -> dict[str, Any] | None:
    """The pod template of ``component``'s Deployment in a render."""
    with open(path, encoding="utf-8") as fh:
        docs = list(yaml.safe_load_all(fh))
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
            continue
        labels = (doc.get("metadata") or {}).get("labels") or {}
        if labels.get(_COMPONENT) == component:
            return (doc.get("spec") or {}).get("template") or {}
    return None


def required_terms(template: dict[str, Any]) -> list[dict[str, Any]]:
    affinity = (template.get("spec") or {}).get("affinity") or {}
    anti = affinity.get("podAntiAffinity") or {}
    return list(anti.get("requiredDuringSchedulingIgnoredDuringExecution") or [])


def selects(term: dict[str, Any], template: dict[str, Any]) -> bool:
    """Whether an anti-affinity term selects the pods of ``template``. Only a
    plain ``matchLabels`` is read: the chart writes nothing else, and a
    selector this cannot read must not pass as a harmless one."""
    selector = term.get("labelSelector") or {}
    wanted = selector.get("matchLabels")
    if not wanted or set(selector) != {"matchLabels"}:
        return True
    labels = (template.get("metadata") or {}).get("labels") or {}
    return all(labels.get(key) == value for key, value in wanted.items())


def check(one: str, several: str, component: str) -> list[str]:
    old, new = pod_template(several, component), pod_template(one, component)
    if old is None or new is None:
        missing = [path for path, found in ((one, new), (several, old)) if found is None]
        return [f"no Deployment with component {component!r} in {', '.join(missing)}"]
    failures: list[str] = []
    terms = required_terms(old)
    if not any(selects(term, old) for term in terms):
        failures.append(
            f"component {component!r}: the several-node render has no required "
            "anti-affinity term that selects its own pods, so two of them can "
            "share a node"
        )
    if any(selects(term, new) for term in terms):
        failures.append(
            f"component {component!r}: the several-node pod's anti-affinity term "
            "selects the one-node render's pod, so after a demote the old pod has "
            "to stop before the new one can be scheduled"
        )
    if required_terms(new):
        failures.append(
            f"component {component!r}: the one-node pod carries a required "
            "anti-affinity term, so a rollback to an older chart stops it before "
            "the older pod is ready"
        )
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--component", action="append", required=True, metavar="COMPONENT")
    parser.add_argument("one", help="the render at one replica")
    parser.add_argument("several", help="the same values at several replicas")
    args = parser.parse_args(argv)
    failures = [
        line for component in args.component for line in check(args.one, args.several, component)
    ]
    for line in failures:
        print(f"demote-placement: {line}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
