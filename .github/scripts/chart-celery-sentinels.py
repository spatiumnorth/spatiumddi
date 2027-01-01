#!/usr/bin/env python3
"""Celery must know every Sentinel that the app's own Redis client knows (#7103).

Celery asks the Sentinels which Redis pod is the master. It takes several of
them as one whole URL each, joined with ``;``, and asks the next one when one
does not answer. Its two settings had the Service in front of the Sentinels
instead. A connection gets one of them there by chance, and there is no next
one: right after a node was lost, background jobs were not sent although the
master was there.

Checked in every container whose ``REDIS_URL`` lists Sentinels:
``CELERY_BROKER_URL`` and ``CELERY_RESULT_BACKEND`` name the same Sentinels.
Each part must be complete, with the password of ``REDIS_URL`` and with its
database, because kombu goes on with the next part as it is. And each name
ends with a dot: while the cluster's DNS does not answer, a name without one
takes twice as long, and a worker's time to stop has no room for that
(``DNS_LOOKUP_STALL_S`` in backend/app/celery_app.py).

Usage: chart-celery-sentinels.py <manifests.yaml>...
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

CELERY = {"CELERY_BROKER_URL": "1", "CELERY_RESULT_BACKEND": "2"}
WANTED = ("api", "worker", "beat")


def _parts(url: str) -> tuple[str, list[str], str]:
    """(password, Sentinels, database) of one ``sentinel://`` URL."""
    netloc, _, database = url.removeprefix("sentinel://").partition("/")
    password, _, hosts = netloc.rpartition("@")
    return password, hosts.split(","), database


def check(docs: list[dict]) -> list[str]:
    problems, seen = [], set()
    for doc in docs:
        if doc.get("kind") != "Deployment":
            continue
        name = doc["metadata"]["name"]
        for container in doc["spec"]["template"]["spec"]["containers"]:
            env = {e["name"]: e.get("value") or "" for e in container.get("env") or []}
            if not env.get("REDIS_URL", "").startswith("sentinel://"):
                continue
            password, sentinels, _ = _parts(env["REDIS_URL"])
            seen.add(name.rsplit("-", 1)[-1])
            for key, database in CELERY.items():
                want = ";".join(
                    f"sentinel://{password and password + '@'}{at.replace(':', '.:')}/{database}"
                    for at in sentinels
                )
                if env.get(key) != want:
                    problems.append(
                        f"{name}: {key} is {env.get(key)!r}, and not one whole URL for "
                        f"each Sentinel of REDIS_URL, its name with a dot at the end: "
                        f"{want!r} (#7103)"
                    )
    if missing := [name for name in WANTED if name not in seen]:
        problems.append(f"no REDIS_URL with Sentinels found in: {', '.join(missing)}")
    return problems


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    docs = [
        doc
        for path in argv
        for doc in yaml.safe_load_all(Path(path).read_text())
        if isinstance(doc, dict)
    ]
    problems = check(docs)
    for problem in problems:
        print(f"FAIL {problem}", file=sys.stderr)
    if not problems:
        print("   ok: Celery has each Sentinel that REDIS_URL has")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
