#!/usr/bin/env python3
"""An api pod keeps answering until its endpoint has left every node (#5763).

Every page load passes nginx's boot gate first: ``auth_request /_api_up`` asks
the api Service's ``/health/live``, and a refused or timed-out answer becomes
the 503 "starting" page. The web UI's own API calls take the same Service. An
api pod that is told to stop closes its listener at once (uvicorn on SIGTERM,
nginx on SIGQUIT), but the Service keeps sending it new connections until the
removal of its endpoint reaches every node's rules. On a three-node appliance
each api pod stop failed page loads for 2 to 7 s, and a rollout restart, an
upgrade, a drain or a new control-plane VIP stops all three.

So every rendered api Deployment must give each of its listeners a preStop
sleep, at every replica count:

  * the ``tls-proxy`` (the supervisors' TLS listener, which proxies to the api
    over the pod's loopback) sleeps at least ENDPOINT_S, so its endpoint has
    left every node before nginx stops taking connections;
  * the ``api`` sleeps longer than the ``tls-proxy``, so a request the proxy
    took before it stopped still reaches a listening api (the api then ends
    its long-polls and finishes what it holds within uvicorn's graceful
    shutdown, and nginx's graceful stop waits for those answers);
  * ``terminationGracePeriodSeconds`` counts the sleep, so it must hold the
    api's sleep, uvicorn's ``--timeout-graceful-shutdown`` (read from the api
    image's CMD in backend/Dockerfile) and HEADROOM_S for lifespan shutdown,
    which #2944 pins for the grace alone (backend/tests/test_api_graceful_shutdown.py).

A preStop is read as ``exec: [sleep, N]`` or the native ``sleep: {seconds: N}``;
any other hook is refused, because the gate cannot tell how long it waits.

``--require`` fails when no api Deployment was checked, so a render that is
meant to carry the api cannot pass by rendering none.

Usage: chart-api-drain.py [--require] <manifest.yaml|-> [<manifest.yaml|-> ...]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO / "backend" / "Dockerfile"
COMPONENT = "app.kubernetes.io/component"
# The longest a deleted pod's endpoint takes to leave every node's Service
# rules: the EndpointSlice update, then kube-proxy's next sync, which waits at
# least its minimum sync period (1 s) after the one before.
ENDPOINT_S = 5
HEADROOM_S = 5  # the same headroom test_api_graceful_shutdown.py keeps
GRACE_DEFAULT_S = 30  # Kubernetes' default terminationGracePeriodSeconds
SLEEP_BINARIES = {"sleep", "/bin/sleep", "/usr/bin/sleep"}


def uvicorn_graceful_s(dockerfile: Path = DOCKERFILE) -> int:
    """``--timeout-graceful-shutdown`` from the api image's runtime CMD."""
    text = dockerfile.read_text(encoding="utf-8")
    cmd = re.search(r"^CMD \[(.*uvicorn.*)\]$", text, re.M)
    flag = re.search(r'"--timeout-graceful-shutdown",\s*"(\d+)"', cmd.group(1)) if cmd else None
    if not flag:
        raise SystemExit(f"{dockerfile}: the api CMD passes no --timeout-graceful-shutdown")
    return int(flag.group(1))


def _name(doc: dict[str, Any]) -> str:
    return str((doc.get("metadata") or {}).get("name") or "<unnamed>")


def _component(doc: dict[str, Any]) -> str:
    return str(((doc.get("metadata") or {}).get("labels") or {}).get(COMPONENT) or "")


def prestop_seconds(container: dict[str, Any]) -> int | None | str:
    """The seconds a container's preStop sleeps; None with no preStop, or a
    string saying why the hook cannot be read."""
    hook = ((container.get("lifecycle") or {}).get("preStop")) or None
    if not hook:
        return None
    if isinstance(hook.get("sleep"), dict):
        raw = hook["sleep"].get("seconds")
        return int(raw) if isinstance(raw, int) or str(raw).isdigit() else f"sleep.seconds {raw!r}"
    command = (hook.get("exec") or {}).get("command")
    if (isinstance(command, list) and len(command) == 2 and command[0] in SLEEP_BINARIES
            and str(command[1]).isdigit()):
        return int(command[1])
    return f"a preStop that is not a plain sleep ({hook!r})"


def check_deployment(d: dict[str, Any], where: str, uvicorn_s: int) -> list[str]:
    """The problems with one api Deployment."""
    name = f"{where}: Deployment {_name(d)!r}"
    pod = ((d.get("spec") or {}).get("template") or {}).get("spec") or {}
    containers = {str(c.get("name")): c for c in pod.get("containers") or []}
    if "api" not in containers:
        return [f"{name}: no container named 'api'"]
    problems: list[str] = []
    api_s = prestop_seconds(containers["api"])
    if not isinstance(api_s, int):
        problems.append(
            f"{name}: the api container needs a preStop sleep of at least {ENDPOINT_S} s "
            f"({'it has none' if api_s is None else api_s}); without it the api refuses the "
            "connections the Service still sends it after the stop, and page loads get the "
            "503 starting page (#5763)"
        )
        return problems
    if "tls-proxy" in containers:
        tls_s = prestop_seconds(containers["tls-proxy"])
        if not isinstance(tls_s, int):
            problems.append(
                f"{name}: the tls-proxy container needs a preStop sleep of at least "
                f"{ENDPOINT_S} s ({'it has none' if tls_s is None else tls_s}); nginx closes "
                "its listener the moment it is told to stop (#5763)"
            )
        else:
            if tls_s < ENDPOINT_S:
                problems.append(
                    f"{name}: the tls-proxy sleeps {tls_s} s before it stops, less than the "
                    f"{ENDPOINT_S} s its endpoint takes to leave every node (#5763)"
                )
            if api_s <= tls_s:
                problems.append(
                    f"{name}: the api sleeps {api_s} s and the tls-proxy {tls_s} s; the api "
                    "must stop after the proxy in front of it, or a request the proxy has "
                    "taken finds no api listening (#5763)"
                )
    if api_s < ENDPOINT_S:
        problems.append(
            f"{name}: the api sleeps {api_s} s before it stops, less than the {ENDPOINT_S} s "
            "its endpoint takes to leave every node (#5763)"
        )
    grace = pod.get("terminationGracePeriodSeconds", GRACE_DEFAULT_S)
    grace = int(grace) if str(grace).isdigit() else GRACE_DEFAULT_S
    need = api_s + uvicorn_s + HEADROOM_S
    if grace < need:
        problems.append(
            f"{name}: terminationGracePeriodSeconds {grace} counts the api's {api_s} s preStop "
            f"sleep, so it leaves uvicorn {grace - api_s} s; it must hold the sleep, the "
            f"{uvicorn_s} s graceful shutdown and {HEADROOM_S} s for lifespan shutdown: at "
            f"least {need} (#5763, #2944)"
        )
    return problems


def check(docs: list[dict[str, Any]], where: str, uvicorn_s: int) -> tuple[list[str], int]:
    """The problems in one render, and how many api Deployments it checked."""
    problems: list[str] = []
    checked = 0
    for d in docs:
        if d.get("kind") == "Deployment" and _component(d) == "api":
            problems += check_deployment(d, where, uvicorn_s)
            checked += 1
    return problems, checked


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", help="rendered manifests, or - for stdin")
    parser.add_argument("--require", action="store_true")
    args = parser.parse_args(argv)

    uvicorn_s = uvicorn_graceful_s()
    problems: list[str] = []
    checked = 0
    for arg in args.files:
        text = sys.stdin.read() if arg == "-" else Path(arg).read_text(encoding="utf-8")
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        found, n = check(docs, arg, uvicorn_s)
        problems += found
        checked += n
    if args.require and not checked:
        problems.append("no api Deployment was checked")
    for problem in problems:
        print(f"FAIL {problem}", file=sys.stderr)
    if not problems:
        print(f"   api pods drain before they stop ({checked} checked)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
