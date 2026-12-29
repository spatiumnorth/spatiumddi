"""#6516: Redis' first copy gets its node back when a later one took it.

Redis runs one copy per control-plane node, each on a volume of its own, and a
node takes one copy. The StatefulSet starts them in order: while the first is
not Ready it makes and removes no other.

A control plane that asks for two copies and has one node (the backup of a
larger one was restored onto it) keeps the second copy Pending. When that node
reboots, the first copy is made anew, and the scheduler may place the second one
before it. From then on the first waits for the node that holds its volume, the
second follows a master that is not there, and Redis stays down, and the worker
with it. Asking for a single copy does not end it: the StatefulSet still waits
for the first one before it removes the second.

So the later copy is deleted: the pod, never a volume. It is not made again
before the first one is Ready.

#6719: and a later copy gets a free node when another one took its own.

After a Replace the replaced member's copy is made anew. It has no volume yet, so
any node without a copy will do, and a live member that restarts is one for a few
seconds: its own copy has ended, and is not made again before the new one is Ready.
From then on the volumes of both are on that node, and it runs one of them. The
other one waited for good, with the replacement there and nothing on it.

So the claim of the copy that waits is deleted, the StatefulSet makes it another one,
and it starts on the free node. Redis is the cache and the job queue here, and a copy
fetches all of it from the master when it starts, so nothing is lost with an old one
that does not run.

* Only while a node is free for it. Before that it would go on waiting, and have
  lost its volume for nothing.
* Only while one of the copies that run is the master, for most of their Sentinels.
  The copy that waits may have been it until its node restarted. As long as they have
  chosen no other one it is to be the master, and on a new volume it would only wait
  for another one (#6861). That can take minutes: Sentinels that try at the same time
  try again later, and one leaves out a copy that has been without a master for much
  longer than the Sentinel has been running.
* Only while the copies before it are Ready. Else the StatefulSet would not make it
  again. So one at a time, and never the first copy, which the step above looks after.

#6907: with a password on Redis its Sentinels want it too. The copy's own pod names the
Secret that has it, and the control plane's chart lets the supervisor read that one. When
it can not, or a Sentinel refuses it, nobody has said that there is no master, so the log
says just that.

It runs from the main loop, not from a heartbeat's answer, because the control
plane may not answer without Redis.
"""

from __future__ import annotations

import base64
import json
import socket
from datetime import UTC, datetime
from typing import Any, NamedTuple
from urllib.parse import quote

from . import appliance_state, k8s_api

_NAMESPACE = "/api/v1/namespaces/spatium"
_CLAIMS = f"{_NAMESPACE}/persistentvolumeclaims"
_PODS = f"{_NAMESPACE}/pods?labelSelector=" + quote(
    "app.kubernetes.io/instance=spatium-control,app.kubernetes.io/component=redis"
)

# How long a copy must have waited for a node. One that starts normally is placed
# within seconds. A free node must have been Ready for as long, because one that joins
# or restarts comes and goes.
WAITS_S = 60
# How long the copies that run may have no master before the log says that a person has
# to look. Their Sentinels try again every 40 s (failover-timeout, twice), and every two
# minutes with the charts before 1.1.2.
NO_MASTER_S = 600
SENTINEL_PORT = 26379
ASKS_S = 3

# What the last pass logged when it could not go on, so that it is logged once.
_failure_logged = ""


def _condition(obj: dict, kind: str) -> dict:
    for cond in (obj.get("status") or {}).get("conditions") or []:
        if cond.get("type") == kind:
            return cond
    return {}


def _age_s(stamp: Any, now: datetime) -> float:
    """Seconds since a Kubernetes timestamp, 0 for one that cannot be read."""
    try:
        return (now - datetime.fromisoformat(str(stamp))).total_seconds()
    except (TypeError, ValueError):
        return 0.0


def _has_been(obj: dict, kind: str, status: str, now: datetime, for_s: float = WAITS_S) -> bool:
    """Whether the condition has had that status for as long."""
    cond = _condition(obj, kind)
    return cond.get("status") == status and _age_s(cond.get("lastTransitionTime"), now) >= for_s


def _going(obj: dict) -> bool:
    return bool((obj.get("metadata") or {}).get("deletionTimestamp"))


def _ordinal(pod: dict) -> int:
    tail = str(pod["metadata"]["name"]).rpartition("-")[2]
    return int(tail) if tail.isdigit() else -1


def _claim_of(pod: dict) -> str:
    for volume in (pod.get("spec") or {}).get("volumes") or []:
        claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
        if claim:
            return str(claim)
    return ""


def _read_claim(claim: str) -> tuple[dict, set[str]]:
    """The claim, and the nodes that hold its volume; none while it has no volume."""
    status, body = k8s_api._request("GET", f"{_CLAIMS}/{quote(claim)}")
    if status == 404:
        return {}, set()
    if status != 200:
        raise RuntimeError(f"claim {claim}: kubeapi status {status}")
    found = json.loads(body)
    hostnames, _, error = k8s_api._pvc_pinned_hostnames(found)
    if error:
        raise RuntimeError(f"claim {claim}: {error}")
    return found, hostnames


def _in_order(pods: list[dict]) -> list[dict]:
    return sorted((pod for pod in pods if _ordinal(pod) >= 0), key=_ordinal)


def _hostname(node: dict) -> str | None:
    return (node["metadata"].get("labels") or {}).get("kubernetes.io/hostname")


def copy_in_the_way(pods: list[dict], now: datetime) -> tuple[dict, dict, str] | None:
    """``(the later copy, the first one, the node)`` when the first copy has
    waited for ``WAITS_S`` and a later one sits on the Ready node that holds the
    first one's volume, else ``None``."""
    copies = _in_order(pods)
    if not copies:
        return None
    first, *later = copies
    claim = _claim_of(first)
    if not claim or _going(first) or not _has_been(first, "PodScheduled", "False", now):
        return None
    placed = {
        pod["spec"]["nodeName"]: pod
        for pod in later
        if pod["spec"].get("nodeName") and not _going(pod)
    }
    hostnames = _read_claim(claim)[1] if placed else set()
    if not hostnames:
        return None
    for node in k8s_api._get_items("/api/v1/nodes"):
        name = node["metadata"]["name"]
        ready = _condition(node, "Ready").get("status") == "True"
        if ready and _hostname(node) in hostnames and name in placed:
            return placed[name], first, name
    return None


class _Moves(NamedTuple):
    """A later copy that gets another node."""

    copy: dict
    claim: dict
    node: str | None  # the one that holds its volume
    running: str | None  # the copy that runs there
    free: list[str]
    others: list[dict]  # every copy that runs


def _takes_a_copy(node: dict, copy: dict, now: datetime) -> bool:
    """Whether the scheduler would place the copy on a node that has none."""
    taints = (node.get("spec") or {}).get("taints") or []
    wanted = copy["spec"].get("nodeSelector") or {}
    return (
        _has_been(node, "Ready", "True", now)
        and not _going(node)
        # Cordoned, drained, out of memory or disk: each is a taint too.
        and not any(taint.get("effect") in ("NoSchedule", "NoExecute") for taint in taints)
        and wanted.items() <= (node["metadata"].get("labels") or {}).items()
    )


def copy_without_a_node(pods: list[dict], now: datetime) -> _Moves | None:
    """The later copy whose node runs another one, while a node is free for it. None as
    well while a copy before it is not Ready, or has not been for long."""
    copies = _in_order(pods)
    ready = [not _going(pod) and _has_been(pod, "Ready", "True", now) for pod in copies]
    if False not in ready[1:] or not ready[0]:
        return None
    copy = copies[ready.index(False)]
    name = _claim_of(copy)
    if not name or _going(copy) or not _has_been(copy, "PodScheduled", "False", now):
        return None
    claim, hostnames = _read_claim(name)
    nodes = k8s_api._get_items("/api/v1/nodes")
    node = next((n["metadata"]["name"] for n in nodes if _hostname(n) in hostnames), None)
    others = [pod for pod, runs in zip(copies, ready, strict=True) if runs]
    running = next(
        (pod["metadata"]["name"] for pod in others if pod["spec"].get("nodeName") == node), None
    )
    taken = {other["spec"].get("nodeName") for other in copies}
    free = sorted(
        n["metadata"]["name"]
        for n in nodes
        if n["metadata"]["name"] not in taken and _takes_a_copy(n, copy, now)
    )
    # Without its claim it can start nowhere.
    if (running and free) or not claim or _going(claim):
        return _Moves(copy, claim, node, running, free, others)
    return None


def _password(pod: dict) -> tuple[bytes, str]:
    """The password that this copy started with, and what is wrong when its Sentinel refuses
    us all the same. Empty when the pod names no Secret, or that can not be read."""
    refs = [
        (env.get("valueFrom") or {}).get("secretKeyRef")
        for container in (pod.get("spec") or {}).get("initContainers") or []
        for env in container.get("env") or []
        if env.get("name") == "REDIS_PASSWORD"
    ]
    if not refs or not refs[0]:
        return b"", "the pod names no Secret"
    name, key = refs[0]["name"], refs[0]["key"]
    status, body = k8s_api._request("GET", f"{_NAMESPACE}/secrets/{quote(name)}")
    if status == 403:
        return b"", f"the supervisor may not read the Secret {name}"
    if status == 404:
        return b"", f"there is no Secret {name}"
    if status != 200:
        # Never the answer itself: it may have the password in it.
        raise RuntimeError(f"Secret {name}: kubeapi status {status}")
    password = base64.b64decode((json.loads(body).get("data") or {}).get(key) or "")
    if not password:
        return b"", f"the Secret {name} has no {key}"
    return password, f"the Secret {name} has another password"


def _sentinel_says(pod: dict) -> str:
    """The copy that the Sentinel beside this one names as the master, or why it names none.
    One that refuses to say so answers with an error, which starts with a "-"."""
    password, wrong = _password(pod)
    question = b"SENTINEL GET-MASTER-ADDR-BY-NAME mymaster\r\n"
    if password:
        question = b"*2\r\n$4\r\nAUTH\r\n$%d\r\n%b\r\n%b" % (len(password), password, question)
    address = (pod["status"].get("podIP"), SENTINEL_PORT)
    try:
        with socket.create_connection(address, timeout=ASKS_S) as sentinel:
            sentinel.sendall(question)
            with sentinel.makefile(encoding="utf-8", errors="replace") as answer:
                if password:
                    # Whatever it says to that: one that has no password (before #2873)
                    # answers with an error, and then the question all the same.
                    answer.readline()
                kind = answer.readline().strip()
                if kind.startswith("-NOAUTH"):
                    return f"{kind} ({wrong})"
                if kind != "*2":
                    return kind or "no answer"
                answer.readline()  # how long the name is
                return answer.readline().strip().partition(".")[0]
    except OSError as exc:
        return str(exc)[:200]


def _without_a_master(copies: list[dict]) -> dict[str, str]:
    """What the Sentinel of each of the copies says, unless most of them name the same one
    of these copies as the master."""
    said = {pod["metadata"]["name"]: _sentinel_says(pod) for pod in copies}
    votes = list(said.values())
    return {} if any(votes.count(name) * 2 > len(votes) for name in said) else said


def _waits_for_a_master(log: Any, moves: _Moves, said: dict[str, str], now: datetime) -> str:
    """What it waits for. Logged when it starts and when it has lasted for long, and while a
    Sentinel refuses to say who the master is, once for each new answer."""
    refused = any(answer.startswith("-") for answer in said.values())
    long = _has_been(moves.copy, "PodScheduled", "False", now, NO_MASTER_S) and all(
        _has_been(pod, "Ready", "True", now, NO_MASTER_S) for pod in moves.others
    )
    event, reason = (
        "supervisor.redis.no_master_yet",
        "this copy may be the master, so it keeps its volume until the others have chosen one",
    )
    if long:
        event, reason = (
            "supervisor.redis.no_master_chosen",
            "the other copies have chosen no master in 10 minutes: see docs/TROUBLESHOOTING.md",
        )
    if refused:
        event, reason = (
            "supervisor.redis.sentinels_refuse",
            "the master is not known, so this copy keeps its volume: see docs/TROUBLESHOOTING.md",
        )
    waits_for = f"{event} {said}" if refused else event
    if waits_for != _failure_logged:
        write = log.error if long or refused else log.warning
        write(event, copy=moves.copy["metadata"]["name"], sentinels=said, reason=reason)
    return waits_for


def _move(log: Any, moves: _Moves, now: datetime) -> str:
    """Delete the claim, once one of the copies that run is the master. What it waits for,
    "" when it is done."""
    if not moves.claim or _going(moves.claim):
        # The StatefulSet makes a missing claim by itself. When it did not, it does so
        # with the next pod.
        meta, path = moves.copy["metadata"], f"{_NAMESPACE}/pods"
    else:
        said = _without_a_master(moves.others)
        if said:
            return _waits_for_a_master(log, moves, said, now)
        meta, path = moves.claim["metadata"], _CLAIMS
    k8s_api._delete_exact(f"{path}/{quote(meta['name'])}", meta)
    log.warning(
        "supervisor.redis.waiting_copy_gets_a_free_node",
        copy=moves.copy["metadata"]["name"],
        removed=meta["name"],
        node=moves.node,
        running=moves.running,
        free=moves.free,
        reason="a node runs one copy, and this one's volume was on a node with another",
    )
    return ""


def give_waiting_copies_a_node(log: Any, now: datetime | None = None) -> None:
    """One pass of the main loop, on every control-plane member: each delete names
    what was read, so a second one finds nothing to do."""
    global _failure_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not appliance_state.is_control_plane_member()
    ):
        return
    now = now or datetime.now(UTC)
    waits_for = ""
    try:
        pods = k8s_api._get_items(_PODS)
        found = copy_in_the_way(pods, now)
        moves = copy_without_a_node(pods, now)
        if found:
            later, first, node = found
            meta = later["metadata"]
            k8s_api._delete_exact(f"{_NAMESPACE}/pods/{quote(meta['name'])}", meta)
            log.warning(
                "supervisor.redis.first_copy_gets_its_node",
                removed=meta["name"],
                waiting=first["metadata"]["name"],
                node=node,
                reason="Redis starts its copies in order, and this node holds the first one's data",
            )
        if moves:
            waits_for = _move(log, moves, now)
    except (RuntimeError, OSError) as exc:
        failure = str(exc)[:200]
        if failure != _failure_logged:
            log.warning("supervisor.redis.copy_order_check_failed", error=failure)
        _failure_logged = failure
        return
    _failure_logged = waits_for
