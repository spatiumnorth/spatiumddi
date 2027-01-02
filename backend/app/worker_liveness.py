"""Celery worker liveness probe that rides out a broker failover (#2815).

Run by the kubelet as ``python -m app.worker_liveness`` in place of
``celery inspect ping``. The ping is a round trip through the broker, so a
Redis master that is gone for two minutes (a split Sentinel vote: ~128 s with
no master, #2815) failed it five times in a row and the kubelet restarted a
worker that was perfectly healthy — the one driving a rolling upgrade, which
died with it. A probe that kills the process coordinating the recovery turns
a two-minute broker blip into a ten-minute one.

So a failed ping is classified first. When this probe cannot reach the broker
either, the failure is the broker's, not the worker's, and it is reported as
alive for up to ``--grace`` seconds (default 300) counted from the first
failed probe since the last successful ping. After that every failure counts
again, and the kubelet's ``failureThreshold`` applies on top. A worker that
does not answer while the broker is reachable is failed immediately, exactly
as before: the grace never covers a wedged worker on a healthy broker.

A busy node is not a hung worker (#6263). The probe starts an interpreter and
imports the app, which is over a CPU-second, so a container that is short of
CPU takes many seconds to run it, and its worker as long to answer. The
manifests therefore give it 60 s and run it every 60 s, ``exec``'d so that the
kubelet's kill of an overrun reaches this process and not only a shell in
front of it. The probe also ends by itself first: ``DEADLINE_S`` after the
process started it answers with what it has learned by then, so that a connect
that hangs is still classified as the broker's and covered by the grace.

With the manifests' values (60 s period, 3 failures):

* a hung worker on a healthy broker fails each probe after about
  ``PING_TIMEOUT_S`` and is restarted 2.5 to 3.5 minutes after it hung
  (before #6263: 2 to 2.5). A worker that does not act on SIGTERM is killed
  after the pod's ``terminationGracePeriodSeconds`` (90 s) on top of that,
  and one that is only finishing a task gets those 90 s for it;
* a broker outage is not counted for 300 s, then three failures are needed,
  so a worker is restarted no sooner than 7 minutes into an outage and at
  most about 9 minutes after its last good ping.

A pool whose children are all stuck is not noticed: the ping is answered by
the worker's main process. It never was.

The first-failure time lives in a file in the container's own writable layer,
so a restarted container starts with no grace consumed and none carried over.
It is deliberately cleared only by a successful ping: clearing it whenever the
broker answers would let a flapping broker restart the grace forever.
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import traceback
from pathlib import Path

DEFAULT_GRACE_S = 300.0
DEFAULT_STATE_PATH = "/tmp/spatium-worker-liveness"  # noqa: S108 — container-private
# How long the worker gets to answer the ping. The ping returns with the reply,
# so only a worker that does not answer costs the whole wait. 5 s was too short
# for a worker on a busy node (#6263).
PING_TIMEOUT_S = 20.0
# The probe's own limit, counted from the start of its process. Below the
# manifests' ``timeoutSeconds`` (60), with room for the runtime to start the
# exec, so the probe answers instead of being killed.
DEADLINE_S = 50.0


def decide(
    *,
    now: float,
    first_failure: float | None,
    ping_ok: bool,
    broker_reachable: bool,
    grace_s: float,
) -> tuple[bool, float | None]:
    """(alive, first_failure to store) for one probe.

    ``first_failure`` is when the current run of failed probes began, or None
    after a success."""
    if ping_ok:
        return True, None
    started = now if first_failure is None else first_failure
    if not broker_reachable and now - started < grace_s:
        return True, started
    return False, started


def _read_state(path: Path) -> float | None:
    try:
        return float(path.read_text().strip())
    except (OSError, ValueError):
        return None


def _write_state(path: Path, first_failure: float | None) -> None:
    try:
        if first_failure is None:
            path.unlink(missing_ok=True)
            return
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(f"{first_failure}\n")
        tmp.replace(path)
    except OSError as exc:
        # Without the state the grace restarts on every probe; say so, but a
        # probe must still answer.
        print(f"worker-liveness: cannot record state at {path}: {exc}", file=sys.stderr)


def _probe(node_name: str, stage: list[str]) -> tuple[bool, bool]:
    """(ping_ok, broker_reachable) for this worker. ``stage`` is told how far
    the probe got, for ``_probe_within`` to read if it has to give up."""
    from app.celery_app import celery_app  # noqa: PLC0415 — the probe's one heavy import

    stage.append("connect")
    try:
        with celery_app.connection_for_write() as conn:
            # One attempt, no retry loop: the question is whether the broker
            # answers now. A Sentinel with no master raises MasterNotFoundError.
            conn.ensure_connection(max_retries=1, interval_start=0, interval_step=0, timeout=5)
    except Exception as exc:  # noqa: BLE001 — any failure to connect is "unreachable"
        print(f"worker-liveness: broker unreachable: {exc}", file=sys.stderr)
        return False, False
    stage.append("ping")
    try:
        replies = celery_app.control.ping(destination=[node_name], timeout=PING_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 — the broker went away mid-probe
        print(f"worker-liveness: ping failed: {exc}", file=sys.stderr)
        return False, False
    for reply in replies or []:
        if node_name in reply:
            return True, True
    print(f"worker-liveness: {node_name} did not answer the ping", file=sys.stderr)
    return False, True


def _process_age() -> float:
    """Seconds since this process was started: interpreter startup and the
    package import count against the deadline too, and on a starved container
    they are most of it."""
    try:
        # Field 22 of /proc/self/stat is the start time in clock ticks since
        # boot; the command name before it may hold spaces, so split after it.
        started = int(Path("/proc/self/stat").read_text().rpartition(")")[2].split()[19])
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        return max(0.0, uptime - started / os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, IndexError):
        return 0.0


def _probe_within(node_name: str, budget_s: float) -> tuple[bool, bool]:
    """``_probe``, given up after ``budget_s``.

    In a thread, because what can hang (name resolution above all) is not
    bounded by any socket timeout and cannot be interrupted. Giving up while
    connecting means the broker does not answer; anywhere else it is a failure
    that nothing excuses."""
    stage: list[str] = []
    result: list[tuple[bool, bool]] = []

    def run() -> None:
        try:
            result.append(_probe(node_name, stage))
        except Exception:  # noqa: BLE001 — a broken probe fails, and says why
            traceback.print_exc()
            result.append((False, True))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(max(0.0, budget_s))
    if result:
        return result[0]
    where = stage[-1] if stage else "import"
    print(f"worker-liveness: no answer within the deadline ({where})", file=sys.stderr)
    return False, where != "connect"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--grace", type=float, default=DEFAULT_GRACE_S)
    parser.add_argument("--state", default=DEFAULT_STATE_PATH)
    parser.add_argument(
        "--node",
        default=f"celery@{os.environ.get('HOSTNAME') or socket.gethostname()}",
    )
    args = parser.parse_args(argv)
    state = Path(args.state)

    ping_ok, broker_reachable = _probe_within(args.node, DEADLINE_S - _process_age())
    now = time.time()
    alive, first_failure = decide(
        now=now,
        first_failure=_read_state(state),
        ping_ok=ping_ok,
        broker_reachable=broker_reachable,
        grace_s=args.grace,
    )
    _write_state(state, first_failure)
    if alive and not ping_ok and first_failure is not None:
        print(
            f"worker-liveness: broker down {now - first_failure:.0f}s of "
            f"{args.grace:.0f}s grace; not counting it against the worker",
            file=sys.stderr,
        )
    return 0 if alive else 1


if __name__ == "__main__":
    sys.exit(main())
