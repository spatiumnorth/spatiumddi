"""One agent at a time on a node (#6563).

The control plane takes the pod of a node that is gone out of the cluster's list,
so that a change reaches the live nodes. The node may only be cut off and still
run that pod. When it is back, its kubelet stops the old pod and starts the new
one at the same moment, because nothing tells it that the second replaces the
first. Two agents then work in one state directory, and two servers answer on one
port or write one lease file.

So an agent locks its state directory for as long as it lives, and one that finds
it locked waits. The lock is the kernel's, on the directory itself: it goes with
the last process that holds it, and no file is left that a crash could leave
behind.

It never keeps an agent away. A free directory costs no time, after ``WAIT_S`` the
agent starts all the same, and so it does at once where the directory cannot be
locked (it is missing or not readable, or its file system has no locks).

agent/dns and agent/dhcp have a copy each; keep them identical.
"""

from __future__ import annotations

import fcntl
import os
import sys
import time

import structlog

from .log import configure_logging

log = structlog.get_logger(__name__)

#: More than the 60 s in which the kubelet stops an agent's pod.
WAIT_S = 90.0
_POLL_S = 0.5

#: The directories this process holds: a second call must not wait for the first.
_held: dict[str, int] = {}


def lock(fd: int) -> bool:
    """Lock the open directory ``fd``. True when an older agent held it."""
    start, waited = time.monotonic(), False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            seconds = round(time.monotonic() - start, 1)
            if seconds >= WAIT_S:
                log.warning(
                    "agent_before_this_one_still_runs",
                    waited_s=seconds,
                    detail="it holds the state directory; this one starts all the same",
                )
                return True
            if not waited:
                log.warning(
                    "waiting_for_the_agent_before_this_one",
                    detail="it still runs on this node and holds the state directory",
                    limit_s=WAIT_S,
                )
            waited = True
            time.sleep(_POLL_S)
        except OSError as exc:
            log.warning("state_dir_not_locked", error=str(exc))
            return waited
        else:
            if waited:
                log.info(
                    "agent_before_this_one_has_ended",
                    waited_s=round(time.monotonic() - start, 1),
                )
            return waited


def hold(state_dir: str | os.PathLike[str]) -> bool:
    """Lock ``state_dir`` until this process ends. True when it had to wait."""
    path = os.fspath(state_dir)
    if path in _held:
        return False
    try:
        _held[path] = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        log.warning("state_dir_not_locked", error=str(exc))
        return False
    return lock(_held[path])


def main() -> int:
    """``python3 -m <agent>.one_at_a_time <fd>``: for an entrypoint that starts more
    than the agent. The shell opened the directory, so the lock is held until the
    last process that inherited ``<fd>`` has ended."""
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    lock(int(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
