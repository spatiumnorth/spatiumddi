"""SIGTERM and SIGINT, noted without a lock (#6687).

Python runs a signal handler in the main thread, between two steps of whatever
that thread is doing. A log line takes structlog's lock and ``Event.set()`` takes
the event's, and one thread cannot take either twice. So a handler that does one
of the two waits for itself, for ever, when the signal lands inside a log line of
the main thread, or when a second signal lands inside the handler of the first.
The entrypoint of the Kea container sends two, often less than a millisecond
apart, and the container then stayed until the kubelet killed it after its 60 s.

So the handler only leaves a note. The main loop finds it and does the work.
``SimpleQueue.put`` is made to be called from inside itself, so it is safe there.

agent/dhcp, agent/dns and agent/looking-glass have a copy each; keep them identical.
"""

from __future__ import annotations

import signal
from contextlib import suppress
from queue import Empty, SimpleQueue


class StopSignal:
    """Whether this process was told to stop."""

    def __init__(self) -> None:
        self._asked = False
        self._notes: SimpleQueue[None] = SimpleQueue()

    def install(self) -> None:
        """Take over SIGTERM and SIGINT. Call it from the main thread."""
        signal.signal(signal.SIGTERM, self._note)
        signal.signal(signal.SIGINT, self._note)

    def _note(self, _signum: int, _frame: object) -> None:
        # No log line, no Event and no stop() in here: nothing that takes a lock.
        self._asked = True
        self._notes.put(None)

    def is_set(self) -> bool:
        return self._asked

    def wait(self, seconds: float) -> bool:
        """Sleep ``seconds``, or until the signal comes. True once it has come."""
        if not self._asked:
            with suppress(Empty):
                self._notes.get(timeout=seconds)
        return self._asked
