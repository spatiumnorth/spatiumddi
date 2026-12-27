"""A stop signal never hangs the DNS agent (#6687).

The handler began with a log line. structlog's print logger holds a lock while it
writes one, so a signal that lands inside a log line of the main thread, or a
second one inside the handler of the first, made the main thread wait for itself.
The DHCP agent hung that way (its container's entrypoint sends two signals), and
this agent had the same handler.
"""

from __future__ import annotations

import signal
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent import supervisor
from tests.test_supervisor_deferred_start import (  # type: ignore[import-not-found]
    _LogSpy,
    supervised,  # noqa: F401
)


class _OneWriter(_LogSpy):
    """Like structlog's print logger, it cannot be entered twice by one thread.
    A SIGTERM lands while it writes ``interrupted``."""

    def __init__(self, interrupted: str) -> None:
        super().__init__()
        self.interrupted = interrupted
        self.writing = ""

    def __getattr__(self, name: str):
        write = super().__getattr__(name)

        def _log(event: str, **kw: Any) -> None:
            assert not self.writing, f"{event} inside {self.writing}: structlog waits for itself"
            self.writing = event
            if event == self.interrupted:
                self.interrupted = ""
                signal.raise_signal(signal.SIGTERM)
            write(event, **kw)
            self.writing = ""

        return _log


@pytest.mark.parametrize(
    "interrupted",
    [
        "dns_daemon_start_deferred_waiting",  # the only signal, in a line of the loop's own
        "dns_agent_signal_received",  # the second one, in the line about the first
    ],
)
def test_the_agent_ends_wherever_the_signals_land(
    supervised, monkeypatch: pytest.MonkeyPatch, interrupted: str  # noqa: F811
) -> None:
    log = _OneWriter(interrupted)
    monkeypatch.setattr(supervisor, "log", log)
    script = {} if interrupted == "dns_daemon_start_deferred_waiting" else {2: supervised.sigterm}

    assert supervised.run(script) == 0

    assert log.interrupted == "", "the signal was never sent"
    assert log.events[-2:] == ["dns_agent_signal_received", "dns_agent_exiting"]


def test_the_agents_share_one_text() -> None:
    here = Path(__file__).resolve()
    mine = (here.parents[1] / "spatium_dns_agent" / "stop_signal.py").read_text(encoding="utf-8")
    dhcp = here.parents[2] / "dhcp" / "spatium_dhcp_agent" / "stop_signal.py"
    assert dhcp.read_text(encoding="utf-8") == mine
