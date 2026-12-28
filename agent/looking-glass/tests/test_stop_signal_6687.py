"""A stop signal never hangs the looking-glass agent, and is no crash (#6687).

The handler began with a log line, and structlog's print logger holds a lock while
it writes one: a second signal inside that line made the main thread wait for
itself. The DHCP agent hung that way, and this agent had the same handler. It also
ended gobgpd itself, so the loop then found it dead: every stop was logged as
``lg_gobgpd_exited`` and ended with code 2.
"""

from __future__ import annotations

import signal
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from spatium_lg_agent import supervisor
from spatium_lg_agent.config import AgentConfig


class _Idle:
    def __init__(self, *_a: Any, **_kw: Any) -> None:
        self._stop = threading.Event()

    def run(self) -> None:
        self._stop.wait()

    def stop(self) -> None:
        self._stop.set()


class _Log:
    """Like structlog's print logger, it cannot be entered twice by one thread.
    A second SIGTERM lands while it writes about the first."""

    def __init__(self) -> None:
        self.events: list[str] = []
        self.writing = ""

    def info(self, event: str, **_kw: Any) -> None:
        assert not self.writing, f"{event} inside {self.writing}: structlog waits for itself"
        self.writing = event
        if event == "lg_agent_signal_received" and event not in self.events:
            self.events.append(event)
            signal.raise_signal(signal.SIGTERM)
        else:
            self.events.append(event)
        self.writing = ""

    warning = error = info


@pytest.fixture
def handlers() -> Iterator[None]:
    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    yield
    for s, h in saved.items():
        signal.signal(s, h)


def test_a_stop_ends_the_agent_and_gobgpd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, handlers: None
) -> None:
    monkeypatch.setenv("CONTROL_PLANE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("LG_AGENT_KEY", "k")
    monkeypatch.setenv("AGENT_STATE_DIR", str(tmp_path))
    gobgpd = subprocess.Popen(["sleep", "60"])  # noqa: S603, S607 - its stand-in
    running, log, asked = supervisor.gobgp.daemon_running, _Log(), []

    def daemon_running(proc: Any) -> bool:
        if not asked:  # the loop's first look: its handler is there by now
            asked.append(True)
            signal.raise_signal(signal.SIGTERM)
        return running(proc)

    monkeypatch.setattr(supervisor, "ensure_token", lambda cfg: ("id", "token"))
    monkeypatch.setattr(supervisor.gobgp, "start_daemon", lambda cfg: gobgpd)
    monkeypatch.setattr(supervisor.gobgp, "wait_until_ready", lambda cfg, proc: True)
    monkeypatch.setattr(supervisor.gobgp, "daemon_running", daemon_running)
    for name in ("HeartbeatClient", "RibPoller", "SyncLoop"):
        monkeypatch.setattr(supervisor, name, _Idle)
    monkeypatch.setattr(supervisor, "log", log)
    try:
        assert supervisor.run(AgentConfig.from_env()) == 0
        assert gobgpd.returncode == -signal.SIGTERM
    finally:
        gobgpd.kill()
        gobgpd.wait()
    assert log.events == ["lg_agent_signal_received", "lg_agent_exiting"]


def test_the_agents_share_one_text() -> None:
    here = Path(__file__).resolve()
    mine = (here.parents[1] / "spatium_lg_agent" / "stop_signal.py").read_text(encoding="utf-8")
    dhcp = here.parents[2] / "dhcp" / "spatium_dhcp_agent" / "stop_signal.py"
    assert dhcp.read_text(encoding="utf-8") == mine
