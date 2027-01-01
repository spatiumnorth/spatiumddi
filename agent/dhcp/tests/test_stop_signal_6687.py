"""A stop signal never hangs the agent (#6687).

The Kea container's entrypoint sends the agent SIGTERM twice, often less than a
millisecond apart. The handler began with a log line, and structlog's print
logger holds a lock while it writes one. The second signal came inside that write,
its handler wanted the same lock, and the main thread waited for itself until the
kubelet killed the container after 60 s. The node gave no lease in that time.

The first tests put the signal exactly there, in a child that runs the agent's own
``run()`` and logging: no timing is involved, the old handler hung every time.
"""

from __future__ import annotations

import dataclasses
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from spatium_dhcp_agent import supervisor
from spatium_dhcp_agent.config import AgentConfig
from spatium_dhcp_agent.stop_signal import StopSignal

AGENT = Path(__file__).resolve().parents[1]

#: The agent without a control plane. ``FIRST`` says where its first SIGTERM
#: comes, and a second one comes while it writes that it has received a signal.
CHILD = """
import os, signal, sys

class Interrupted:
    def __init__(self, out, *lines):
        self.out, self.lines = out, list(lines)

    def write(self, text):
        for line in [x for x in self.lines if x in text]:
            self.lines.remove(line)
            signal.raise_signal(signal.SIGTERM)
        return self.out.write(text)

    def flush(self):
        self.out.flush()

in_a_line = os.environ["FIRST"] == "in a log line"
sys.stdout = Interrupted(sys.stdout, "dhcp_agent_signal_received", *["dhcp_oom_poll_failed"] * in_a_line)

from spatium_dhcp_agent import log, supervisor
from spatium_dhcp_agent.config import AgentConfig

def poll(self):
    if in_a_line:
        raise RuntimeError("the main thread logs this")
    signal.raise_signal(signal.SIGTERM)

log.configure_logging("INFO")
supervisor.ensure_token = lambda cfg: ("id", "token")
supervisor.lease_sync.start = lambda *a, **k: None
supervisor.OomWatch.poll = poll
sys.exit(supervisor.run(AgentConfig.from_env()))
"""


@pytest.mark.parametrize("first", ["between two steps", "in a log line"])
def test_the_agent_ends_wherever_the_signals_land(first: str, tmp_path: Path) -> None:
    (tmp_path / ".ready").touch()
    env = {
        **os.environ,
        "FIRST": first,
        "PYTHONPATH": str(AGENT),
        "SPATIUM_API_URL": "http://127.0.0.1:9",
        "SPATIUM_AGENT_KEY": "k",
        "CACHE_DIR": str(tmp_path),
        "KEA_CONFIG_PATH": str(tmp_path / "kea-dhcp4.conf"),
        "KEA_CONFIG_PATH_V6": str(tmp_path / "kea-dhcp6.conf"),
        "KEA_LEASE_FILE": str(tmp_path / "leases4.csv"),
        "KEA_CONTROL_SOCKET": str(tmp_path / "kea4.sock"),
        "KEA_CONTROL_SOCKET_V6": str(tmp_path / "kea6.sock"),
    }
    try:
        done = subprocess.run(
            [sys.executable, "-c", CHILD],
            env=env, capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode()
        pytest.fail(f"the agent hangs after its SIGTERM; its last lines:\n{out[-800:]}")
    assert done.returncode == 0, done.stdout[-1500:] + done.stderr[-1500:]
    # A stop that was asked for is not a crash: every one was logged as
    # ``dhcp_agent_thread_died`` before, because the handler ended the threads
    # and the loop then found them dead.
    assert "dhcp_agent_thread_died" not in done.stdout
    assert "dhcp_agent_exiting" in done.stdout
    assert not (tmp_path / ".ready").exists(), "the next agent claims readiness for itself"


@pytest.fixture
def handlers() -> Iterator[None]:
    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    yield
    for s, h in saved.items():
        signal.signal(s, h)


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_ends_the_wait_at_once(sig: signal.Signals, handlers: None) -> None:
    stop = StopSignal()
    stop.install()
    assert stop.wait(0.01) is False and stop.is_set() is False
    timer = threading.Timer(0.2, os.kill, [os.getpid(), sig])
    timer.start()
    start = time.monotonic()
    assert stop.wait(30.0) is True
    assert time.monotonic() - start < 5.0
    assert stop.is_set() is True and stop.wait(30.0) is True
    timer.join()


@pytest.mark.parametrize(("last_step", "finishes"), [(0.4, True), (20.0, False)])
def test_a_stop_waits_a_moment_for_the_last_lease_events(
    agent_cfg: AgentConfig,
    monkeypatch: pytest.MonkeyPatch,
    handlers: None,
    last_step: float,
    finishes: bool,
) -> None:
    """The threads send what they hold as their last step. The stop leaves them
    the time for it, and no more than a second: the node's next DHCP server
    starts only when this container has ended."""
    sent: list[str] = []
    told: list[float] = []

    class Leases:
        def __init__(self, *_a: object, **_kw: object) -> None:
            self._stop = threading.Event()

        def pending_status(self) -> dict[str, int]:
            return {}

        def run(self) -> None:
            self._stop.wait()
            time.sleep(last_step)
            sent.append("the last lease events")

        def stop(self) -> None:
            self._stop.set()

    def poll(self: object) -> None:
        told.append(time.monotonic())
        signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(supervisor, "LeaseWatcher", Leases)
    monkeypatch.setattr(supervisor, "ensure_token", lambda cfg: ("id", "token"))
    monkeypatch.setattr(supervisor.lease_sync, "start", lambda *a, **k: None)
    monkeypatch.setattr(supervisor.OomWatch, "poll", poll)
    # A port nobody listens on: this must not find a control plane on the host.
    cfg = dataclasses.replace(agent_cfg, control_plane_url="http://127.0.0.1:9")
    assert supervisor.run(cfg) == 0
    took = time.monotonic() - told[0]
    assert bool(sent) is finishes
    assert took < supervisor.STOP_WAIT_SECONDS + 2.0


def test_the_agents_share_one_text() -> None:
    mine = (AGENT / "spatium_dhcp_agent" / "stop_signal.py").read_text(encoding="utf-8")
    for other in ("dns/spatium_dns_agent", "looking-glass/spatium_lg_agent"):
        copy = AGENT.parent / other / "stop_signal.py"
        assert copy.read_text(encoding="utf-8") == mine, f"{other}/stop_signal.py differs"
