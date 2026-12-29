"""Two agents never work in one state directory at the same time (#6563).

The control plane takes the pod of a node that is gone out of the cluster's list.
A node that was only cut off still runs it, and starts the new pod as soon as it is
back, without waiting for the old one. Real processes stand for the older agent
here: the lock has to end with the process, whatever ended it.
"""

from __future__ import annotations

import errno
import os
import re
import signal
import subprocess
import sys
import threading
import types
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from spatium_dns_agent import one_at_a_time, supervisor

_OLDER_AGENT = """
import subprocess, sys, time
from spatium_dns_agent import one_at_a_time
one_at_a_time.hold(sys.argv[1])
daemon = subprocess.Popen(["sleep", "30"]) if len(sys.argv) > 2 else None
print("held", daemon.pid if daemon else "", flush=True)
time.sleep(0 if daemon else 60)
"""


class _Log:
    def __init__(self) -> None:
        self.events: list[str] = []

    def __getattr__(self, _level: str) -> Callable[..., None]:
        return lambda event, **_kw: self.events.append(event)


@pytest.fixture
def log(monkeypatch: pytest.MonkeyPatch) -> _Log:
    spy = _Log()
    monkeypatch.setattr(one_at_a_time, "log", spy)
    monkeypatch.setattr(one_at_a_time, "_held", {})
    monkeypatch.setattr(one_at_a_time, "_POLL_S", 0.05)
    return spy


@pytest.fixture
def older_agent(tmp_path: Path) -> Iterator[Callable[..., subprocess.Popen]]:
    started: list[subprocess.Popen] = []

    def _start(*extra: str) -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-c", _OLDER_AGENT, str(tmp_path), *extra],
            stdout=subprocess.PIPE,
            text=True,
            cwd=Path(__file__).parents[1],
        )
        started.append(proc)
        assert proc.stdout is not None
        line = proc.stdout.readline().split()
        assert line[0] == "held"
        proc.daemon_pid = int(line[1]) if extra else 0  # type: ignore[attr-defined]
        return proc

    yield _start
    for proc in started:
        proc.kill()
        proc.wait()


def _no_sleep(_seconds: float) -> None:
    raise AssertionError("it waited")


def test_a_free_directory_costs_no_time(tmp_path, log, monkeypatch) -> None:
    monkeypatch.setattr(one_at_a_time.time, "sleep", _no_sleep)
    assert one_at_a_time.hold(tmp_path) is False
    # A second call in one process must not wait for the first.
    assert one_at_a_time.hold(tmp_path) is False
    assert log.events == []
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL])
def test_it_waits_until_the_older_agent_has_ended(tmp_path, log, older_agent, how) -> None:
    old = older_agent()
    threading.Timer(0.4, old.send_signal, [how]).start()
    assert one_at_a_time.hold(tmp_path) is True
    assert old.wait(timeout=5) == -how
    assert log.events == [
        "waiting_for_the_agent_before_this_one",
        "agent_before_this_one_has_ended",
    ]


def test_what_a_crash_leaves_behind_holds_nobody_up(
    tmp_path, log, older_agent, monkeypatch
) -> None:
    """A power cut or a SIGKILL leaves the state directory as it was. The lock is no
    file in it, so nothing there can count for an agent that is gone."""
    (tmp_path / "agent.token").write_text("x", encoding="utf-8")
    old = older_agent()
    old.kill()
    old.wait(timeout=5)
    assert [entry.name for entry in tmp_path.iterdir()] == ["agent.token"]
    monkeypatch.setattr(one_at_a_time.time, "sleep", _no_sleep)
    assert one_at_a_time.hold(tmp_path) is False
    assert log.events == []


def test_the_wait_has_an_end(tmp_path, log, older_agent, monkeypatch) -> None:
    monkeypatch.setattr(one_at_a_time, "WAIT_S", 0.3)
    old = older_agent()
    assert one_at_a_time.hold(tmp_path) is True
    assert old.poll() is None
    assert log.events == [
        "waiting_for_the_agent_before_this_one",
        "agent_before_this_one_still_runs",
    ]


def _chart(name: str) -> Path:
    chart = Path(__file__).parents[3] / "charts" / name
    if not chart.exists():
        pytest.skip("the charts are not present (e.g. inside an image)")
    return chart


def test_the_limit_is_longer_than_a_pod_gets_to_stop() -> None:
    templates = _chart("spatiumddi-appliance") / "templates"
    helpers = (templates / "_helpers.tpl").read_text(encoding="utf-8")
    grace = helpers.split('define "spatiumddi-appliance.dnsGraceSeconds"')[1].split("{{- end -}}")[
        0
    ]
    assert "60" in grace
    assert "terminationGracePeriodSeconds: 60" in (templates / "dhcp-kea.yaml").read_text(
        encoding="utf-8"
    )
    assert 60 < one_at_a_time.WAIT_S <= 90


@pytest.mark.parametrize(
    ("chart", "dns", "dhcp"),
    [
        (
            "spatiumddi-appliance",
            ["dns-bind9.yaml", "dns-powerdns.yaml", "dns-technitium.yaml"],
            "dhcp-kea.yaml",
        ),
        ("spatiumddi", ["dns-agent.yaml"], "dhcp-agent.yaml"),
    ],
)
def test_no_probe_stops_a_container_that_waits(chart: str, dns: list[str], dhcp: str) -> None:
    root = _chart(chart)
    values = (root / "values.yaml").read_text(encoding="utf-8")
    block = re.findall(r"^  startupProbe:\n((?:    \w+: \d+.*\n)+)", values, re.MULTILINE)
    assert len(block) == 1
    startup = {key: int(n) for key, n in re.findall(r"(\w+): (\d+)", block[0])}
    # The DNS agent is not Ready while it waits, and still has its own start before it.
    assert startup["periodSeconds"] * startup["failureThreshold"] > 10 * one_at_a_time.WAIT_S
    for name in dns:
        text = (root / "templates" / name).read_text(encoding="utf-8")
        # The kubelet begins with the liveness probe when the startup probe has passed.
        assert re.search(r"dnsStartupProbe|^ +startupProbe:$", text, re.MULTILINE), name
    # DHCP waits in its entrypoint: its readiness probe fails meanwhile and stops nothing.
    text = (root / "templates" / dhcp).read_text(encoding="utf-8")
    assert re.search(r"^ +readinessProbe:$", text, re.MULTILINE)
    assert not re.search(r"^ +(livenessProbe|startupProbe):", text, re.MULTILINE)


def test_a_read_only_directory_is_locked_too(tmp_path, log, older_agent) -> None:
    tmp_path.chmod(0o555)
    try:
        old = older_agent()
        threading.Timer(0.3, old.kill).start()
        assert one_at_a_time.hold(tmp_path) is True
    finally:
        tmp_path.chmod(0o755)


def test_a_missing_directory_keeps_no_agent_away(tmp_path, log, monkeypatch) -> None:
    monkeypatch.setattr(one_at_a_time.time, "sleep", _no_sleep)
    assert one_at_a_time.hold(tmp_path / "none") is False
    assert log.events == ["state_dir_not_locked"]


def test_a_directory_of_another_owner_keeps_no_agent_away(tmp_path, log, monkeypatch) -> None:
    def _refused(*_args, **_kw) -> int:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(one_at_a_time.time, "sleep", _no_sleep)
    monkeypatch.setattr(one_at_a_time.os, "open", _refused)
    assert one_at_a_time.hold(tmp_path) is False
    assert log.events == ["state_dir_not_locked"]


@pytest.mark.parametrize("code", [errno.ENOLCK, errno.EOPNOTSUPP, errno.EBADF, errno.ENOSYS])
def test_a_file_system_without_locks_keeps_no_agent_away(tmp_path, log, monkeypatch, code) -> None:
    def _refused(*_args) -> None:
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr(one_at_a_time.time, "sleep", _no_sleep)
    monkeypatch.setattr(one_at_a_time.fcntl, "flock", _refused)
    assert one_at_a_time.hold(tmp_path) is False
    assert log.events == ["state_dir_not_locked"]


def test_the_lock_ends_with_the_agent_and_not_with_its_daemon(
    tmp_path, log, older_agent, monkeypatch
) -> None:
    """``named`` may outlive an agent that crashed; the next agent takes it over."""
    old = older_agent("with a daemon")
    old.wait(timeout=5)
    try:
        os.kill(old.daemon_pid, 0)  # it runs on
        monkeypatch.setattr(one_at_a_time.time, "sleep", _no_sleep)
        assert one_at_a_time.hold(tmp_path) is False
    finally:
        os.kill(old.daemon_pid, signal.SIGKILL)


class _Stop(Exception):
    pass


def test_the_agent_waits_before_anything_else_and_is_not_ready_meanwhile(
    tmp_path, monkeypatch
) -> None:
    marker = tmp_path / ".ready"
    marker.touch()
    seen: list[tuple[str, bool]] = []

    def _hold(state_dir: Path) -> bool:
        seen.append(("wait", marker.exists()))
        marker.touch()  # the older agent applied one more change
        return True

    def _token(_cfg: object) -> None:
        seen.append(("start", marker.exists()))
        raise _Stop

    monkeypatch.setattr(supervisor.one_at_a_time, "hold", _hold)
    monkeypatch.setattr(supervisor, "ensure_token", _token)
    with pytest.raises(_Stop):
        supervisor.run(types.SimpleNamespace(state_dir=tmp_path, tls_warning=lambda: None))
    assert seen == [("wait", False), ("start", False)]


def test_dns_and_dhcp_copies_are_byte_identical() -> None:
    here = Path(__file__).resolve()
    dns_copy = here.parents[1] / "spatium_dns_agent" / "one_at_a_time.py"
    dhcp_copy = here.parents[2] / "dhcp" / "spatium_dhcp_agent" / "one_at_a_time.py"
    if not dhcp_copy.exists():
        pytest.skip("DHCP agent source not present (e.g. inside an image)")
    assert dns_copy.read_bytes() == dhcp_copy.read_bytes()
