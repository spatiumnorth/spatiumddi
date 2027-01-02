"""The console's Live log app tail does not spin on kubectl failures (#5364).

``AppLogTail.run`` restarted ``kubectl logs -f`` 2 s after every exit, with
no back-off and stderr discarded: a selector matching more than 12 log
streams (one finished migration pod was enough) or a k3s outage made every
console start kubectl every 2 s. These tests run the shipped class with
``subprocess.Popen`` stubbed. The console imports rich and psutil at load
time, so the class is lifted out of the script, as in
test_console_dashboard_load.py.
"""

from __future__ import annotations

import __future__
import ast
import io
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

import pytest

CONSOLE = (
    Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin/spatium-console"
)
_FUNCS = {"_sanitize_console_text", "_terminate_and_reap"}
_CLASSES = {"JournalTail", "AppLogTail"}
_ASSIGNS = {"_ANSI_RE", "_CTRL_RE"}


def _console() -> dict[str, Any]:
    tree = ast.parse(CONSOLE.read_text(encoding="utf-8"))
    body = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            body.append(node)
        elif isinstance(node, ast.ClassDef) and node.name in _CLASSES:
            body.append(node)
        elif isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id in _ASSIGNS for t in node.targets):
                body.append(node)
    namespace: dict[str, Any] = {
        "os": os,
        "re": re,
        "subprocess": subprocess,
        "tempfile": tempfile,
        "threading": threading,
        "time": time,
        "deque": deque,
        "Iterable": Any,
    }
    code = compile(
        ast.Module(body=body, type_ignores=[]),
        str(CONSOLE),
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True,
    )
    exec(code, namespace)  # noqa: S102 — the shipped console's own class
    return namespace


class _Proc:
    def __init__(self, stdout: str, stderr: Any, stderr_text: str) -> None:
        self.stdout = io.StringIO(stdout)
        if stderr_text and hasattr(stderr, "write"):
            stderr.write(stderr_text)
            stderr.flush()

    def poll(self) -> int:
        return 1

    def terminate(self) -> None:
        pass


def _run(monkeypatch, starts: int, stderr_text: str, stdout: str = "", lived: Any = 0.0):
    """Run the tail for ``starts`` kubectl launches; return (argvs, waits, lines)."""
    ns = _console()
    tail_cls = ns["AppLogTail"]
    sink: deque[str] = deque(maxlen=50)
    tail = tail_cls(sink)
    argvs: list[list[str]] = []
    waits: list[float] = []
    clock = [1000.0]

    def popen(argv, stdout=None, stderr=None, **_):
        argvs.append(argv)
        clock[0] += lived[len(argvs) - 1] if isinstance(lived, list) else lived
        return _Proc(stdout_text, stderr, stderr_text)

    stdout_text = stdout

    def wait(delay):
        waits.append(delay)
        if len(argvs) >= starts:
            tail._stop.set()
        return tail._stop.is_set()

    monkeypatch.setattr(ns["subprocess"], "Popen", popen)
    monkeypatch.setattr(tail._stop, "wait", wait)
    ns["time"] = type("T", (), {"monotonic": staticmethod(lambda: clock[0]), "sleep": staticmethod(wait)})
    tail.run.__func__.__globals__["time"] = ns["time"]
    tail.run()
    return argvs, waits, list(sink)


REFUSED = (
    "error: you are attempting to follow 13 log streams, "
    "but maximum allowed concurrency is 12"
)


def test_max_log_requests_has_headroom_over_a_finished_pod(monkeypatch):
    argvs, _, _ = _run(monkeypatch, 1, "")
    n = int(argvs[0][argvs[0].index("--max-log-requests") + 1])
    assert n > 13  # 13 streams was the refused case


def test_quick_exits_back_off(monkeypatch):
    _, waits, _ = _run(monkeypatch, 6, REFUSED)
    assert waits == [2, 5, 10, 20, 60, 60]


def test_stable_stream_resets_back_off(monkeypatch):
    _, waits, _ = _run(monkeypatch, 3, "", lived=45.0)
    assert waits == [2, 2, 2]


def test_reason_shown_once_not_per_restart(monkeypatch):
    _, _, lines = _run(monkeypatch, 4, REFUSED)
    assert lines == ["app  kubectl logs: " + REFUSED]


def test_back_off_restarts_after_a_stable_stream_not_just_flat(monkeypatch):
    # three quick exits climb the ladder, one 45 s stream resets it, the next
    # quick exit starts from the bottom again (the all-stable case above also
    # passes with a flat 2 s sleep).
    _, waits, _ = _run(monkeypatch, 5, "", lived=[0.0, 0.0, 0.0, 45.0, 0.0])
    assert waits == [2, 5, 10, 2, 5]


def test_stop_during_the_wait_launches_nothing_more(monkeypatch):
    argvs, waits, _ = _run(monkeypatch, 1, REFUSED)
    assert len(argvs) == 1 and waits == [2]


def test_stop_reaps_the_child_so_no_zombie_survives_f1_5622():
    ns = _console()
    tail = ns["AppLogTail"](deque(maxlen=5))
    # Stand-in for ``kubectl logs -f``: a real child that exits on SIGTERM.
    child = subprocess.Popen(["sleep", "60"])
    tail._proc = child
    tail.stop()
    # Reaped: wait() already collected the status, so the pid is gone.
    assert child.returncode is not None
    try:
        os.waitpid(child.pid, os.WNOHANG)
    except ChildProcessError:
        pass  # nothing left to reap: no zombie
    else:
        raise AssertionError("child was still waitable (zombie)")


def test_stop_kills_a_child_that_ignores_sigterm_5622():
    ns = _console()
    tail = ns["AppLogTail"](deque(maxlen=5))
    child = subprocess.Popen(
        ["sh", "-c", "trap '' TERM; echo ready; while :; do sleep 1; done"],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdout is not None and child.stdout.readline().strip() == "ready"
    tail._proc = child
    tail.stop()
    assert child.returncode is not None
    child.stdout.close()


def test_journal_tail_stop_reaps_the_child_too_5622():
    ns = _console()
    tail = ns["JournalTail"](["x"])
    child = subprocess.Popen(["sleep", "60"])
    tail._proc = child
    tail.stop()
    assert child.returncode is not None
    try:
        os.waitpid(child.pid, os.WNOHANG)
    except ChildProcessError:
        pass
    else:
        raise AssertionError("journalctl stand-in was still waitable (zombie)")


@pytest.mark.parametrize("path", ["/metrics", "/metrics?business=false"])
def test_metrics_scrapes_are_dropped_from_the_live_log(path: str) -> None:
    """#6716 — the console's own scrape now carries a parameter; it must
    still not fill the pane."""
    line = f'INFO:     10.42.0.1:5 - "GET {path} HTTP/1.1" 200 OK'
    patterns = _console()["AppLogTail"]._APP_NOISE_PATTERNS
    assert any(p.search(line) for p in patterns)
