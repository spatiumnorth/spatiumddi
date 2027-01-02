"""A healthy pod does not read "Running · Error" for a restart long ago (#6853).

The console imports rich and psutil at load time, which this suite does not
install, so these tests lift the functions out of the shipped script.
"""

from __future__ import annotations
import __future__

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

CONSOLE = (
    Path(__file__).resolve().parents[2]
    / "appliance/mkosi.extra/usr/local/bin/spatium-console"
)
_NAMES = {
    "_RST_WINDOW_S",
    "_RST_SKEW_TOLERANCE_S",
    "_STATE_ABBREV",
    "_restarted_within_window",
    "_compose_state_cell",
    "_pod_settled",
}


def _console() -> dict[str, Any]:
    body: list[ast.stmt] = []
    for node in ast.parse(CONSOLE.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef) and node.name in _NAMES:
            body.append(node)
        elif isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id in _NAMES for t in node.targets):
                body.append(node)
    namespace: dict[str, Any] = {"datetime": datetime}
    code = compile(
        ast.Module(body=body, type_ignores=[]),
        str(CONSOLE),
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True,
    )
    exec(code, namespace)  # noqa: S102 - the shipped script's own code
    return namespace


def _cell(state: str, ready: int, ago: timedelta) -> str:
    ns = _console()
    at = (datetime.now(UTC) - ago).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ns["_compose_state_cell"](
        state, 1, "Error", 1, settled=ns["_pod_settled"](state, ready, 1, at)
    )


def test_a_pod_healthy_since_days_reads_running() -> None:
    assert _cell("Running", 1, timedelta(days=2)) == "Running"


@pytest.mark.parametrize(
    ("state", "ready", "ago", "expected"),
    [
        ("Running", 1, timedelta(minutes=2), "Running · Error"),
        ("Running", 0, timedelta(days=2), "Running · Error"),
        ("CrashLoopBackOff", 0, timedelta(days=2), "CrashLoop · Erro"),
    ],
)
def test_the_reason_stays_while_it_still_says_something(
    state: str, ready: int, ago: timedelta, expected: str
) -> None:
    assert _cell(state, ready, ago) == expected
