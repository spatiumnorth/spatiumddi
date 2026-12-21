"""The console's Role line names a promoted appliance for what it is (#5632).

The console is a standalone host script that may not import the supervisor, so
it reads the join runner's sidecar itself. It took a node for a control-plane
member only while that read ``ready``, so a node whose leave was refused, which
wipes nothing and leaves it a member, was shown as a plain appliance. The
console imports rich and psutil at load time, which this suite does not
install, so these tests lift the functions out of the shipped script and run
exactly those bytes.
"""

from __future__ import annotations
import __future__

import ast
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "appliance/mkosi.extra/usr/local/bin"
CONSOLE = BIN / "spatium-console"
RUNNER = BIN / "spatium-cluster-join"
SUPERVISOR = ROOT / "agent/supervisor/spatium_supervisor/appliance_state.py"
_NAMES = {
    "ROLE_LABELS",
    "_CLUSTER_JOIN_STATE_FILE",
    "_LEAVE_REFUSED_DASH",
    "role_label",
    "cluster_join_state",
    "effective_role_label",
}
MEMBER = "Control-plane member (promoted appliance)"


def _defined(path: Path, names: set[str]) -> dict[str, Any]:
    """The named top-level functions and constants of a script, and no more."""
    body: list[ast.stmt] = []
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            body.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id in names for t in targets):
                body.append(node)
    namespace: dict[str, Any] = {"Path": Path}
    code = compile(
        ast.Module(body=body, type_ignores=[]),
        str(path),
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True,
    )
    exec(code, namespace)  # noqa: S102 - the shipped script's own code
    assert names <= set(namespace), f"not found in {path.name}: {sorted(names - set(namespace))}"
    return namespace


def _refusal() -> str:
    """The reason the runner writes when it refuses a leave."""
    text = RUNNER.read_text(encoding="utf-8")
    branch = text[text.index('log "LEAVE refused') :]
    found = re.search(r'write_state failed "([^"]*)"', branch)
    assert found, "the runner's refusal moved"
    return found.group(1)


def _label(tmp_path: Path, sidecar: str | None, role: str = "appliance") -> str:
    console = _defined(CONSOLE, _NAMES)
    state = tmp_path / "cluster-join.state"
    if sidecar is not None:
        state.write_text(f"{sidecar}\n", encoding="utf-8")
    console["_CLUSTER_JOIN_STATE_FILE"] = state
    return console["effective_role_label"](role)


@pytest.mark.parametrize(
    "sidecar",
    ["ready\thttps://192.0.2.10:6443", f"failed\t{_refusal()}"],
    ids=["joined", "leave-refused"],
)
def test_a_member_is_shown_as_a_member(tmp_path: Path, sidecar: str) -> None:
    assert _label(tmp_path, sidecar) == MEMBER


@pytest.mark.parametrize(
    "sidecar",
    [
        None,
        "",
        "failed\t",
        "failed\tk3s join to https://192.0.2.10:6443 timed out waiting for node Ready",
        "failed\tleave failed; k3s not Ready",
        "left\t",
    ],
)
def test_a_node_that_is_no_member_is_shown_as_an_appliance(
    tmp_path: Path, sidecar: str | None
) -> None:
    assert _label(tmp_path, sidecar) == "Appliance — supervisor (pairs with a control plane)"


@pytest.mark.parametrize("state", ["joining", "leaving"])
def test_a_join_or_a_leave_in_flight_is_named(tmp_path: Path, state: str) -> None:
    assert _label(tmp_path, f"{state}\t") == f"Appliance — {state} control-plane cluster…"


def test_a_control_plane_install_keeps_its_own_label(tmp_path: Path) -> None:
    assert _label(tmp_path, f"failed\t{_refusal()}", role="control-plane").startswith(
        "Control plane — api"
    )


def test_the_console_and_the_supervisor_read_the_same_words() -> None:
    supervisor = _defined(SUPERVISOR, {"_CLUSTER_LEAVE_REFUSED_PREFIX"})
    console = _defined(CONSOLE, {"_LEAVE_REFUSED_DASH"})
    prefix = supervisor["_CLUSTER_LEAVE_REFUSED_PREFIX"]
    assert console["_LEAVE_REFUSED_DASH"] == prefix
    assert _refusal().startswith(prefix)
