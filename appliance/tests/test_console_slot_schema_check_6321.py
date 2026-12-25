"""The console's slot switch asks whether the other release can run (#6321).

F7 then b armed a one-time boot of the other slot without a word, also when
that slot's release could not run on the database. The console's own functions
run here, loaded from the shipped file, against a stand-in ``k3s`` on PATH.
"""

from __future__ import annotations

import __future__

import ast
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

CONSOLE = Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin/spatium-console"
_NAMES = {
    "_CONTROL_API_DEPLOY",
    "_schema_kubectl",
    "release_schema_check",
    "_schema_checked_switch",
    "do_slot_rollback",
}

# `k3s kubectl`, as far as the console asks it. state.json says whether the
# node has a control plane, which pods run, and what each pod's check prints.
FAKE_K3S = """#!/usr/bin/env python3
import json, os, sys
st = json.load(open(os.environ["FAKE_K3S_STATE"]))
a = sys.argv[1:]
if "deployment" in a:
    if st.get("down"):
        sys.exit(1)
    if st.get("control_plane", True):
        print("deployment.apps/spatium-control-spatiumddi-api")
elif "pods" in a:
    comp = a[a.index("-l") + 1].split("component=")[1].split(",")[0]
    print(" ".join(st.get("pods", {}).get(comp, [])), end="")
elif "exec" in a:
    pod = a[a.index("exec") + 1]
    assert a[-4:-1] == ["python", "-m", "app.services.upgrades.schema_rollback"], a
    answer = st.get("answers", {}).get(pod)
    if answer is None:
        print("No module named app.services", file=sys.stderr)
        sys.exit(1)
    print('{"event": "schema_rollback_checked"}')
    print("SCHEMA_CHECK " + json.dumps(answer))
"""

SNAPSHOT = "pre-upgrade-f3b8d21c74ae-20261223T180000Z.zip"


class _State:
    slot_a_version = "1.1.1"
    slot_b_version = "1.1.2"

    def __init__(self) -> None:
        self.flashed: list[str] = []

    def flash(self, message: str, ttl: float = 0) -> None:
        self.flashed.append(message)


class _Console:
    def clear(self) -> None: ...

    def print(self, *_: object) -> None: ...


def _switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, k3s: dict,
    *, current: str = "slot_b", durable: str = "slot_b",
) -> tuple[list[str], list[list[str]]]:
    """Press b on the Health screen and confirm. Returns (questions, commands)."""
    stub = tmp_path / "k3s"
    stub.write_text(FAKE_K3S)
    stub.chmod(0o755)
    (tmp_path / "state.json").write_text(json.dumps(k3s))
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_K3S_STATE", str(tmp_path / "state.json"))
    tree = ast.parse(CONSOLE.read_text(encoding="utf-8"))
    body = [
        n for n in tree.body
        if (isinstance(n, ast.FunctionDef) and n.name in _NAMES)
        or (isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id in _NAMES for t in n.targets))
    ]
    asked: list[str] = []
    ran: list[list[str]] = []

    def confirm(_console: object, question: str, **_: object) -> bool:
        asked.append(question)
        return True

    ns: dict[str, Any] = {
        "os": os,
        "json": json,
        "subprocess": subprocess,
        "slot_info": lambda: (current, durable),
        "_slot_letter": lambda s: s[-1].upper(),
        "confirm_modal": confirm,
        "_run_recovery_cmd": lambda _c, _s, _t, cmd, **_: (ran.append(cmd), (True, ""))[1],
    }
    code = compile(ast.Module(body=body, type_ignores=[]), str(CONSOLE), "exec",
                   flags=__future__.annotations.compiler_flag, dont_inherit=True)
    exec(code, ns)  # noqa: S102 — the shipped console's own functions
    ns["do_slot_rollback"](_Console(), _State(), None)
    return asked, ran


def _answers(verdict: str, snapshot: str | None = None, pod: str = "api-1") -> dict:
    return {
        "pods": {"api": ["api-1"], "worker": ["worker-1"]},
        "answers": {pod: {"verdict": verdict, "snapshot": snapshot}},
    }


def test_a_release_that_cannot_run_is_named_and_made_the_default(tmp_path, monkeypatch):
    asked, ran = _switch(tmp_path, monkeypatch, _answers("incompatible", SNAPSHOT))
    assert "Slot A (1.1.1) CANNOT run on this database" in asked[0]
    assert SNAPSHOT in asked[0] and "pre-upgrade-snapshot/put-back" in asked[0]
    assert "acknowledge_changes_lost: true" in asked[0]  # the call 422s without it
    assert "DEFAULT" in asked[0]
    assert ran == [["spatium-upgrade-slot", "set-default", "slot_a"]]


def test_without_a_snapshot_it_says_there_is_none(tmp_path, monkeypatch):
    asked, _ = _switch(tmp_path, monkeypatch, _answers("incompatible"))
    assert "No pre-upgrade snapshot fits" in asked[0] and "put-back" not in asked[0]


def test_the_worker_answers_when_no_api_pod_runs(tmp_path, monkeypatch):
    k3s = _answers("incompatible", pod="worker-1")
    k3s["pods"]["api"] = []
    asked, ran = _switch(tmp_path, monkeypatch, k3s)
    assert "CANNOT run" in asked[0] and ran[0][1] == "set-default"


def test_a_compatible_release_stays_a_one_time_boot(tmp_path, monkeypatch):
    asked, ran = _switch(tmp_path, monkeypatch, _answers("compatible"))
    assert asked[0].startswith("Trial-boot slot A (1.1.1)")
    assert ran == [["spatium-upgrade-slot", "set-next-boot", "slot_a"]]


@pytest.mark.parametrize("k3s", [{"down": True}, {"pods": {}}, _answers("unknown")])
def test_a_check_nobody_can_answer_says_so_and_stays_one_time(tmp_path, monkeypatch, k3s):
    asked, ran = _switch(tmp_path, monkeypatch, k3s)
    assert "could not be checked" in asked[0] and "Trial-boot slot A" in asked[0]
    assert ran == [["spatium-upgrade-slot", "set-next-boot", "slot_a"]]


def test_a_node_without_a_control_plane_is_asked_as_before(tmp_path, monkeypatch):
    asked, ran = _switch(tmp_path, monkeypatch, {"control_plane": False})
    assert asked[0].startswith("Trial-boot slot A (1.1.1)")
    assert ran[0][1] == "set-next-boot"


def test_committing_a_rolled_back_trial_warns_too(tmp_path, monkeypatch):
    asked, ran = _switch(
        tmp_path, monkeypatch, _answers("incompatible", SNAPSHOT),
        current="slot_a", durable="slot_b",
    )
    assert "Slot A (1.1.1) CANNOT run" in asked[0] and "Commit it" in asked[0]
    assert ran == [["spatium-upgrade-slot", "set-default", "slot_a"]]
