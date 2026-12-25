"""The console announces a slot change only when it happened (#6073), and its
key bar fits 80 columns.

The console imports rich and psutil at load time, which this suite does not
install, so these tests lift the functions out of the shipped script and run
exactly those bytes.
"""

from __future__ import annotations
import __future__

import ast
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

CONSOLE = (
    Path(__file__).resolve().parents[1]
    / "mkosi.extra"
    / "usr"
    / "local"
    / "bin"
    / "spatium-console"
)


def _defined(names: set[str], **namespace: Any) -> dict[str, Any]:
    body: list[ast.stmt] = []
    for node in ast.parse(CONSOLE.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            body.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id in names for t in targets):
                body.append(node)
    code = compile(
        ast.Module(body=body, type_ignores=[]),
        str(CONSOLE),
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True,
    )
    exec(code, namespace)  # noqa: S102 - the shipped script's own code
    return namespace


class _Screen:
    def clear(self) -> None:
        pass

    def print(self, *_a: Any) -> None:
        pass


class _State:
    def __init__(self, b: str | None) -> None:
        self.slot_a_version, self.slot_b_version = "1.1.2", b
        self.flashed: list[str] = []

    def flash(self, msg: str, ttl: float = 3.0) -> None:
        self.flashed.append(msg)


def _switch(rc: int, *, slots=("slot_a", "slot_a"), b: str | None = "1.1.0"):
    ran: list[list[str]] = []

    def run(cmd, **_kw):
        ran.append(cmd)
        err = "ERROR: the last image write to slot_b did not complete\n" if rc else ""
        return subprocess.CompletedProcess(cmd, rc, "", err)

    fake = type(
        "S", (), {"run": staticmethod(run), "TimeoutExpired": subprocess.TimeoutExpired}
    )
    ns = _defined(
        {"do_slot_rollback", "_run_recovery_cmd"},
        subprocess=fake,
        input=lambda: "",
        slot_info=lambda: slots,
        confirm_modal=lambda *_a, **_kw: True,
        _schema_checked_switch=lambda _c, _s, _v, q, cmd: (q, cmd),
        _slot_letter=lambda s: s[-1].upper(),
    )
    state = _State(b)
    ns["do_slot_rollback"](_Screen(), state, None)
    return state.flashed, ran


def test_a_refused_change_is_not_announced_and_its_reason_is() -> None:
    flashed, _ran = _switch(3)
    assert flashed == [
        "Slot change failed: the last image write to slot_b did not complete"
    ]


def test_an_accepted_change_asks_for_the_reboot() -> None:
    flashed, _ran = _switch(0)
    assert "press F5" in flashed[0]


def test_a_commit_does_not_ask_for_a_reboot() -> None:
    flashed, ran = _switch(0, slots=("slot_b", "slot_a"))
    assert ran == [["spatium-upgrade-slot", "set-default", "slot_b"]]
    assert flashed == ["Slot B committed as the default"]


def test_an_incomplete_slot_is_not_even_tried() -> None:
    flashed, ran = _switch(0, b="incomplete")
    assert ran == []
    assert "incomplete image write" in flashed[0]


class _Text:
    """rich.text.Text, as far as render_footer uses it."""

    def __init__(self, text: str = "", **_kw: Any) -> None:
        self.plain = text

    def append(self, text: str, **_kw: Any) -> None:
        self.plain += text

    @property
    def cell_len(self) -> int:
        return len(self.plain)


@pytest.mark.parametrize("role", ["control-plane", "application"])
@pytest.mark.parametrize("pending", [False, True])
def test_every_key_fits_80_columns(role: str, pending: bool) -> None:
    ns = _defined(
        {"render_footer", "_SHORT_KEY_LABELS"},
        Text=_Text,
        reboot_pending=lambda: pending,
    )
    line = ns["render_footer"]("", role, 80).plain
    assert len(line) <= 80, line
    for key in ("F1", "F7"):
        assert key in line
    assert ("F9" in line) == pending
    # A wide console keeps the full labels.
    assert "Shutdown" in ns["render_footer"]("", role, 200).plain


def test_a_message_takes_the_line_on_a_narrow_console() -> None:
    ns = _defined(
        {"render_footer", "_SHORT_KEY_LABELS"}, Text=_Text, reboot_pending=lambda: False
    )
    msg = "Slot change failed: the last image write to slot_b did not complete"
    assert msg in ns["render_footer"](msg, "application", 80).plain[:80]


def test_the_health_screen_says_an_approval_is_pending(tmp_path: Path) -> None:
    record = tmp_path / "failure.json"
    record.write_text(
        json.dumps(
            {
                "action": "set-default",
                "slot": "slot_b",
                "at": "T",
                "reason": "read-only",
            }
        )
    )
    ns = _defined(
        {"slot_switch_failure", "slot_switch_failure_text", "commit_failed"},
        json=json,
        SLOT_SWITCH_FAILURE_FILE=record,
        slot_info=lambda: ("slot_b", "slot_a"),
        _slot_letter=lambda s: s[-1].upper(),
    )
    text = ns["slot_switch_failure_text"](ns["slot_switch_failure"]())
    assert "pending until the node commits it" in text
    assert "read-only" in text


def test_a_cancel_that_stopped_nothing_is_not_announced(tmp_path: Path) -> None:
    trigger = tmp_path / "reboot-pending"
    trigger.write_text("x")
    said: list[str] = []
    recorded: list[bool] = []

    class Screen(_Screen):
        def print(self, *a: Any) -> None:
            said.extend(str(x) for x in a)

    def run(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 1, "", "Failed to connect to bus\n")

    ns = _defined(
        {"do_cancel_reboot"},
        subprocess=type("S", (), {"run": staticmethod(run)}),
        time=type(
            "T",
            (),
            {"sleep": staticmethod(lambda _s: None), "time": staticmethod(lambda: 0.0)},
        ),
        reboot_pending=lambda: True,
        power_action_in_progress=lambda: None,
        confirm_modal=lambda *_a: True,
        POWER_ACTION_UNIT="spatium-power-action@{}.service",
        _RELEASE_STATE_DIR=tmp_path,
        _record_reboot_cancel=lambda: recorded.append(True),
    )
    ns["do_cancel_reboot"](Screen())
    text = " ".join(said)
    assert "was NOT cancelled: Failed to connect to bus" in text
    assert "cancelled." not in text.replace("NOT cancelled", "")
    assert trigger.exists() and not recorded


@pytest.mark.parametrize(
    "action, slot, expected",
    [
        ("set-default", "slot_b", True),
        ("set-default", "slot_a", False),
        ("set-next-boot", "slot_b", False),
        ("rollback", "", False),
    ],
)
def test_only_a_failed_commit_of_the_running_slot_reads_as_one(
    action, slot, expected
) -> None:
    ns = _defined({"commit_failed"})
    assert ns["commit_failed"]({"action": action, "slot": slot}, "slot_b") is expected


def test_a_failed_commit_shows_over_the_finished_upgrade_on_the_slot_box() -> None:
    # A trial boot that came from an upgrade still carries its "done" state.
    class Text(_Text):
        def append_text(self, other: _Text) -> None:
            self.plain += other.plain

    ns = _defined(
        {"render_kpi_slot", "commit_failed"},
        Text=Text,
        slot_info=lambda: ("slot_b", "slot_a"),
        _slot_letter=lambda s: s[-1].upper(),
        active_slot_upgrade=lambda: None,
        power_action_in_progress=lambda: None,
        reboot_pending=lambda: False,
        upgrade_status=lambda: ("Upgrade ready · reboot to activate", "bold green"),
        slot_switch_failure=lambda: {"action": "set-default", "slot": "slot_b"},
        _kpi_box=lambda _title, rows, border: ([r.plain for r in rows], border),
    )
    state = _State("1.1.0")
    state.role, state.slot_next_entry = "appliance", None
    rows, border = ns["render_kpi_slot"](state)
    assert rows[-1] == "TRIAL — commit failed · F7"
    assert border == "red"
