"""The console shows a running slot upgrade (#6220).

``active_slot_upgrade`` wanted a number in the progress file's ``at`` while
both writers store ISO text, so a control-plane node's Slot box never showed
an upgrade, and the slot being written read "incomplete write" throughout.

The console imports rich and psutil at load time, which this suite does not
install, so these tests lift the functions out of the shipped script and run
exactly those bytes. The sidecars are written the way the runners write them:
the progress file by ``spatium-upgrade-slot`` itself, the state line with
``date -Iseconds``.
"""

from __future__ import annotations
import __future__

import ast
import importlib.util
import json
import subprocess
import time
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import Any

import pytest

BIN = Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
CONSOLE = BIN / "spatium-console"


class _Text:
    """rich.text.Text, as far as the Slot box uses it."""

    def __init__(self, text: str = "", **_kw: Any) -> None:
        self.plain = text

    def append(self, text: str, **_kw: Any) -> None:
        self.plain += text

    def append_text(self, other: _Text) -> None:
        self.plain += other.plain


def _console(release: Path, uptime: Path, **namespace: Any) -> dict[str, Any]:
    names = {
        "_SLOT_STEPS", "_SLOT_STEP_COUNT", "_SLOT_STAMP_MAX_AGE_S",
        "_read_state_line", "_state_stamp_age", "_from_an_earlier_boot",
        "read_slot_upgrade_progress", "active_slot_upgrade", "upgrade_status",
        "render_kpi_slot", "_slot_letter", "_power_question", "do_reboot",
        "do_shutdown",
    }
    body: list[ast.stmt] = []
    for node in ast.parse(CONSOLE.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            body.append(node)
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in names for t in node.targets
        ):
            body.append(node)
    code = compile(
        ast.Module(body=body, type_ignores=[]),
        str(CONSOLE),
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True,
    )

    def path(value: str) -> Path:
        # upgrade_status() names the host directory itself.
        return release if value == "/var/lib/spatiumddi/release-state" else Path(value)

    ns: dict[str, Any] = {
        "Path": path,
        "datetime": datetime,
        "time": time,
        "json": json,
        "Text": _Text,
        "_RELEASE_STATE_DIR": release,
        "UPTIME_FILE": uptime,
        "slot_info": lambda: ("slot_a", "slot_a"),
        "_kpi_box": lambda _title, rows, border, *_a: ([r.plain for r in rows], border),
        "_kpi_na": lambda _title: None,
        "_heat_bar": lambda *_a: _Text("[bar]"),
        "power_action_in_progress": lambda: None,
        "reboot_pending": lambda: False,
        "commit_failed": lambda *_a: False,
        "slot_switch_failure": lambda: None,
        **namespace,
    }
    exec(code, ns)  # noqa: S102 - the shipped script's own code
    return ns


def _progress_writer(release: Path):
    loader = SourceFileLoader("spatium_upgrade_slot_6220", str(BIN / "spatium-upgrade-slot"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    module._PROGRESS_FILE = release / "slot-upgrade.progress"
    return module._write_progress


class _Node:
    def __init__(self, tmp_path: Path) -> None:
        self.release = tmp_path
        self.uptime = tmp_path / "uptime"
        self.uptime.write_text("86400.00 0.00\n")

    def state_is(self, word: str, *, ago: int = 0) -> None:
        stamp = subprocess.run(
            ["date", "-Iseconds", "-d", f"{ago} seconds ago"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        (self.release / "slot-upgrade-pending.state").write_text(f"{word} {stamp}\n")
        if word == "in-flight":
            (self.release / "slot-upgrade-pending").write_text("https://cp/image\n")

    def box(
        self, *, b: str, role: str = "control-plane", current: str = "slot_a"
    ) -> tuple[list[str], str]:
        state = type("S", (), {
            "slot_a_version": "1.1.1", "slot_b_version": b, "role": role,
            "slot_next_entry": None, "nodes": [],
        })()
        booted = {"slot_info": lambda: (current, "slot_a")}
        return _console(self.release, self.uptime, **booted)["render_kpi_slot"](state)


@pytest.fixture()
def node(tmp_path: Path) -> _Node:
    return _Node(tmp_path)


@pytest.mark.parametrize("role", ["control-plane", "application"])
def test_a_running_write_shows_and_does_not_read_as_a_failure(node, role) -> None:
    node.state_is("in-flight", ago=30)
    _progress_writer(node.release)("writing", None, "writing image to root_b")
    rows, border = node.box(b="incomplete", role=role)
    assert rows[1] == "B being written"
    assert rows[2] == "Upgrading B · 3/5 · writing"
    assert border == "yellow"


def test_a_step_written_long_ago_still_counts(node) -> None:
    # ``at`` is written once per step; the write outlasts five minutes on a
    # slow disk while the runner keeps re-stamping the state.
    node.state_is("in-flight", ago=20)
    old = (datetime.now(timezone.utc) - timedelta(minutes=12)).isoformat()
    (node.release / "slot-upgrade.progress").write_text(
        json.dumps({"step": "writing", "pct": None, "at": old})
    )
    assert node.box(b="incomplete")[0][2] == "Upgrading B · 3/5 · writing"


def test_the_download_shows_its_percentage(node) -> None:
    node.state_is("in-flight")
    _progress_writer(node.release)("downloading", 62, "")
    assert node.box(b="1.1.0")[0][1:] == ["B 1.1.0", "Upgrading B · 1/5 [bar] 62%"]


@pytest.mark.parametrize(("step", "number"), [("bootloader", 4), ("arming", 5)])
def test_the_last_steps_are_numbered(node, step, number) -> None:
    node.state_is("in-flight")
    _progress_writer(node.release)(step)
    assert node.box(b="incomplete")[0][2] == f"Upgrading B · {number}/5 · {step}"


@pytest.mark.parametrize(
    ("word", "ago", "uptime"),
    [
        ("failed", 0, 86400),  # killed by the time limit or SIGTERM
        ("in-flight", 400, 86400),  # the runner is gone: stamp not renewed
        ("in-flight", 120, 60),  # power loss: stamped before this boot
    ],
)
@pytest.mark.parametrize("role", ["control-plane", "application"])
def test_a_killed_write_reads_as_one(node, word, ago, uptime, role) -> None:
    node.state_is(word, ago=ago)
    node.uptime.write_text(f"{uptime}.00 0.00\n")
    _progress_writer(node.release)("writing")
    rows, _ = node.box(b="incomplete", role=role)
    assert rows[1] == "B incomplete write"
    assert "Upgrading B" not in rows[2]


def test_after_a_power_loss_an_application_node_does_not_say_upgrading(node) -> None:
    node.state_is("in-flight", ago=120)
    node.uptime.write_text("60.00 0.00\n")
    rows, _ = node.box(b="incomplete", role="application")
    assert rows[2] == "Upgrade interrupted — run it again"


@pytest.mark.parametrize("action", ["do_reboot", "do_shutdown"])
@pytest.mark.parametrize("running", [True, False])
def test_reboot_and_power_off_warn_while_an_upgrade_runs(node, action, running) -> None:
    node.state_is("in-flight" if running else "done")
    asked: list[str] = []
    ns = _console(
        node.release,
        node.uptime,
        confirm_modal=lambda _c, question: asked.append(question) or False,
    )
    ns[action](None, None)
    assert len(asked) == 1
    assert ("upgrade is running" in asked[0]) is running


# #6220 — the runner's "done" outlives the reboot until the trial is committed.
@pytest.mark.parametrize("current", ["slot_a", "slot_b"], ids=["staged", "on-trial"])
def test_a_trial_boot_is_not_told_to_reboot_to_activate(tmp_path, current) -> None:
    node = _Node(tmp_path)
    node.state_is("done")
    rows, _border = node.box(b="2026.1", role="appliance", current=current)
    if current == "slot_b":
        assert rows[-1] == "TRIAL — reboot→A"
    else:
        assert rows[-1] == "Upgrade ready · reboot to activate"
