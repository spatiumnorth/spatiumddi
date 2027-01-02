"""The host runner behind automatic k3s certificate renewal (#5368).

Executes the shipped script with ``systemctl`` and ``k3s`` stubbed and records
the command order. Unprivileged, no root needed.

HOW TO RUN:  python3 -m pytest appliance/tests/test_k3s_cert_rotate_runner_5368.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "appliance/mkosi.extra/usr/local/bin/spatiumddi-k3s-cert-rotate"
UNITS = REPO / "appliance/mkosi.extra/etc/systemd/system"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")


def _run(
    tmp_path: Path,
    *,
    rotate_ok: bool = True,
    stop_ok: bool = True,
    start_ok: bool = True,
    trigger: str | None = None,
):
    state = tmp_path / "state"
    state.mkdir()
    calls = tmp_path / "calls"
    (state / "k3s-cert-rotate-pending").write_text("1700000000\n")
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(
        "#!/bin/sh\n"
        f'echo "systemctl $*" >> {calls}\n'
        f'[ "$1" = stop ] && [ "{int(stop_ok)}" = 0 ] && exit 1\n'
        f'[ "$1" = start ] && [ "{int(start_ok)}" = 0 ] && exit 1\n'
        "exit 0\n"
    )
    k3s = tmp_path / "k3s"
    k3s.write_text(f'#!/bin/sh\necho "k3s $*" >> {calls}\n' f"exit {0 if rotate_ok else 1}\n")
    for f in (systemctl, k3s):
        f.chmod(0o755)
    env = {
        **os.environ,
        "SPATIUM_RELEASE_STATE": str(state),
        "SPATIUM_LOG_DIR": str(tmp_path / "log"),
        "SPATIUM_K3S_ROTATE_LOCK": str(tmp_path / "lock"),
        "SPATIUM_K3S_BIN": str(k3s),
        "SPATIUM_SYSTEMCTL": str(systemctl),
    }
    if trigger is not None:
        (state / "k3s-cert-rotate-pending").write_text(trigger)
    proc = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    order = calls.read_text().splitlines() if calls.exists() else []
    status_file = state / "k3s-cert-rotate-status"
    status = status_file.read_text() if status_file.exists() else ""
    return proc, order, status, state


@pytest.mark.parametrize(
    "trigger",
    ["", "abc\n", "12;reboot\n", "1700000000x\n"],
    ids=["empty", "letters", "shell", "suffix"],
)
def test_a_trigger_without_a_numeric_grant_never_stops_k3s(tmp_path: Path, trigger: str) -> None:
    proc, order, status, state = _run(tmp_path, trigger=trigger)
    assert proc.returncode == 1
    assert order == []
    assert status == ""
    assert not (state / "k3s-cert-rotate-pending").exists()


def test_stops_rotates_then_starts_and_reports_ok(tmp_path: Path) -> None:
    proc, order, status, state = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert order == [
        "systemctl stop k3s.service",
        "k3s certificate rotate",
        "systemctl start k3s.service",
    ]
    assert "state=ok" in status and "grant=1700000000" in status
    assert not (state / "k3s-cert-rotate-pending").exists()


def test_a_failed_rotation_still_restarts_k3s_and_reports_it(tmp_path: Path) -> None:
    proc, order, status, _ = _run(tmp_path, rotate_ok=False)
    assert proc.returncode == 1
    assert order[-1] == "systemctl start k3s.service"
    assert "state=failed" in status and "reason=rotate_failed" in status
    assert "grant=1700000000" in status


def test_a_k3s_that_will_not_stop_is_left_running_and_reported(tmp_path: Path) -> None:
    proc, order, status, _ = _run(tmp_path, stop_ok=False)
    assert proc.returncode == 1
    assert "k3s certificate rotate" not in order
    assert "reason=k3s_stop_failed" in status


def test_units_are_shipped_and_guarded() -> None:
    assert os.access(SCRIPT, os.X_OK)
    service = (UNITS / "spatiumddi-k3s-cert-rotate.service").read_text()
    assert "spatiumddi-trigger-guard" in service
    path = (UNITS / "spatiumddi-k3s-cert-rotate.path").read_text()
    assert "PathChanged=/var/lib/spatiumddi/release-state/k3s-cert-rotate-pending" in path
    postinst = (REPO / "appliance/mkosi.postinst").read_text()
    assert "spatiumddi-k3s-cert-rotate.path" in postinst
