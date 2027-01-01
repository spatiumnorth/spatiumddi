"""#6336 — the live system's shutdown must not wait for a RAID resync.

Debian's ``blk-availability.service`` stops with ``blkdeactivate -r wait``,
so a restart right after a mirror install sat out systemd's 90 s stop
timeout. ``spatium-live-bootstrap`` overrides that for the live session.
The script is EXECUTED here, with its absolute paths moved under a
temporary root and ``chpasswd`` / ``systemctl`` stubbed.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_live_no_resync_wait_6336.py -v
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _installer_source import extract_fn

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="sh required")

EXTRA = Path(__file__).resolve().parents[1] / "mkosi.extra"
BOOTSTRAP = EXTRA / "usr/local/bin/spatium-live-bootstrap"
DROPIN = "run/systemd/system/blk-availability.service.d/no-resync-wait.conf"


def _boot(
    tmp_path: Path, *, reload_rc: int = 0, run_is_a_file: bool = False
) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
    root = tmp_path / "root"
    for d in ("etc/ssh/sshd_config.d", "var/log"):
        (root / d).mkdir(parents=True)
    if run_is_a_file:
        (root / "run").write_text("")

    stubs = tmp_path / "bin"
    stubs.mkdir()
    calls = tmp_path / "systemctl.calls"
    (stubs / "chpasswd").write_text("#!/bin/sh\ncat >/dev/null\n")
    (stubs / "systemctl").write_text(
        f'#!/bin/sh\necho "$*" >> "{calls}"\nexit {reload_rc}\n'
    )
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    script = tmp_path / "bootstrap.sh"
    script.write_text(
        re.sub(r"(?<![\w}])/(etc|var|run)/", rf"{root}/\1/", BOOTSTRAP.read_text())
    )
    r = subprocess.run(
        ["sh", str(script)],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"},
    )
    reloads = calls.read_text().splitlines() if calls.exists() else []
    return r, root, reloads


def test_the_live_session_stops_arrays_without_waiting_for_a_resync(
    tmp_path: Path,
) -> None:
    r, root, reloads = _boot(tmp_path)
    assert r.returncode == 0, r.stderr
    lines = (root / DROPIN).read_text().splitlines()
    # The empty assignment first: without it systemd runs the shipped
    # command, with its wait, and then ours.
    assert [line for line in lines if line.startswith("ExecStop=")] == [
        "ExecStop=",
        "ExecStop=/usr/sbin/blkdeactivate -u -l wholevg -m disablequeueing",
    ]
    assert reloads == ["daemon-reload"]


@pytest.mark.parametrize("broken", [{"reload_rc": 1}, {"run_is_a_file": True}])
def test_a_failure_does_not_stop_the_rest_of_the_bootstrap(
    tmp_path: Path, broken: dict
) -> None:
    r, root, _ = _boot(tmp_path, **broken)
    assert r.returncode == 0, r.stderr
    assert "may wait for a RAID resync" in r.stderr
    assert (root / "var/log/spatium-live-ssh-password").exists()


def test_the_installed_system_keeps_debians_unit() -> None:
    # Nothing shipped in the image overrides it, the override is written
    # only on a live boot, and the root copy leaves /run behind.
    assert not list(EXTRA.rglob("blk-availability.service*"))
    unit = (EXTRA / "etc/systemd/system/spatium-live-bootstrap.service").read_text()
    conditions = re.findall(r"^ConditionKernelCommandLine=(.+)$", unit, re.M)
    assert conditions == ["|spatium-mode=install", "|spatium-mode=live"]
    assert '--exclude="/run/*"' in extract_fn("_copy_live_root")
