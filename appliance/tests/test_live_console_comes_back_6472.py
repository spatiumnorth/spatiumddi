"""Leaving a shell on the ISO's console must not leave it black (#6472).

Both units stop getty@tty1 and end in ``exec /bin/bash --login``, so the shell
is the unit's main process and leaving it ends the unit. Without a restart
nothing is left on tty1. The other consoles need ``noautologin``: without it
live-config logs in a user this image does not have.

HOW TO RUN (from the repo root or this directory):
    python3 -m pytest appliance/tests/test_live_console_comes_back_6472.py -v
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).parent.parent
EXTRA = APPLIANCE / "mkosi.extra"
UNITS = EXTRA / "etc" / "systemd" / "system"
CONSOLE = EXTRA / "usr" / "local" / "bin" / "spatium-install-console"


@pytest.mark.parametrize("unit", ["spatium-live-banner", "spatium-install"])
def test_the_unit_comes_back_after_every_exit(unit: str) -> None:
    text = (UNITS / f"{unit}.service").read_text()
    head, service = text.split("\n[Service]\n")
    assert re.findall(r"^Restart=(.*)$", service, re.M) == ["always"]
    # Five quick Ctrl-Ds must not leave the unit in start-limit-hit.
    assert re.search(r"^StartLimitIntervalSec=0$", head, re.M)


def test_the_iso_does_not_autologin_a_live_user() -> None:
    text = (APPLIANCE / "scripts" / "wrap-iso.sh").read_text()
    common = re.search(r'^set common="([^"]*)"$', text, re.M)
    assert common
    assert "noautologin" in common.group(1).split()


def test_the_installer_unit_runs_the_console_script() -> None:
    text = (UNITS / "spatium-install.service").read_text()
    assert re.findall(r"^ExecStart=(.*)$", text, re.M) == [
        "/usr/local/bin/spatium-install-console"
    ]
    assert os.access(CONSOLE, os.X_OK)
    postinst = (APPLIANCE / "mkosi.postinst").read_text()
    assert 'chmod 0755 "$BUILDROOT/usr/local/bin/spatium-install-console"' in postinst


def _run_console(tmp_path: Path) -> list[str]:
    """Run the real script with /bin/bash replaced by a recorder."""
    calls = tmp_path / "calls"
    fake = tmp_path / "bash"
    fake.write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\n')
    fake.chmod(0o755)
    script = tmp_path / "console"
    script.write_text(CONSOLE.read_text().replace("exec /bin/bash", f"exec {fake}"))
    subprocess.run(
        ["sh", str(script)],
        env={**os.environ, "SPATIUM_INSTALL_STARTED": str(tmp_path / "started")},
        check=True,
        capture_output=True,
        timeout=30,
    )
    return calls.read_text().splitlines()


def test_the_wizard_runs_once_and_later_starts_are_shells(tmp_path: Path) -> None:
    wizard = "-x /usr/local/bin/spatium-install"
    assert _run_console(tmp_path) == [wizard]
    # A restart (the operator left the shell) never runs the wizard again, so
    # an unattended install that failed is not repeated.
    assert _run_console(tmp_path) == [wizard, "--login"]
    assert _run_console(tmp_path) == [wizard, "--login", "--login"]


def test_the_rescue_screen_says_to_type_shell() -> None:
    text = (EXTRA / "usr" / "local" / "bin" / "spatium-live-banner").read_text()
    assert "type 'shell', then Ctrl-D when done" in text
    assert "press Enter, then Ctrl-D" not in text
