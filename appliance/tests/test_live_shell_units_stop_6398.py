"""A unit whose script ends in an interactive shell must send SIGHUP (#6398).

``spatium-live-banner`` execs ``bash --login`` when the operator types
``shell``, so that shell is the unit's main process. An interactive bash
ignores SIGTERM: without ``SendSIGHUP=yes``, a power-off or reboot typed there
waited the whole 90 s stop timeout (94.9 s measured, 4.9 s with the line).

HOW TO RUN (from the repo root or this directory):
    python3 -m pytest appliance/tests/test_live_shell_units_stop_6398.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

EXTRA = Path(__file__).parent.parent / "mkosi.extra"
UNITS = EXTRA / "etc" / "systemd" / "system"
_LOGIN_SHELL = re.compile(r"\bexec /bin/bash --login\b")


def _units_ending_in_a_shell() -> dict[str, str]:
    """Unit name -> text, for every shipped unit that runs a script of ours
    which can replace itself with a login shell."""
    found = {}
    for unit in sorted(UNITS.glob("*.service")):
        text = unit.read_text()
        for path in re.findall(r"^ExecStart=.*?(/usr/local/bin/[\w-]+)", text, re.M):
            script = EXTRA / path.lstrip("/")
            if script.is_file() and _LOGIN_SHELL.search(script.read_text(errors="replace")):
                found[unit.name] = text
    return found


def test_every_unit_that_ends_in_a_shell_sends_sighup() -> None:
    units = _units_ending_in_a_shell()
    # Guard the scan: finding nothing would pass vacuously.
    assert {"spatium-install.service", "spatium-live-banner.service"} <= set(units)
    missing = [n for n, t in units.items() if not re.search(r"^SendSIGHUP=yes$", t, re.M)]
    assert missing == []
