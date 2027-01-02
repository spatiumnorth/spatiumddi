"""The reboot out of the live ISO does not stop at an unseen prompt (#6105).

live-tools ships ``/usr/lib/systemd/system-shutdown/live-tools.shutdown``,
which runs ``/usr/bin/live-medium-eject``. That script ejects the DVD and
then, unless ``LIVE_MEDIUM_EJECT_VERBOSE`` is not ``true``, prints "Please
remove the live-medium ... press ENTER" to ``/dev/console`` and reads from
it. ``/dev/console`` is the serial port on this ISO, so at the screen the
install just sat until systemd's 90 s hook timeout.

The script itself belongs to Debian and is not in this repo, so these
tests read the config the way it does and pin what it depends on.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_live_medium_eject.py -v
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from _installer_source import SCRIPTS, SRC

EXTRA = Path(__file__).parent.parent / "mkosi.extra"
TOOLS_CONF = EXTRA / "etc" / "live" / "tools.conf"
WRAP_ISO = SCRIPTS / "wrap-iso.sh"


def test_the_eject_prompt_is_turned_off():
    # The two lines live-medium-eject runs: source the file, then default.
    script = 'set -e; [ -e "$1" ] && . "$1"; echo "${LIVE_MEDIUM_EJECT_VERBOSE:-true}"'
    out = subprocess.run(
        ["sh", "-c", script, "sh", str(TOOLS_CONF)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.stdout.strip() == "false", out.stderr


def test_no_live_boot_entry_disables_the_eject_itself():
    """Any of these makes live-medium-eject exit before ejecting, and a VM
    or PC that boots from the DVD first would land in the installer again."""
    text = WRAP_ISO.read_text(encoding="utf-8")
    cmdlines = re.findall(r"^(?:set common=|\s+linux /live/).*$", text, re.MULTILINE)
    assert len(cmdlines) >= 4, cmdlines
    for line in cmdlines:
        for word in ("noeject", "cdrom-detect/eject=false", "toram", "findiso"):
            assert word not in line, line


def test_done_screen_says_what_ok_does_and_to_remove_the_media():
    start = SRC.index('    done_body="SpatiumDDI is installed on')
    end = SRC.index('Press OK to reboot."', start) + len('Press OK to reboot."')
    body = subprocess.run(
        ["bash", "-c", SRC[start:end] + '\nprintf "%s" "$done_body"'],
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": "/usr/bin:/bin", "TARGET_DISK": "/dev/vda"},
    ).stdout
    media = body.split("***", 1)[1].split("First boot", 1)[0]
    assert "REMOVE THE INSTALL MEDIA" in media
    assert "restarts the machine at once" in media
    assert "USB stick" in media and "ISO" in media
    # whiptail box is 76 wide; longer lines wrap on an 80x24 console.
    assert all(len(line) <= 72 for line in media.splitlines()), media
