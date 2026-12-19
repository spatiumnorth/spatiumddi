"""--scrolltext only when the text overflows (#5717).

whiptail puts the cursor in the text, not on a button, whenever --scrolltext
is passed, even when all of it fits, so Enter did nothing on Pre-flight,
Review and Done until Tab was pressed.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_scrolltext_focus_5717.py -v
"""

from __future__ import annotations

import re
import shutil
import subprocess

import pytest

from _installer_source import SRC, extract_fn

pytestmark = pytest.mark.skipif(not shutil.which("bash"), reason="bash not available")


def _flag(body: str) -> str:
    script = (
        extract_fn("_whiptail_height")
        + "\n"
        + extract_fn("_whiptail_scroll_flag")
        + '\n_whiptail_scroll_flag "$1" 76\n'
    )
    # No tty on stdin: _whiptail_height assumes a 24-row console.
    r = subprocess.run(
        ["bash", "-c", script, "x", body],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=True,
    )
    return r.stdout


def test_short_text_gets_no_scrolltext() -> None:
    assert _flag("CPUs: 4\\nRAM: 8G\\nContinue?") == ""


def test_long_text_gets_scrolltext() -> None:
    assert _flag("line\\n" * 60) == "--scrolltext"


def test_screens_do_not_force_scrolltext() -> None:
    for title in ('"$title"', '"Review"', '"Done"'):
        i = SRC.index(f'--backtitle "$BACKTITLE" --title {title}')
        block = SRC[i : i + 400]
        assert "_whiptail_scroll_flag" in block, title
        assert not re.search(r"^\s*--scrolltext", block, re.M), title


def test_preflight_back_button_is_no_button() -> None:
    i = SRC.index('local title="Pre-flight check"')
    block = SRC[i : i + 600]
    assert '--no-button "Back"' in block
    assert "--cancel-button" not in block
