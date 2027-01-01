"""Root's inotify instances on the appliance (#6610).

Linux allows 128 for each user. A three-node cluster can use them up at rest, and
then systemd cannot arm a ``.path`` unit again after its runner ended.

    python3 -m pytest appliance/tests/test_inotify_limit_6610.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SYSCTL_DIR = REPO / "appliance/mkosi.extra/etc/sysctl.d"
DROPIN = SYSCTL_DIR / "60-spatium-inotify.conf"
KEY = re.compile(
    r"^\s*(?:sysctl\s+(?:-\S+\s+)*)?fs[./]inotify[./](max_user_\w+)\s*=\s*(\d+)", re.MULTILINE
)


def test_dropin_raises_the_limit() -> None:
    assert KEY.findall(DROPIN.read_text()) == [("max_user_instances", "8192")]


def test_nothing_else_in_the_image_sets_a_lower_one() -> None:
    """``sysctl.d`` files are read in the order of their names, the last one wins."""
    for root in ("appliance", "charts"):
        for p in (REPO / root).rglob("*"):
            if not p.is_file() or p == DROPIN or "tests" in p.parts:
                continue
            try:
                found = KEY.findall(p.read_text())
            except UnicodeDecodeError:
                continue
            assert not found, f"{p} sets {found}"


def test_docs_name_the_limit() -> None:
    doc = (REPO / "docs/deployment/APPLIANCE.md").read_text()
    section = doc.split("### inotify instances", 1)[1].split("\n### ", 1)[0]
    assert "max_user_instances" in section and "8192" in section
    assert DROPIN.name in section
