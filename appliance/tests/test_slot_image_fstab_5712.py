"""The slot image's /etc/fstab must match the one spatium-install writes (#5712).

A slot upgrade replaces the slot's root filesystem and with it /etc/fstab,
so after one upgrade the running slot boots with build-slot-image.sh's copy,
and after two, both slots do. The two had drifted since #1027 added
``nofail`` to the installer's ESP line: on a mirror the label ``ESP`` exists
on the first disk only, so an upgraded appliance that lost that disk waited
90 s for /boot/efi and dropped into emergency mode. The installer's own test
(test_install_mirror.py) reads the installer only; this one compares the two.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "appliance/mkosi.extra/usr/local/bin/spatium-install"
SLOT_IMAGE = ROOT / "appliance/scripts/build-slot-image.sh"


def _fstab(path: Path, heredoc_open: str, terminator: str) -> list[tuple[str, ...]]:
    text = path.read_text()
    start = text.index(heredoc_open) + len(heredoc_open)
    body = text[start : text.index("\n" + terminator + "\n", start)]
    return [tuple(ln.split()) for ln in body.strip().splitlines() if ln.strip()]


def _installer_fstab() -> list[tuple[str, ...]]:
    return _fstab(INSTALLER, "cat > \"$MOUNT/etc/fstab\" <<'EOF'\n", "EOF")


def _slot_image_fstab() -> list[tuple[str, ...]]:
    return _fstab(SLOT_IMAGE, "cat > \"$WORK/slot-mnt/etc/fstab\" <<'FSTAB'\n", "FSTAB")


def test_both_fstabs_are_found() -> None:
    for rows in (_installer_fstab(), _slot_image_fstab()):
        assert any(r[0] == "LABEL=ESP" for r in rows)
        assert all(len(r) == 6 for r in rows)


def test_slot_image_fstab_matches_the_installer() -> None:
    """Field by field, so whitespace alignment does not matter."""
    assert _slot_image_fstab() == _installer_fstab()


def test_slot_image_esp_mount_is_nofail() -> None:
    esp = next(r for r in _slot_image_fstab() if r[0] == "LABEL=ESP")
    assert "nofail" in re.split(",", esp[3])
