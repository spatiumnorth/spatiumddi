"""A trial boot counts its slot commit only once grubenv holds it (#5962).

firstboot's ``commit_slot_if_healthy`` took ``grub-set-default``'s exit status
as the commit. On an ESP remounted read-only, ``grub-editenv`` fails inside
``grub-set-default`` and the script still exits 0, so firstboot logged a
commit that grub never stored, ran the ESP mirror sync and started the image
prune, and the next reboot quietly returned to the previous slot.

Now the function reads ``saved_entry`` back and counts the commit only when
it names the booted slot. These tests run the real function under ``sh``
(dash on the appliance and on the CI runner) with its paths pointed at a temp
dir and ``grub-set-default`` / ``grub-editenv`` / ``blkid`` / ``systemctl``
stubbed on PATH.

HOW TO RUN (from the repo root or this directory):
    python3 -m pytest appliance/tests/test_firstboot_slot_commit_readback_5962.py -v
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

FIRSTBOOT = (
    Path(__file__).parent.parent
    / "mkosi.extra"
    / "usr"
    / "local"
    / "bin"
    / "spatiumddi-firstboot"
)
SHELL = shutil.which("dash") or "sh"


def _function(name: str) -> str:
    lines = FIRSTBOOT.read_text(encoding="utf-8").splitlines()
    i = lines.index(f"{name}() {{")
    j = lines.index("}", i + 1)
    return "\n".join(lines[i : j + 1])


def _stub(bindir: Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    p.chmod(0o755)


@pytest.fixture
def box(tmp_path: Path):
    """A booted slot_b trial: grubenv names slot_a, the root is root_b."""
    efi = tmp_path / "efi"
    (efi / "grub").mkdir(parents=True)
    grubenv = efi / "grub" / "grubenv"
    grubenv.write_text("saved_entry=slot_a\n", encoding="utf-8")
    cmdline = tmp_path / "cmdline"
    cmdline.write_text("BOOT_IMAGE=/vmlinuz root=UUID=1111-2222 ro quiet\n", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls"
    _stub(bindir, "blkid", 'echo /dev/sda3')
    _stub(bindir, "grub-editenv", f'cat "{grubenv}"')
    _stub(bindir, "systemctl", f'echo "systemctl $*" >> "{calls}"')
    fn = (
        _function("commit_slot_if_healthy")
        .replace("/boot/efi", str(efi))
        .replace("/proc/cmdline", str(cmdline))
        .replace("/usr/local/bin/spatiumddi-esp-sync", str(bindir / "esp-sync"))
    )
    _stub(bindir, "esp-sync", f'echo "esp-sync" >> "{calls}"')

    def run(set_default_body: str) -> tuple[str, str, str]:
        _stub(bindir, "grub-set-default", set_default_body)
        log = tmp_path / "firstboot.log"
        log.write_text("", encoding="utf-8")
        if calls.exists():
            calls.unlink()
        script = "\n".join(
            [
                f'LOG="{log}"',
                "root_dev_partlabel() { echo root_b; }",
                fn,
                "commit_slot_if_healthy",
            ]
        )
        proc = subprocess.run(
            [SHELL, "-c", script],
            capture_output=True,
            text=True,
            env={"PATH": f"{bindir}:/usr/bin:/bin"},
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        return (
            log.read_text(encoding="utf-8"),
            calls.read_text(encoding="utf-8") if calls.exists() else "",
            grubenv.read_text(encoding="utf-8"),
        )

    run.grubenv = grubenv
    return run


def test_a_stored_commit_syncs_the_mirror_and_prunes(box) -> None:
    log, calls, env = box(f'echo "saved_entry=$2" > "{box.grubenv}"')
    assert env.strip() == "saved_entry=slot_b"
    assert "NOT committed" not in log
    assert "esp-sync" in calls
    assert "spatiumddi-image-prune.service" in calls


def test_a_commit_grub_never_stored_is_not_a_commit(box) -> None:
    # The read-only ESP: grub-editenv fails inside grub-set-default, which
    # still exits 0 (the case #5962 reproduced live).
    log, calls, env = box(
        "echo \"grub-editenv: error: cannot open 'grubenv': Read-only file system\" >&2; exit 0"
    )
    assert env.strip() == "saved_entry=slot_a"
    assert "slot NOT committed" in log
    assert "grubenv names slot_a, not slot_b" in log
    assert "esp-sync" not in calls
    assert "image-prune" not in calls


def test_a_failing_grub_set_default_is_still_not_a_commit(box) -> None:
    log, calls, _ = box("exit 1")
    assert "slot NOT committed" in log
    assert "image-prune" not in calls
    assert "esp-sync" not in calls


def test_an_incompletely_written_slot_is_never_committed(box) -> None:
    """#6071 — picked in the GRUB menu by hand and it came up: still not the
    default until an upgrade writes it completely."""
    box.grubenv.write_text("saved_entry=slot_a\nspatium_incomplete_b=1\n", encoding="utf-8")
    _log, calls, env = box(f'echo "saved_entry=$2" > "{box.grubenv}"')
    assert "saved_entry=slot_a" in env
    assert calls == ""
