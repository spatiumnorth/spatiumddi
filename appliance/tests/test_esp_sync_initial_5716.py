"""#5716 — the installer's initial ESP2 sync always failed.

Two causes: the installer unmounted ESP2 twice (the second umount failed
"not mounted"), and spatiumddi-esp-sync redirected stderr into a log file
whose directory does not exist in the installer chroot, which fails the
redirection and so the mount. Post-install verification also never
looked at the second ESP, so it said "all checks passed".

The esp-sync tests EXECUTE the script against stubbed blkid / mount /
rsync, run unprivileged.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_esp_sync_initial_5716.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from _installer_source import CODE

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")

SYNC = (
    Path(__file__).resolve().parents[1]
    / "mkosi.extra/usr/local/bin/spatiumddi-esp-sync"
)


def _run_sync(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    root = tmp_path / "root"
    (root / "boot/efi/grub").mkdir(parents=True)
    (root / "boot/efi/grub/grub.cfg").write_text("menuentry x {}\n")
    # NOTE: no var/log/spatiumddi — the installer chroot has none.
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in {
        "blkid": "echo /dev/null",
        "mountpoint": "exit 1",
        "umount": "exit 0",
        # The "mount" stub copies nothing; it only proves it was reached.
        "mount": f'echo "$@" >> "{tmp_path}/mount.calls"; exit 0',
        "rsync": f'echo "$@" >> "{tmp_path}/rsync.calls"; exit 0',
        "sync": "exit 0",
    }.items():
        (bin_ / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_ / name).chmod(0o755)
    # [ -b /dev/null ] is false and /dev/null is no block device; swap the
    # block-device test for an existence test so the stub label resolves.
    script = tmp_path / "esp-sync"
    script.write_text(SYNC.read_text().replace('[ ! -b "$ESP2" ]', '[ ! -e "$ESP2" ]'))
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
    return subprocess.run(
        ["bash", str(script), "--install-root", str(root), *args],
        capture_output=True,
        text=True,
        env=env,
    )


def test_sync_survives_a_missing_log_directory(tmp_path: Path) -> None:
    r = _run_sync(tmp_path)
    assert r.returncode == 0, r.stderr
    # It got as far as mounting ESP2 and copying.
    assert (tmp_path / "mount.calls").exists()
    assert (tmp_path / "rsync.calls").exists()
    # ...and created the log directory it wants to write to.
    assert (tmp_path / "root/var/log/spatiumddi/esp-sync.log").exists()


def test_sync_falls_back_when_the_log_cannot_be_written(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "var/log").mkdir(parents=True)
    # A FILE where the directory should be: mkdir -p cannot succeed.
    (root / "var/log/spatiumddi").write_text("")
    r = _run_sync(tmp_path)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "rsync.calls").exists()


def test_a_same_size_change_still_reaches_the_second_esp(tmp_path: Path) -> None:
    """#6071: grubenv never changes size and FAT keeps mtimes to 2 s, so both
    the copy and the check have to compare content."""
    assert _run_sync(tmp_path).returncode == 0
    assert "--checksum" in (tmp_path / "rsync.calls").read_text().split()
    shutil.rmtree(tmp_path / "bin")
    shutil.rmtree(tmp_path / "root")
    (tmp_path / "rsync.calls").unlink()
    assert _run_sync(tmp_path, "--check").returncode == 0
    assert "--checksum" in (tmp_path / "rsync.calls").read_text().split()


def test_installer_unmounts_esp2_exactly_once_before_the_sync() -> None:
    i = CODE.index("Installing bootloader on the mirror member")
    blk = CODE[i : CODE.index("Cloning root_A", i)]
    assert blk.count('umount "$MOUNT/boot/efi2"') == 1
    assert blk.index('umount "$MOUNT/boot/efi2"') < blk.index("spatiumddi-esp-sync")


def test_post_install_verification_checks_the_second_esp() -> None:
    i = CODE.index("Verifying the installed system")
    blk = CODE[i : CODE.index("all checks passed", i)]
    assert 'if [ "$MIRROR_MODE" = "yes" ]' in blk
    assert "carries grub.cfg" in blk and "/grub/grub.cfg" in blk
    assert "spatiumddi-esp-sync --install-root / --check" in blk
