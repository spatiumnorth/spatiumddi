"""``spatiumddi-degraded-boot`` — a mirrored appliance that starts from one disk (#5713).

The script is EXECUTED against stubbed host tools: the failure it prevents is
invisible to review (an array nobody starts, an ESP nobody mounts), and a
grep of the source proves nothing about it.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "appliance/mkosi.extra/usr/local/bin/spatiumddi-degraded-boot"
UNIT = REPO / "appliance/mkosi.extra/etc/systemd/system/spatiumddi-degraded-boot.service"
POSTINST = REPO / "appliance/mkosi.postinst"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")

MDSTAT = """Personalities : [raid1]
md126 : inactive vda4[1](S)
      8380416 blocks super 1.2

md127 : active raid1 vda5[1]
      8380416 blocks super 1.2 [2/1] [_U]

unused devices: <none>
"""


def _stub(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _run(tmp_path: Path, *, mdstat: str, names: dict[str, str], mounted: bool,
         esp: str = "", esp2: str = "", mount_ok: bool = True, late: bool = False):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls"
    calls.touch()
    (tmp_path / "mdstat").write_text(mdstat)
    esp_dir = tmp_path / "efi"
    # mdadm --detail --export /dev/mdN -> MD_NAME=host:<name>; --run logs.
    cases = "\n".join(f'  /dev/{md}) echo "MD_NAME=host:{n}";;' for md, n in names.items())
    _stub(bindir / "mdadm", f'''
if [ "$1" = "--detail" ]; then case "$3" in
{cases}
esac; echo "MD_UUID=aaaa:bbbb"; exit 0; fi
if [ "$1" = "--examine" ]; then echo "MD_UUID=aaaa:bbbb"; exit 0; fi
echo "mdadm $*" >> "{calls}"
''')
    _stub(bindir / "mountpoint", f'exit {0 if mounted else 1}')
    _stub(bindir / "blkid", f'''
case "$2" in
  TYPE=linux_raid_member) {"echo /dev/sdb4" if late else "exit 0"};;
  ESP)  [ -n "{esp}" ] && echo "{esp}" || exit 2;;
  ESP2) [ -n "{esp2}" ] && echo "{esp2}" || exit 2;;
esac
''')
    _stub(bindir / "mount", f'echo "mount $*" >> "{calls}"; exit {0 if mount_ok else 1}')
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "SPATIUM_MDSTAT": str(tmp_path / "mdstat"),
        "SPATIUM_ESP_DIR": str(esp_dir),
        "SPATIUM_LOG_DIR": str(tmp_path / "log"),
    }
    proc = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    return proc, calls.read_text().splitlines()


def test_the_other_slots_idle_array_is_started(tmp_path: Path) -> None:
    proc, calls = _run(tmp_path, mdstat=MDSTAT, names={"md126": "root_A"}, mounted=True)
    assert proc.returncode == 0
    assert calls == ["mdadm --run /dev/md126"]


def test_an_array_whose_other_member_is_just_slow_is_not_run_degraded(tmp_path: Path) -> None:
    # Both disks are present; udev has not assembled the second member yet.
    proc, calls = _run(tmp_path, mdstat=MDSTAT, names={"md126": "root_A"}, mounted=True, late=True)
    assert proc.returncode == 0
    assert calls == []


def test_active_arrays_are_left_alone(tmp_path: Path) -> None:
    proc, calls = _run(
        tmp_path, mdstat=MDSTAT.replace("md126 : inactive", "md126 : active"),
        names={}, mounted=True,
    )
    assert proc.returncode == 0
    assert calls == []


def test_a_foreign_inactive_array_is_not_ours_to_run(tmp_path: Path) -> None:
    proc, calls = _run(tmp_path, mdstat=MDSTAT, names={"md126": "scratch"}, mounted=True)
    assert proc.returncode == 0
    assert calls == []


def test_esp2_is_mounted_when_no_esp_is(tmp_path: Path) -> None:
    proc, calls = _run(tmp_path, mdstat="", names={}, mounted=False, esp2="/dev/vda2")
    assert proc.returncode == 0
    assert len(calls) == 1 and calls[0].startswith("mount ")
    assert calls[0].endswith("/dev/vda2 " + str(tmp_path / "efi"))


def test_an_unmounted_esp_that_exists_is_left_to_fstab(tmp_path: Path) -> None:
    proc, calls = _run(
        tmp_path, mdstat="", names={}, mounted=False, esp="/dev/sda2", esp2="/dev/sdb2"
    )
    assert proc.returncode == 0
    assert calls == []


def test_nothing_happens_on_a_healthy_install(tmp_path: Path) -> None:
    proc, calls = _run(tmp_path, mdstat=MDSTAT.replace("inactive", "active"),
                       names={}, mounted=True, esp2="/dev/sdb2")
    assert proc.returncode == 0
    assert calls == []


def test_a_failing_mount_never_fails_the_boot(tmp_path: Path) -> None:
    proc, _calls = _run(
        tmp_path, mdstat="", names={}, mounted=False, esp2="/dev/vda2", mount_ok=False
    )
    assert proc.returncode == 0


def test_the_unit_runs_before_firstboot_and_is_enabled() -> None:
    unit = UNIT.read_text()
    assert "After=local-fs.target" in unit
    assert "Before=spatiumddi-firstboot.service" in unit
    post = POSTINST.read_text()
    assert "spatiumddi-degraded-boot.service" in post
    assert re.search(r'chmod 0755 "\$BUILDROOT/usr/local/bin/spatiumddi-degraded-boot"', post)


# #6336 — a restart during a fresh mirror's first resync leaves the other
# slot's array auto-read-only, where md waits for a first write that may be
# months away.
PENDING = """Personalities : [raid1]
md127 : active (auto-read-only) raid1 vda5[0] vdb5[1]
      8379392 blocks super 1.2 [2/2] [UU]
      \tresync=PENDING

md126 : active (auto-read-only) raid1 vda4[0] vdb4[1]
      8379392 blocks super 1.2 [2/2] [UU]

md125 : active raid1 vda6[0] vdb6[1]
      49509312 blocks super 1.2 [2/2] [UU]
      \tresync=DELAYED

unused devices: <none>
"""


def test_a_resync_waiting_for_a_first_write_is_resumed(tmp_path: Path) -> None:
    proc, calls = _run(
        tmp_path, mdstat=PENDING, mounted=True,
        names={"md127": "root_B", "md126": "root_A", "md125": "var"},
    )
    assert proc.returncode == 0
    assert calls == ["mdadm --readwrite /dev/md127"]


def test_a_foreign_pending_array_is_left_alone(tmp_path: Path) -> None:
    proc, calls = _run(tmp_path, mdstat=PENDING, mounted=True, names={"md127": "scratch"})
    assert proc.returncode == 0
    assert calls == []
