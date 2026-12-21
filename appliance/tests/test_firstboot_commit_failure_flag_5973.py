"""A commit that cannot land after the migrations ran flags the node (#5973).

The reboot that follows returns to the previous slot, whose api may not start on
the newer schema, so the operator has to see it on Fleet first. Runs the real
``commit_slot_if_healthy`` and ``record_control_not_converged`` under ``sh``.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from test_firstboot_slot_commit_readback_5962 import SHELL, _function, _stub


@pytest.mark.parametrize(
    ("stores", "released", "migrated", "flagged"),
    [
        (False, 1, True, True),
        (False, 1, False, False),  # nothing migrated: the revert is safe
        (False, 0, True, False),  # a member: it released no control chart
        (True, 1, True, False),  # the commit landed
    ],
)
def test_the_flag_follows_an_unstored_commit(
    tmp_path: Path, stores: bool, released: int, migrated: bool, flagged: bool
) -> None:
    efi = tmp_path / "efi"
    (efi / "grub").mkdir(parents=True)
    grubenv = efi / "grub" / "grubenv"
    grubenv.write_text("saved_entry=slot_a\n", encoding="utf-8")
    cmdline = tmp_path / "cmdline"
    cmdline.write_text("root=UUID=1111-2222 ro\n", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "blkid", "echo /dev/sda3")
    _stub(bindir, "grub-editenv", f'cat "{grubenv}"')
    _stub(bindir, "systemctl", "exit 0")
    _stub(
        bindir,
        "grub-set-default",
        f'echo "saved_entry=$2" > "{grubenv}"' if stores else "exit 0",
    )
    flag = tmp_path / "control-plane-not-converged"
    commit = (
        _function("commit_slot_if_healthy")
        .replace("/boot/efi", str(efi))
        .replace("/proc/cmdline", str(cmdline))
        .replace("/usr/local/bin/spatiumddi-esp-sync", str(bindir / "esp-sync"))
    )
    script = "\n".join(
        [
            "set -eu",
            f'LOG="{tmp_path / "firstboot.log"}"',
            f'CONTROL_NOT_CONVERGED_FILE="{flag}"',
            f"CONTROL_CHART_RELEASED={released}",
            "CONTROL_MIGRATE_SEEN=0",
            "SPATIUMDDI_VERSION=1.1.1",
            f"control_migrate_ran() {{ {'true' if migrated else 'false'}; }}",
            "root_dev_partlabel() { echo root_b; }",
            _function("record_control_not_converged"),
            commit,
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
    assert flag.exists() is flagged
    if flagged:
        record = json.loads(flag.read_text(encoding="utf-8"))
        assert record["version"] == "1.1.1"
        assert "Approve trial" in record["detail"]
