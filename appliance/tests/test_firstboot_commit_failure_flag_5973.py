"""A commit that cannot land after the migrations ran flags the node (#5973).

The reboot that follows returns to the previous slot, whose api may not start on
the newer schema, so the operator has to see it on Fleet first. Runs the real
``commit_slot_if_healthy`` and ``record_control_not_converged`` under ``sh``.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_firstboot_slot_commit_readback_5962 import FIRSTBOOT, SHELL, _function, _stub

UPGRADE_SLOT = FIRSTBOOT.with_name("spatium-upgrade-slot")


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
    flag = _commit(tmp_path, stores=stores, released=released, migrated=migrated)
    assert flag.exists() is flagged
    if flagged:
        record = json.loads(flag.read_text(encoding="utf-8"))
        assert record["version"] == "1.1.1"
        assert "Approve trial" in record["detail"]


def _commit(
    tmp_path: Path, *, stores: bool, released: int, migrated: bool, chart_record: bool = False
) -> Path:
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
    if chart_record:
        flag.write_text("{}", encoding="utf-8")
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
    return flag


@pytest.mark.parametrize(
    ("chart_record", "target", "esp_writable", "left"),
    [
        (False, "slot_b", True, False),  # Approve trial landed: the warning is over
        (False, "slot_b", False, True),  # it did not land either
        (False, "slot_a", True, True),  # the previous slot, not this trial
        (True, "slot_b", True, True),  # the chart never applied: still true
    ],
)
def test_approving_the_trial_clears_only_its_own_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    chart_record: bool,
    target: str,
    esp_writable: bool,
    left: bool,
) -> None:
    flag = _commit(tmp_path, stores=False, released=1, migrated=True, chart_record=chart_record)
    loader = SourceFileLoader("spatium_upgrade_slot_5973", str(UPGRADE_SLOT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    env = {"saved_entry": "slot_a" if target == "slot_b" else "slot_b"}

    def run(argv, **kw):
        if argv[0] == "grub-set-default" and esp_writable:
            env["saved_entry"] = argv[-1]
        return subprocess.CompletedProcess(argv, 0, "", "")

    slots = ({"partlabel": "root_b"}, {"partlabel": "root_a"})
    monkeypatch.setattr(mod, "_NOT_CONVERGED_FILE", flag, raising=False)
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mod, "detect_active_inactive", lambda: slots)
    monkeypatch.setattr(mod, "_esp_mounted", lambda: True)
    monkeypatch.setattr(mod, "_recopy_slot_images_for_switch", lambda _s: None)
    monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: None)
    monkeypatch.setattr(mod, "_grubenv_value", env.get)
    monkeypatch.setattr(mod.subprocess, "run", run)
    assert (mod.cmd_set_default(SimpleNamespace(slot=target)) == 0) is esp_writable
    assert flag.exists() is left


def test_approving_the_trial_after_a_put_back_clears_the_cannot_run_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#6321: firstboot left the slot on trial because its release could not run
    on the database; once the operator commits it, that warning is over."""
    flag = tmp_path / "flag"
    flag.write_text('{"version": "1.1.2", "reason": "release-cannot-run"}')
    loader = SourceFileLoader("spatium_upgrade_slot_6321", str(UPGRADE_SLOT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "_NOT_CONVERGED_FILE", flag)
    mod._clear_unstored_commit_record()
    assert not flag.exists()
