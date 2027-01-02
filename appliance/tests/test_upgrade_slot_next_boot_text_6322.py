"""``set-next-boot`` names the slot that boots next (#6322).

It printed grubenv's ``saved_entry``, the durable default, as the slot of the
next boot only. ``grub-reboot`` writes ``next_entry`` and leaves the default,
so the line named the slot that was not about to boot. The real command runs
here against a real grubenv, with the real ``grub-editenv`` and
``grub-reboot`` when the host has them.
"""

from __future__ import annotations

import argparse
import importlib.util
import shutil
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
    / "spatium-upgrade-slot"
)
REAL = shutil.which("grub-editenv") is not None and shutil.which("grub-reboot") is not None


@pytest.mark.skipif(not REAL, reason="needs grub-editenv and grub-reboot")
@pytest.mark.parametrize(("running", "default", "target"), [
    ("root_b", "slot_b", "slot_a"),
    ("root_a", "slot_a", "slot_b"),
])
def test_the_line_names_next_entry(tmp_path, monkeypatch, capsys, running, default, target):
    loader = SourceFileLoader("spatium_upgrade_slot_6322", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    was, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = was
    (tmp_path / "grub").mkdir()
    grubenv = tmp_path / "grub" / "grubenv"
    subprocess.run(["grub-editenv", str(grubenv), "create"], check=True)
    subprocess.run(["grub-editenv", str(grubenv), "set", f"saved_entry={default}"], check=True)
    inactive = "root_a" if running == "root_b" else "root_b"
    monkeypatch.setattr(mod, "GRUBENV", grubenv)
    monkeypatch.setattr(mod, "GRUB_BOOT_DIR", str(tmp_path))
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mod, "_esp_mounted", lambda: True)
    monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: None)
    monkeypatch.setattr(mod, "_recopy_slot_images_for_switch", lambda slot: None)
    monkeypatch.setattr(
        mod, "detect_active_inactive",
        lambda: ({"partlabel": running, "device": "/dev/null"},
                 {"partlabel": inactive, "device": "/dev/null"}),
    )

    assert mod.cmd_set_next_boot(argparse.Namespace(slot=target)) == 0

    out = capsys.readouterr().out
    assert f"next_entry = {target} (next boot only); saved_entry stays {default}" in out
    assert f"saved_entry now = {default} (next boot only)" not in out
