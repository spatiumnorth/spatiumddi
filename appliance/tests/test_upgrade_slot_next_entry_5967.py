"""``apply`` disarms a one-time boot of the slot it is about to overwrite (#5967).

A staged image leaves grub's ``next_entry`` armed until the reboot. Replacing it
must clear that before anything is downloaded or written, so a restart during the
apply boots the running slot rather than the superseded or half-written one.
"""

from __future__ import annotations

import importlib.util
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
    / "spatium-upgrade-slot"
)


@pytest.fixture()
def slot(tmp_path, monkeypatch):
    loader = SourceFileLoader("spatium_upgrade_slot_5967", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "_STAGING_DIR", tmp_path / "staging")
    monkeypatch.setattr(mod, "_PROGRESS_FILE", tmp_path / "progress.json")
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    # The node runs slot_a; slot_b holds the staged image and is overwritten.
    monkeypatch.setattr(
        mod,
        "detect_active_inactive",
        lambda: (
            {"partlabel": "root_a", "device": "/dev/null"},
            {"partlabel": "root_b", "device": "/dev/null"},
        ),
    )
    grubenv = tmp_path / "grubenv"
    grubenv.touch()
    monkeypatch.setattr(mod, "GRUBENV", grubenv)
    env = {"saved_entry": "slot_a", "next_entry": "slot_b"}
    calls: list[str] = []
    monkeypatch.setattr(mod, "_grubenv_value", lambda key: env.get(key))
    monkeypatch.setattr(mod, "_read_grubenv_default", lambda: env["saved_entry"])
    monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: calls.append("sync"))

    def fake_run(argv, **kw):
        calls.append(" ".join(argv))
        if argv[0] == "grub-editenv" and argv[2] == "unset":
            env.pop(argv[3], None)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    def fetch(src, staged, *, insecure):
        calls.append(f"fetch next_entry={env.get('next_entry')}")
        return 6  # the download does not complete

    monkeypatch.setattr(mod, "_fetch_image", fetch)
    return mod, env, calls


def _args():
    return type("A", (), {"image": "https://cp/x.xz", "checksum": None,
                          "expected_sha256": None})()


def test_next_boot_of_the_replaced_slot_is_cleared_before_the_fetch(slot):
    mod, env, calls = slot
    assert mod.cmd_apply(_args()) == 6
    assert "next_entry" not in env
    assert "fetch next_entry=None" in calls
    # The mirror member's ESP carries grubenv too.
    assert calls.index("sync") < calls.index("fetch next_entry=None")


def test_next_boot_of_the_running_slot_is_left_armed(slot):
    mod, env, _calls = slot
    env["next_entry"] = "slot_a"
    mod.cmd_apply(_args())
    assert env["next_entry"] == "slot_a"


@pytest.mark.parametrize("how", ["fails", "stores nothing"])
def test_a_next_boot_that_cannot_be_cleared_stops_the_apply(slot, monkeypatch, how):
    mod, env, calls = slot

    def fake_run(argv, **kw):
        if how == "fails":
            raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    assert mod.cmd_apply(_args()) == 3
    assert env["next_entry"] == "slot_b"
    assert not [c for c in calls if c.startswith("fetch")]
