"""``apply`` puts grub's default back on the running slot first (#5721).

After "Set as default" / a rollback onto the inactive slot that is not rebooted,
``saved_entry`` names the slot ``apply`` is about to overwrite. The runner must
reset it to the running slot before it downloads or writes anything, so a crash
or a failed fetch boots the release that works and the new release gets a trial
boot (``next_entry`` != ``saved_entry``).
"""

from __future__ import annotations

import importlib.util
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
    / "spatium-upgrade-slot"
)


@pytest.fixture()
def slot(tmp_path, monkeypatch):
    loader = SourceFileLoader("spatium_upgrade_slot_5721", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "_STAGING_DIR", tmp_path / "staging")
    monkeypatch.setattr(mod, "_PROGRESS_FILE", tmp_path / "progress.json")
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    # The node runs slot_b; slot_a (root_a) is the one apply overwrites.
    monkeypatch.setattr(
        mod,
        "detect_active_inactive",
        lambda: (
            {"partlabel": "root_b", "device": "/dev/null"},
            {"partlabel": "root_a", "device": "/dev/null"},
        ),
    )
    calls: list[str] = []
    monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: calls.append("sync"))

    def fake_run(argv, **kw):
        calls.append(" ".join(argv))

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    def failing_fetch(src, staged, *, insecure):
        calls.append("fetch")
        return 7  # an image address that answers 404

    monkeypatch.setattr(mod, "_fetch_image", failing_fetch)
    return mod, calls


def _args():
    return type("A", (), {"image": "https://cp/x.xz", "checksum": None,
                          "expected_sha256": None})()


def test_default_on_the_slot_being_overwritten_is_reset_before_the_fetch(slot, monkeypatch):
    mod, calls = slot
    monkeypatch.setattr(mod, "_read_grubenv_default", lambda: "slot_a")
    assert mod.cmd_apply(_args()) == 7
    setdef = [c for c in calls if "grub-set-default" in c]
    assert len(setdef) == 1 and setdef[0].endswith(" slot_b")
    assert calls.index(setdef[0]) < calls.index("fetch")
    assert "sync" in calls


def test_default_already_on_the_running_slot_is_left_alone(slot, monkeypatch):
    mod, calls = slot
    monkeypatch.setattr(mod, "_read_grubenv_default", lambda: "slot_b")
    mod.cmd_apply(_args())
    assert not [c for c in calls if "grub-set-default" in c]


def test_a_failed_reset_stops_the_apply_before_anything_is_fetched(slot, monkeypatch):
    mod, calls = slot
    monkeypatch.setattr(mod, "_read_grubenv_default", lambda: "slot_a")

    def boom(argv, **kw):
        raise FileNotFoundError("grub-set-default")

    monkeypatch.setattr(mod.subprocess, "run", boom)
    assert mod.cmd_apply(_args()) == 3
    assert "fetch" not in calls
