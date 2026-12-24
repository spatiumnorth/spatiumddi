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
    # Not the host's: a CI runner has an ESP its test user cannot read.
    monkeypatch.setattr(mod, "GRUBENV", tmp_path / "grubenv")
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    # #6071: the incomplete-write record has its own tests.
    monkeypatch.setattr(mod, "_slot_write_incomplete", lambda slot: False)
    monkeypatch.setattr(mod, "_set_slot_incomplete", lambda part, incomplete: True)
    # The node runs slot_b; slot_a (root_a) is the one apply overwrites.
    monkeypatch.setattr(
        mod,
        "detect_active_inactive",
        lambda: (
            {"partlabel": "root_b", "device": "/dev/null", "fslabel": "root_b"},
            {"partlabel": "root_a", "device": "/dev/null", "fslabel": "root_a"},
        ),
    )
    calls: list[str] = []
    monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: calls.append("sync"))

    env = {"saved_entry": "slot_b"}
    monkeypatch.setattr(mod, "_read_grubenv_default", lambda: env["saved_entry"])
    monkeypatch.setattr(mod, "_grubenv_value", env.get)

    def fake_run(argv, **kw):
        calls.append(" ".join(argv))
        if argv[0] == "grub-set-default":
            env["saved_entry"] = argv[-1]
        return mod.subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    def failing_fetch(src, staged, *, insecure):
        calls.append("fetch")
        return 7  # an image address that answers 404

    monkeypatch.setattr(mod, "_fetch_image", failing_fetch)
    return mod, calls, env


def _args():
    return type("A", (), {"image": "https://cp/x.xz", "checksum": None,
                          "expected_sha256": None})()


def test_default_on_the_slot_being_overwritten_is_reset_before_the_fetch(slot):
    mod, calls, env = slot
    env["saved_entry"] = "slot_a"
    assert mod.cmd_apply(_args()) == 7
    setdef = [c for c in calls if "grub-set-default" in c]
    assert len(setdef) == 1 and setdef[0].endswith(" slot_b")
    assert calls.index(setdef[0]) < calls.index("fetch")
    assert "sync" in calls


def test_default_already_on_the_running_slot_is_left_alone(slot):
    mod, calls, _env = slot
    mod.cmd_apply(_args())
    assert not [c for c in calls if "grub-set-default" in c]


def test_a_failed_reset_stops_the_apply_before_anything_is_fetched(slot, monkeypatch):
    mod, calls, env = slot
    env["saved_entry"] = "slot_a"

    def boom(argv, **kw):
        raise FileNotFoundError("grub-set-default")

    monkeypatch.setattr(mod.subprocess, "run", boom)
    assert mod.cmd_apply(_args()) == 3
    assert "fetch" not in calls


# #5971 — a "Set as default" that lands while the apply is already running.


def _fake_write(mod, monkeypatch, on_write=lambda: None):
    """Let cmd_apply's xz | dd and every step after it succeed, doing nothing."""

    class Pipe:
        def close(self):
            pass

    class Proc:
        returncode = 0
        stdout = stdin = Pipe()

        def __init__(self, argv, **kw):
            if argv[0] == "xz":
                on_write()

        def wait(self):
            return 0

    monkeypatch.setattr(mod.subprocess, "Popen", Proc)
    monkeypatch.setattr(mod, "_paced_copy", lambda src, dst: 0)
    monkeypatch.setattr(mod, "slot_release_fields", lambda slot: {})
    monkeypatch.setattr(mod, "sync_slot_versions", lambda: {})
    monkeypatch.setattr(mod, "_relabel_slot_filesystem", lambda *a: True)
    monkeypatch.setattr(mod, "_blkid_uuid", lambda dev: None)
    monkeypatch.setattr(mod, "_parent_disk", lambda dev: dev)
    monkeypatch.setattr(mod, "_patch_grub_cfg_slot_uuid", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_refresh_baked_images", lambda dev: None)


def test_a_default_set_during_a_download_that_fails_is_undone(slot, monkeypatch):
    mod, _calls, env = slot

    def fetch(src, staged, *, insecure):
        env["saved_entry"] = "slot_a"
        raise OSError("the download broke")

    monkeypatch.setattr(mod, "_fetch_image", lambda src, staged, *, insecure: 0)
    args = _args()
    args.checksum = "https://cp/x.sha256"
    monkeypatch.setattr(mod, "fetch_to", lambda src, dst, **kw: fetch(src, dst, insecure=False))
    with pytest.raises(OSError):
        mod.cmd_apply(args)
    assert env["saved_entry"] == "slot_b"


@pytest.mark.parametrize("when", ["download", "write"])
def test_a_default_set_during_the_apply_does_not_survive_it(slot, monkeypatch, when):
    mod, _calls, env = slot
    at_write: list[str] = []

    def fetch(src, staged, *, insecure):
        if when == "download":
            env["saved_entry"] = "slot_a"
        return 0

    def on_write():
        at_write.append(env["saved_entry"])
        if when == "write":
            env["saved_entry"] = "slot_a"

    monkeypatch.setattr(mod, "_fetch_image", fetch)
    _fake_write(mod, monkeypatch, on_write)
    assert mod.cmd_apply(_args()) == 0
    # Undone before the first byte is written, and again after the write.
    assert at_write == ["slot_b"]
    assert env["saved_entry"] == "slot_b"


def test_a_default_set_after_the_write_is_undone_before_next_boot_is_armed(slot, monkeypatch):
    mod, _calls, env = slot
    monkeypatch.setattr(mod, "_fetch_image", lambda src, staged, *, insecure: 0)
    _fake_write(mod, monkeypatch)

    def refresh(dev):
        env["saved_entry"] = "slot_a"

    monkeypatch.setattr(mod, "_refresh_baked_images", refresh)
    assert mod.cmd_apply(_args()) == 0
    assert env["saved_entry"] == "slot_b"


def test_an_apply_whose_slot_stays_the_default_is_not_armed(slot, monkeypatch):
    mod, _calls, env = slot
    monkeypatch.setattr(mod, "_fetch_image", lambda src, staged, *, insecure: 0)
    _fake_write(mod, monkeypatch)

    def refresh(dev):
        env["saved_entry"] = "slot_a"
        # grub-set-default now exits 0 and stores nothing.
        monkeypatch.setattr(mod.subprocess, "run", lambda argv, **kw: None)

    monkeypatch.setattr(mod, "_refresh_baked_images", refresh)
    assert mod.cmd_apply(_args()) == 3


def test_a_default_that_reads_back_unreadable_stops_the_apply(slot, monkeypatch):
    # grub-set-default exits 0 whether or not it could write grubenv.
    mod, calls, env = slot
    env["saved_entry"] = "slot_a"
    monkeypatch.setattr(mod, "_grubenv_value", lambda key: None)
    assert mod.cmd_apply(_args()) == 3
    assert "fetch" not in calls
