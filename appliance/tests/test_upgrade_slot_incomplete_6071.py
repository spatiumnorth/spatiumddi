"""A slot whose image write did not finish is never offered or booted (#6071).

``apply`` records the slot in grubenv before the first byte and removes the
record last, after the write is verified. Whatever interrupts it in between
leaves the record: the slot reads ``incomplete``, every switch to it is refused
before anything is copied from it, and a switch that fails says why (#6074).
A slot with NO record (written by an older release) is unknown, not incomplete.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
    / "spatium-upgrade-slot"
)
KEY = "spatium_incomplete_b"


class Node:
    """A node running slot_a, with grubenv and the outside commands faked."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        loader = SourceFileLoader("spatium_upgrade_slot_6071", str(SCRIPT))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        self.mod = mod
        self.env = {"saved_entry": "slot_a"}
        self.readonly_esp = False
        self.dd_rc = 0
        self.arch = "amd64"
        self.probed: list[str] = []
        self.recopied: list[str] = []
        self.seen_at_write: dict[str, str | None] = {}
        self.versions = tmp_path / "slot-versions.json"
        self.failure = tmp_path / "slot-action-failure.json"
        grubenv = tmp_path / "grubenv"
        grubenv.touch()
        release = tmp_path / "release"
        release.write_text("APPLIANCE_VERSION=1.1.0\n", encoding="utf-8")
        for name, value in {
            "GRUBENV": grubenv,
            "_STAGING_DIR": tmp_path / "staging",
            "_PROGRESS_FILE": tmp_path / "progress.json",
            "_SLOT_VERSIONS_FILE": self.versions,
            "_SLOT_IMAGE_TAGS_FILE": tmp_path / "tags.json",
            "_SWITCH_FAILURE_FILE": self.failure,
            "_ACTIVE_RELEASE_FILE": release,
            "_ACTIVE_ROOT": tmp_path,
            "_OP_LOCK": tmp_path / "lock",
        }.items():
            monkeypatch.setattr(mod, name, value, raising=False)
        slots = (
            {"partlabel": "root_a", "device": "/dev/a", "fslabel": "root_a", "uuid": "1"},
            {"partlabel": "root_b", "device": "/dev/b", "fslabel": "root_b", "uuid": "2"},
        )
        monkeypatch.setattr(mod, "detect_active_inactive", lambda: slots)
        monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
        monkeypatch.setattr(mod.os, "sync", lambda: None)
        monkeypatch.setattr(mod, "_esp_mounted", lambda: True)
        monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: None)
        monkeypatch.setattr(mod, "host_architecture", lambda: "amd64")
        monkeypatch.setattr(mod, "slot_probe", self._probe)
        monkeypatch.setattr(mod, "_relabel_slot_filesystem", lambda *a: True)
        monkeypatch.setattr(mod, "_blkid_uuid", lambda dev: "3")
        monkeypatch.setattr(mod, "_refresh_baked_images", lambda *a, **k: None)
        monkeypatch.setattr(
            mod, "_recopy_slot_images_for_switch", lambda t: self.recopied.append(t["partlabel"])
        )
        monkeypatch.setattr(mod, "_paced_copy", lambda src, dst: 0)
        monkeypatch.setattr(mod, "_fetch_image", self._fetch)
        monkeypatch.setattr(mod.subprocess, "run", self._run)
        monkeypatch.setattr(mod.subprocess, "Popen", self._popen)

    def _fetch(self, src, staged, *, insecure):
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(b"xz")
        return 0

    def _probe(self, slot):
        self.probed.append(slot["partlabel"])
        return {"APPLIANCE_VERSION": "1.1.2", "APPLIANCE_ARCH": self.arch}, "1.1.2"

    def _run(self, argv, **kw):
        out = ""
        if argv[0] == "grub-editenv":
            verb = argv[2]
            if verb == "list":
                out = "".join(f"{k}={v}\n" for k, v in self.env.items())
            elif not self.readonly_esp:  # read-only: exit 0, nothing stored
                key, _, value = argv[3].partition("=")
                if verb == "set":
                    self.env[key] = value
                else:
                    self.env.pop(key, None)
        elif argv[0] in ("grub-set-default", "grub-reboot") and not self.readonly_esp:
            self.env["saved_entry" if argv[0] == "grub-set-default" else "next_entry"] = argv[-1]
        return subprocess.CompletedProcess(argv, 0, out, "")

    def _popen(self, argv, **kw):
        node = self

        class Proc:
            stdout = stdin = type("Pipe", (), {"close": lambda self: None})()
            returncode = node.dd_rc if argv[0] == "dd" else 0

            def wait(self):
                return self.returncode

            def poll(self):
                return self.returncode

            def kill(self):
                pass

        if argv[0] == "dd":
            self.seen_at_write = {
                "record": self.env.get(KEY),
                "sidecar": json.loads(self.versions.read_text())["slot_b"],
            }
        return Proc()

    def apply(self) -> int:
        args = type("A", (), {"image": "/x.xz", "checksum": None, "expected_sha256": None})()
        return self.mod.cmd_apply(args)

    def switch(self, cmd: str, slot: str | None = "slot_b") -> int:
        command = {
            "set-default": self.mod.cmd_set_default,
            "set-next-boot": self.mod.cmd_set_next_boot,
            "rollback": self.mod.cmd_rollback,
        }[cmd]
        return self.mod._run_switch(command, type("A", (), {"cmd": cmd, "slot": slot})())


@pytest.fixture()
def node(tmp_path, monkeypatch) -> Node:
    return Node(tmp_path, monkeypatch)


def test_the_slot_is_recorded_before_the_first_byte_and_cleared_last(node) -> None:
    assert node.apply() == 0
    assert node.seen_at_write == {"record": "1", "sidecar": "incomplete"}
    assert KEY not in node.env
    assert json.loads(node.versions.read_text())["slot_b"] == "1.1.2"


def test_a_failed_write_leaves_the_slot_incomplete(node) -> None:
    node.dd_rc = 1
    with pytest.raises(subprocess.CalledProcessError):
        node.apply()
    assert node.env[KEY] == "1"
    node.probed.clear()
    assert node.mod.sync_slot_versions()["slot_b"] == "incomplete"
    assert node.probed == []  # what the half-written slot reads is not asked


def test_an_image_for_another_architecture_stays_unbootable(node) -> None:
    node.arch = "arm64"
    assert node.apply() == 5
    assert node.env[KEY] == "1"


def test_nothing_is_written_when_the_record_cannot_be_stored(node) -> None:
    node.readonly_esp = True
    assert node.apply() == 3
    assert node.seen_at_write == {}


@pytest.mark.parametrize("cmd", ["set-default", "set-next-boot", "rollback"])
def test_a_switch_to_an_incomplete_slot_is_refused_and_copies_nothing(node, cmd) -> None:
    node.env[KEY] = "1"
    assert node.switch(cmd) == 3
    assert node.env["saved_entry"] == "slot_a"
    assert "next_entry" not in node.env
    assert node.recopied == []
    record = json.loads(node.failure.read_text())
    assert (record["action"], record["slot"]) == (cmd, "slot_b")
    assert "did not complete" in record["reason"]
    assert record["at"]


@pytest.mark.parametrize("cmd", ["set-default", "set-next-boot", "rollback"])
def test_a_slot_with_no_record_is_still_usable(node, cmd) -> None:
    """Written by an older release: unknown is not incomplete."""
    assert node.switch(cmd) == 0
    assert node.recopied == ["root_b"]
    assert node.mod.sync_slot_versions()["slot_b"] == "1.1.2"


def test_a_commit_that_does_not_land_is_recorded_until_one_does(node) -> None:
    """#6074: an ESP that takes no write."""
    node.readonly_esp = True
    assert node.switch("set-default", "slot_b") == 3
    assert "after the write" in json.loads(node.failure.read_text())["reason"]
    node.readonly_esp = False
    assert node.switch("set-default", "slot_b") == 0
    assert not node.failure.exists()


def test_a_record_on_the_running_slot_is_cleared_before_the_other_is_written(node) -> None:
    """Left there, GRUB would skip the running slot, the trial's fallback."""
    node.env["spatium_incomplete_a"] = "1"
    node.dd_rc = 1
    with pytest.raises(subprocess.CalledProcessError):
        node.apply()
    assert "spatium_incomplete_a" not in node.env
    assert node.env[KEY] == "1"


def test_the_record_outlives_every_step_grub_needs_to_boot_the_slot(node, monkeypatch) -> None:
    """A cut between the clear and the render would leave a slot that reads
    good and that grub.cfg names by the filesystem UUID it no longer has."""
    at_render: list[str | None] = []
    run = node._run

    def recording(argv, **kw):
        if argv[0] == "spatium-grub-render":
            at_render.append(node.env.get(KEY))
        return run(argv, **kw)

    monkeypatch.setattr(node.mod.subprocess, "run", recording)
    assert node.apply() == 0
    # Once with the record in place, once more to title the slot's version.
    assert at_render == ["1", None]


def test_the_mirror_spill_is_closed_when_the_record_cannot_be_stored(node, monkeypatch) -> None:
    slots = node.mod.detect_active_inactive()
    slots[1]["members"] = ["/dev/b1", "/dev/b2"]
    closed: list[str] = []
    monkeypatch.setattr(node.mod, "_xz_uncompressed_bytes", lambda p: 2)
    monkeypatch.setattr(node.mod, "_device_bytes", lambda d: 1)
    monkeypatch.setattr(node.mod, "_open_spill", lambda *a: ("/dev/mapper/x", "/dev/loop9"))
    monkeypatch.setattr(node.mod, "_close_spill", lambda loop: closed.append(loop) or True)
    node.readonly_esp = True
    assert node.apply() == 3
    assert closed == ["/dev/loop9"]
    assert node.seen_at_write == {}
