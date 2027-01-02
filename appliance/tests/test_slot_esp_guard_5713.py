"""A slot write that cannot land is an error, not "done" (#5713).

grubenv lives on the ESP. On a mirrored install that lost its first disk
nothing was mounted at /boot/efi: grub-editenv could not create its temp file
yet exited 0, ``spatium-upgrade-slot rollback`` printed a saved_entry it had
invented (the reader's default) and exited 0, and the next boot took the same
slot. The tool now refuses without the ESP mounted, and reads grubenv back
after every write.
"""

from __future__ import annotations

import importlib.util
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pytest

BIN = Path(__file__).parent.parent / "mkosi.extra" / "usr" / "local" / "bin"

SLOT_A = {"device": "/dev/md/root_a", "uuid": "a", "partlabel": "root_a", "fslabel": ""}
SLOT_B = {"device": "/dev/md/root_b", "uuid": "b", "partlabel": "root_b", "fslabel": ""}


@pytest.fixture
def cli(monkeypatch, tmp_path):
    loader = SourceFileLoader("spatium_upgrade_slot_5713", str(BIN / "spatium-upgrade-slot"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mod, "detect_active_inactive", lambda: (SLOT_B, SLOT_A))
    monkeypatch.setattr(mod, "_recopy_slot_images_for_switch", lambda _s: None)
    monkeypatch.setattr(mod, "_sync_mirror_esp", lambda: None)
    return mod


class Host:
    """A fake grub-set-default / grub-reboot / grub-editenv over one dict."""

    def __init__(self, mod, monkeypatch, *, mounted: bool, writes: bool) -> None:
        self.env = {"saved_entry": "slot_b"}
        self.writes = writes
        self.calls: list[list[str]] = []
        monkeypatch.setattr(mod.os.path, "ismount", lambda p: mounted)
        monkeypatch.setattr(mod.subprocess, "run", self.run)

    def run(self, cmd, **kw):
        self.calls.append(cmd)
        name = Path(cmd[0]).name
        if name == "grub-set-default" and self.writes:
            self.env["saved_entry"] = cmd[-1]
        elif name == "grub-reboot" and self.writes:
            self.env["next_entry"] = cmd[-1]
        elif name == "grub-editenv":
            out = "".join(f"{k}={v}\n" for k, v in self.env.items())
            return subprocess.CompletedProcess(cmd, 0, out, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")  # exit 0 either way

    def wrote(self) -> bool:
        return any(Path(c[0]).name in ("grub-set-default", "grub-reboot") for c in self.calls)


@pytest.mark.parametrize(
    "command, args",
    [
        ("cmd_rollback", SimpleNamespace()),
        ("cmd_set_default", SimpleNamespace(slot="a")),
        ("cmd_set_next_boot", SimpleNamespace(slot="a")),
    ],
)
def test_no_esp_is_refused_and_nothing_is_written(cli, monkeypatch, capsys, command, args):
    host = Host(cli, monkeypatch, mounted=False, writes=False)
    assert getattr(cli, command)(args) != 0
    assert not host.wrote()
    assert "/boot/efi is not mounted" in capsys.readouterr().err


@pytest.mark.parametrize(
    "command, args",
    [
        ("cmd_rollback", SimpleNamespace()),
        ("cmd_set_default", SimpleNamespace(slot="a")),
        ("cmd_set_next_boot", SimpleNamespace(slot="a")),
    ],
)
def test_a_write_that_did_not_land_is_an_error(cli, monkeypatch, capsys, command, args):
    # The tools exit 0 and write nothing: the read-back has to catch it.
    host = Host(cli, monkeypatch, mounted=True, writes=False)
    assert getattr(cli, command)(args) == 3
    assert host.wrote()
    assert "nothing was changed" in capsys.readouterr().err


def test_a_landed_rollback_succeeds(cli, monkeypatch):
    host = Host(cli, monkeypatch, mounted=True, writes=True)
    assert cli.cmd_rollback(SimpleNamespace()) == 0
    assert host.env["saved_entry"] == "slot_a"


def test_a_landed_set_next_boot_succeeds(cli, monkeypatch):
    host = Host(cli, monkeypatch, mounted=True, writes=True)
    assert cli.cmd_set_next_boot(SimpleNamespace(slot="a")) == 0
    assert host.env["next_entry"] == "slot_a"
