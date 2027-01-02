"""An apply has the slots to itself, and needs the ESP (#5967, #5971).

A switch of grub's default or next boot that lands while the other slot is being
written would have a power loss boot a half-written root. The api refuses one
once the node reports its apply; the console, a shell and a request fired just
before that report do not go through it, so the tool refuses it itself.
"""

from __future__ import annotations

import fcntl
import importlib.util
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
    / "spatium-upgrade-slot"
)

SWITCHES = [["set-default", "slot_b"], ["set-next-boot", "slot_b"], ["rollback"]]


@pytest.fixture()
def cli(tmp_path, monkeypatch):
    loader = SourceFileLoader("spatium_upgrade_slot_5971_lock", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "_OP_LOCK", tmp_path / "slot.lock", raising=False)
    monkeypatch.setattr(mod, "_OP_LOCK_WAIT_S", 0, raising=False)
    monkeypatch.setattr(mod, "_esp_mounted", lambda: True)
    ran: list[str] = []
    for name in ("cmd_apply", "cmd_set_default", "cmd_set_next_boot", "cmd_rollback"):
        monkeypatch.setattr(mod, name, lambda _args, name=name: ran.append(name) or 0)

    def call(*argv: str) -> int:
        monkeypatch.setattr(mod.sys, "argv", ["spatium-upgrade-slot", *argv])
        return mod.main()

    return mod, call, ran


@pytest.mark.parametrize("argv", SWITCHES, ids=lambda a: a[0])
def test_a_switch_is_refused_while_an_apply_runs(cli, monkeypatch, argv):
    mod, call, ran = cli
    inner: list[int] = []
    monkeypatch.setattr(mod, "cmd_apply", lambda _args: inner.append(call(*argv)) or 0)
    assert call("apply", "/x.xz") == 0
    assert inner == [3] and ran == []
    # The apply is over: the runner's own set-next-boot, and any other, go through.
    assert call(*argv) == 0
    assert len(ran) == 1


def test_an_apply_does_not_start_during_a_switch(cli):
    mod, call, ran = cli
    with open(mod._OP_LOCK, "a") as held:
        fcntl.flock(held, fcntl.LOCK_SH)
        assert call("apply", "/x.xz") == 3
        assert ran == []
        # Two switches fired by one heartbeat still both run.
        assert call("set-default", "slot_b") == 0
    assert call("apply", "/x.xz") == 0


def test_a_lock_that_cannot_be_opened_blocks_nothing(cli, tmp_path, monkeypatch):
    mod, call, ran = cli
    monkeypatch.setattr(mod, "_OP_LOCK", tmp_path / "absent" / "slot.lock")
    assert call("rollback") == 0
    assert call("apply", "/x.xz") == 0
    assert ran == ["cmd_rollback", "cmd_apply"]


def test_an_apply_without_the_esp_writes_nothing(cli, monkeypatch, capsys):
    mod, call, ran = cli
    monkeypatch.setattr(mod, "_esp_mounted", lambda: False)
    assert call("apply", "/x.xz") == 3
    assert ran == []
    assert "not mounted" in capsys.readouterr().err
