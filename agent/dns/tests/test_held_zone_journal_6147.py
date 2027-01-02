"""A zone named refuses keeps its newest records over a start (#6147).

The refused zone stays on its last good copy (#1403). Records written since the
last render are in the journal beside that file until named writes it, and the
hold took the file alone, so a start served the older records.

Scripted ``named-checkzone`` and ``named-compilezone``; what named does with
the files is checked against a real one in ``live_refused_zone_restart_check.py``.
"""

from __future__ import annotations

import errno
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver, _soa_serial
from spatium_dns_agent.sync import SyncLoop

ZONE = "held.test"
FILE = f"zones/{ZONE}.db"


def _bundle(bad: bool = False, signed: bool = False, other: int = 0) -> dict[str, Any]:
    records = [{"name": "www", "type": "A", "value": "192.0.2.10", "ttl": 300}]
    if bad:
        records.append({"name": "@", "type": "NS", "value": f"ns9.{ZONE}.", "ttl": 300})
    zones = [
        {
            "name": ZONE + ".",
            "type": "primary",
            "ttl": 3600,
            "serial": 7 if bad else 5,
            "dnssec_enabled": signed,
            "update_acl": [],
            "records": records,
        }
    ]
    for i in range(other):
        zones.append({"name": f"o{i}.test.", "type": "primary", "serial": 1, "records": []})
    return {
        "options": {"forwarders": [], "recursion_enabled": False},
        "tsig_keys": [],
        "zones": zones,
    }


def _newer(serial: int = 9) -> str:
    """The zone as named holds it: what the journal adds to the file."""
    return (
        f"{ZONE}. 3600 IN SOA ns1.{ZONE}. admin.{ZONE}. {serial} 3600 600 86400 300\n"
        f"www.{ZONE}. 300 IN A 192.0.2.99\n"
        f"late.{ZONE}. 300 IN A 192.0.2.13\n"
    )


class Named:
    """``named-checkzone`` refuses a file naming ``ns9``. ``named-compilezone
    -j`` reads a journal's text in place of the file; ``out_of_sync`` makes it
    refuse the journal. A raw read is the signed copy, at serial 12."""

    out_of_sync = False
    #: ``named-compilezone`` cannot write its output (a full disk), which it
    #: reports like a zone it refuses.
    cannot_write = False

    def __call__(self, cmd: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess:
        cmd = [str(c) for c in cmd]
        tool, source = Path(cmd[0]).name, Path(cmd[-1])
        if tool == "named-checkzone" and "ns9" in source.read_text():
            return subprocess.CompletedProcess(cmd, 1, "no address records", "")
        if tool != "named-compilezone":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if self.cannot_write:
            return subprocess.CompletedProcess(cmd, 1, "flush: disc full", "")
        journal = source.with_name(source.name + ".jnl")
        out = Path(cmd[cmd.index("-o") + 1])
        if "raw" in cmd:
            out.write_text(
                _newer(12) + f"{ZONE}. 3600 IN RRSIG DNSKEY 13 2 3600 20270101000000 "
                f"20261201000000 111 {ZONE}. c2ln\n"
            )
        elif "-j" in cmd and journal.is_file():
            if self.out_of_sync:
                return subprocess.CompletedProcess(cmd, 1, "journal out of sync", "")
            out.write_text(journal.read_text())
        else:
            out.write_text(source.read_text())
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def named(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Named:
    stub = Named()
    keys = tmp_path / "keys"
    keys.mkdir()
    stem = f"K{ZONE}.+013+00111"
    (keys / f"{stem}.state").write_text("KSK: yes\nDNSKEYState: omnipresent\nDSState: hidden\n")
    (keys / f"{stem}.private").write_text("Private-key-format: v1.3\n")
    monkeypatch.setattr(bind9, "DNSSEC_KEY_DIR", str(keys))
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr(bind9.subprocess, "run", stub)
    return stub


def _driver(state: Path, monkeypatch: pytest.MonkeyPatch, running: bool = False) -> Bind9Driver:
    # What ``ensure_layout`` does at every start.
    (state / "rendered").mkdir(exist_ok=True)
    drv = Bind9Driver(state_dir=state)
    monkeypatch.setattr(drv, "daemon_running", lambda: running)
    monkeypatch.setattr(drv, "start_daemon", lambda: None)
    monkeypatch.setattr(drv, "_await_named_started", lambda: True)
    monkeypatch.setattr(drv, "_verify_zones_loaded", lambda *a, **kw: None)
    monkeypatch.setattr(drv, "_freeze_before_swap", lambda *a, **kw: {})
    monkeypatch.setattr(drv, "_signal_reload", lambda *a, **kw: True)
    return drv


def _served(state: Path, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> Path:
    """A rendered zone that has since taken updates into its journal."""
    _driver(state, monkeypatch).apply_config(_bundle(**kw))
    live = state / "rendered" / FILE
    live.with_name(live.name + ".jnl").write_text(_newer())
    return live


def _journal_of(path: Path) -> Path:
    return path.with_name(path.name + ".jnl")


def test_a_start_stages_the_file_with_its_journal_applied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    live = _served(tmp_path, monkeypatch)

    drv = _driver(tmp_path, monkeypatch)
    drv.apply_config(_bundle(bad=True))

    assert [(h.zone, h.served) for h in drv.held_back] == [(ZONE, True)]
    assert live.read_text() == _newer()
    assert not _journal_of(live).exists()


def test_an_apply_on_a_running_named_keeps_the_journal_beside_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    live = _served(tmp_path, monkeypatch)
    before, inode = live.read_bytes(), _journal_of(live).stat().st_ino

    _driver(tmp_path, monkeypatch, running=True).apply_config(_bundle(bad=True, other=1))

    assert live.read_bytes() == before
    # The same file, so what named appends during the swap is not lost.
    assert _journal_of(live).stat().st_ino == inode

    # And the next start reads the pair.
    _driver(tmp_path, monkeypatch).apply_config(_bundle(bad=True, other=1))
    assert "192.0.2.13" in live.read_text()


def test_a_journal_that_does_not_fit_the_file_is_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    live = _served(tmp_path, monkeypatch)
    before = live.read_text()
    named.out_of_sync = True

    _driver(tmp_path, monkeypatch).apply_config(_bundle(bad=True))

    assert live.read_text() == before
    assert not _journal_of(live).exists()


def test_a_journal_is_not_dropped_when_nothing_can_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    live = _served(tmp_path, monkeypatch)
    before = live.read_text()
    named.cannot_write = True

    _driver(tmp_path, monkeypatch).apply_config(_bundle(bad=True))

    assert live.read_text() == before
    assert _journal_of(live).read_text() == _newer()


def test_a_held_signed_zone_is_numbered_past_what_was_served(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    live = _served(tmp_path, monkeypatch, signed=True)
    # A signed copy named would not load, known to have reached serial 12.
    head = b";BIND LOG V9.2\n\x00"
    for value in (11, 64, 12, 128):
        head += value.to_bytes(4, "big")
    live.with_name(live.name + ".signed.jnl").write_bytes(head)
    live.with_name(live.name + ".signed").write_bytes(b"signed")

    _driver(tmp_path, monkeypatch).apply_config(_bundle(bad=True, signed=True))

    assert "192.0.2.13" in live.read_text()
    assert _soa_serial(live) == 12


@pytest.mark.parametrize("set_aside", ["rendered.prev", "rendered.held"])
def test_a_start_with_no_live_tree_holds_on_the_one_set_aside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, set_aside: str
) -> None:
    """An agent killed between the two renames of a swap, or in a startup hold:
    ``ensure_layout`` then makes an empty ``rendered``."""
    live = _served(tmp_path, monkeypatch)
    (tmp_path / "rendered").rename(tmp_path / set_aside)

    drv = _driver(tmp_path, monkeypatch)
    drv.apply_config(_bundle(bad=True))

    assert [(h.zone, h.served) for h in drv.held_back] == [(ZONE, True)]
    assert live.read_text() == _newer()
    assert (tmp_path / set_aside / FILE).is_file()


def test_an_empty_tree_does_not_replace_the_held_one(tmp_path: Path) -> None:
    held = tmp_path / "rendered.held" / FILE
    held.parent.mkdir(parents=True)
    held.write_text("the zone's only copy")
    (tmp_path / "rendered").mkdir()
    loop = SyncLoop.__new__(SyncLoop)
    loop.cfg = type("Cfg", (), {"state_dir": tmp_path})()

    loop._set_aside_live_tree()

    assert held.read_text() == "the zone's only copy"


def test_a_tree_left_by_an_old_hold_is_not_taken_over_a_newer_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    """A start that died during a startup hold leaves ``rendered.held``. After
    later applies, a swap cut short between its renames leaves the newest zone
    in ``rendered.prev``, and the old held tree must not be served for it."""
    live = _served(tmp_path, monkeypatch)
    stale = tmp_path / "rendered.held" / FILE
    stale.parent.mkdir(parents=True)
    stale.write_text(
        f"{ZONE}. 3600 IN SOA ns1.{ZONE}. admin.{ZONE}. 2 3600 600 86400 300\n"
        f"www.{ZONE}. 300 IN A 192.0.2.1\n"
    )
    rename = Path.rename

    def cut(self: Path, target: Path) -> Path:
        if self.name == "rendered.new":
            raise KeyboardInterrupt  # the agent stops between the two renames
        return rename(self, target)

    with monkeypatch.context() as patched:
        patched.setattr(Path, "rename", cut)
        with pytest.raises(KeyboardInterrupt):
            _driver(tmp_path, monkeypatch).apply_config(_bundle(other=1))

    _driver(tmp_path, monkeypatch).apply_config(_bundle(bad=True, other=1))

    assert "192.0.2.1\n" not in live.read_text()
    assert "192.0.2.13" in live.read_text()


@pytest.mark.parametrize("links", [True, False])
def test_a_full_disk_never_lets_the_refused_file_replace_the_last_good_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, links: bool
) -> None:
    """No room to stage the last good copy: it goes in by hard link, and where
    that fails too the apply fails with the live tree untouched."""
    live = _served(tmp_path, monkeypatch)
    before, journal = live.read_bytes(), _journal_of(live).read_bytes()

    def full(*a: Any, **kw: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    drv = _driver(tmp_path, monkeypatch, running=True)
    monkeypatch.setattr(bind9, "_copy_new_inode", full)
    if links:
        drv.apply_config(_bundle(bad=True))
        assert [(h.zone, h.served) for h in drv.held_back] == [(ZONE, True)]
    else:
        monkeypatch.setattr(bind9.os, "link", full)
        with pytest.raises(Exception, match="No space left"):
            drv.apply_config(_bundle(bad=True))

    assert live.read_bytes() == before
    assert _journal_of(live).read_bytes() == journal
