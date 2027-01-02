"""BIND's signed copies outlive a swap of the rendered tree (#6139, #6138),
and a serial named kept does not make later applies reload the zone (#6140).

named keeps an inline-signed zone's signed copy and its journal beside the
zone's file. A swap set them aside with the old tree and the next one deleted
them, so a start signed the zone afresh from the raw one: under an earlier
serial than it had served, and without signatures until it was done.

Scripted ``named-compilezone`` and ``rndc``; what named does with the files is
checked against a real one in ``live_signed_restart_check.py``.
"""

from __future__ import annotations

import errno
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver, _soa_serial

ZONE = "sg.test"
FILE = f"zones/{ZONE}.db"


def _bundle(
    serial: int = 5,
    www: str = "192.0.2.1",
    signed: bool = True,
    other: int = 0,
    view: str | None = None,
) -> dict[str, Any]:
    def zone(name: str, address: str, dnssec: bool) -> dict[str, Any]:
        out = {
            "name": name + ".",
            "type": "primary",
            "ttl": 3600,
            "serial": serial,
            "dnssec_enabled": dnssec,
            "update_acl": [],
            "records": [{"name": "www", "type": "A", "value": address, "ttl": 300}],
        }
        if view:
            out["view_name"] = view
        return out

    zones = [zone(ZONE, www, signed)]
    zones += [zone(f"o{i}.test", "192.0.2.9", False) for i in range(other)]
    bundle: dict[str, Any] = {
        "options": {"forwarders": [], "recursion_enabled": False},
        "tsig_keys": [],
        "zones": zones,
    }
    if view:
        bundle["views"] = [{"name": view, "match_clients": ["any"]}]
    return bundle


class Named:
    """``named-compilezone`` reads a signed copy as ``signed`` serial (None:
    named would not load the pair) with a DNSKEY set signed by ``signers``; a
    zone file reads as its own serial. Every command is kept."""

    def __init__(self, signed: int | None = 9, signers: tuple[int, ...] = (111,)):
        self.signed, self.signers = signed, signers
        self.calls: list[list[str]] = []

    def __call__(
        self, cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess:
        cmd = [str(c) for c in cmd]
        self.calls.append(cmd)
        if Path(cmd[0]).name != "named-compilezone":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        source = Path(cmd[-1])
        if "raw" in cmd:
            if self.signed is None:
                return subprocess.CompletedProcess(cmd, 1, "journal out of sync", "")
            serial = self.signed
        else:
            serial = _soa_serial(source)
        text = f"{ZONE}. 3600 IN SOA ns1.{ZONE}. admin.{ZONE}. {serial} 3600 600 86400 300\n"
        for tag in self.signers if "raw" in cmd else ():
            text += (
                f"{ZONE}. 3600 IN RRSIG DNSKEY 13 2 3600 20270101000000 "
                f"20261201000000 {tag} {ZONE}. c2ln\n"
            )
        Path(cmd[cmd.index("-o") + 1]).write_text(text)
        return subprocess.CompletedProcess(cmd, 0, "", "")


def _key(keys: Path, tag: int, ds: str = "hidden") -> None:
    """A key BIND holds for the zone: its state file and its private half. The
    tag holds dots, so the two names are spelled out."""
    stem = f"K{ZONE}.+013+{tag:05d}"
    (keys / f"{stem}.state").write_text(
        f"KSK: yes\nDNSKEYState: omnipresent\nDSState: {ds}\n"
    )
    (keys / f"{stem}.private").write_text("Private-key-format: v1.3\n")


@pytest.fixture
def named(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Named:
    stub = Named()
    keys = tmp_path / "keys"
    keys.mkdir()
    for tag in stub.signers:
        _key(keys, tag)
    monkeypatch.setattr(bind9, "DNSSEC_KEY_DIR", str(keys))
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr(bind9.subprocess, "run", stub)
    return stub


def _driver(
    state: Path, monkeypatch: pytest.MonkeyPatch, running: bool = False
) -> Bind9Driver:
    drv = Bind9Driver(state_dir=state)
    monkeypatch.setattr(drv, "daemon_running", lambda: running)
    monkeypatch.setattr(drv, "start_daemon", lambda: None)
    monkeypatch.setattr(drv, "_await_named_started", lambda: True)
    monkeypatch.setattr(drv, "_verify_zones_loaded", lambda *a, **kw: None)
    monkeypatch.setattr(drv, "_freeze_before_swap", lambda *a, **kw: {})
    monkeypatch.setattr(drv, "_signal_reload", lambda *a, **kw: True)
    return drv


def _apply(drv: Bind9Driver, bundle: dict[str, Any]) -> None:
    drv.apply_config(bundle)


def _journal(end: int) -> bytes:
    head = b";BIND LOG V9.2\n\x00"
    for value in (end - 1, 64, end, 128):
        head += value.to_bytes(4, "big")
    return head + b"\x00" * 96  # past the end offset, 128


def _signed(tree: Path, end: int = 9, file: str = FILE) -> dict[str, int]:
    """named signed the zone in ``tree``: its copy, its journal, and the raw
    zone's own journal."""
    for suffix, data in (
        (".signed", b"signed"),
        (".signed.jnl", _journal(end)),
        (".jbk", b"raw journal"),
    ):
        (tree / (file + suffix)).write_bytes(data)
    return {s: (tree / (file + s)).stat().st_ino for s in (".signed", ".signed.jnl")}


def _inodes(tree: Path, file: str = FILE) -> dict[str, int]:
    return {
        s: (tree / (file + s)).stat().st_ino
        for s in (".signed", ".signed.jnl", ".jbk")
        if (tree / (file + s)).exists()
    }


@pytest.mark.parametrize("running", [True, False])
def test_the_signed_copy_stays_through_every_swap(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch, running: bool
) -> None:
    drv = _driver(tmp_path, monkeypatch, running)
    _apply(drv, _bundle())
    live = tmp_path / "rendered"
    files = _signed(live)
    # Two applies that leave this zone alone: the second deletes the tree the
    # first one set aside.
    _apply(drv, _bundle(other=1))
    _apply(drv, _bundle(other=2))
    # The same files, not copies, and not the raw zone's journal.
    assert _inodes(live) == files


def test_a_zone_of_a_view_keeps_its_own_copy(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle(view="v1"))
    live = tmp_path / "rendered"
    file = f"zones/v1/{ZONE}.db"
    files = _signed(live, file=file)
    _apply(drv, _bundle(view="v1", other=1))
    assert _inodes(live, file) == files


def test_an_unsigned_zone_takes_no_signed_copy(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    _apply(drv, _bundle(signed=False))
    assert _inodes(tmp_path / "rendered") == {}


def test_a_pair_named_would_not_load_is_left_behind(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered", end=40)
    named.signed = None
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == {}
    # Signed from the raw zone, and served past what the journal ends at.
    assert _soa_serial(tmp_path / "rendered" / FILE) == 40


def test_a_zone_seen_unsigned_is_signed_again_at_a_start(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    drv.note_zone_signatures(ZONE, None, False)
    # A new driver: what the watch saw is on disk.
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == {}
    drv.note_zone_signatures(ZONE, None, True)
    files = _signed(tmp_path / "rendered")
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == files


def test_a_dnskey_set_the_parent_cannot_follow_is_signed_again(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A KSK whose DS the parent may hold does not sign the DNSKEY set
    (#6011): a start mended that, and still has to."""
    for tag in (111, 222):
        _key(tmp_path / "keys", tag, "omnipresent")
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    files = _signed(tmp_path / "rendered")
    named.signers = (111, 222)
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == files
    named.signers = (222,)
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == {}


def test_a_copy_signed_by_a_key_that_is_gone_is_signed_again(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    """named cannot bring such a copy up to date, so it would serve the old
    records for good."""
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    (tmp_path / "keys" / f"K{ZONE}.+013+00111.private").unlink()
    _apply(drv, _bundle(www="192.0.2.2"))
    assert _inodes(tmp_path / "rendered") == {}


def test_a_copy_without_a_signed_dnskey_set_is_signed_again(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    named.signers = ()
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == {}


def test_a_journal_cut_short_is_left_behind(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    """named loads a journal cut inside its last transaction and applies half
    of it, so it is not asked."""
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    journal = tmp_path / "rendered" / (FILE + ".signed.jnl")
    os.truncate(journal, 90)  # its header says it ends at 128
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == {}


def test_a_copy_left_in_the_previous_tree_is_taken_and_moved_forward(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What a release before this one leaves: the copy in ``rendered.prev``,
    and beside the live zone only a journal named wrote after the swap."""
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _apply(drv, _bundle(other=1))
    live, prev = tmp_path / "rendered", tmp_path / "rendered.prev"
    files = _signed(prev, end=9)
    (live / (FILE + ".signed.jnl")).write_bytes(_journal(12))
    named.calls.clear()
    _apply(drv, _bundle(other=1))
    assert _inodes(live) == files
    assert ["signing", "-serial", "13", ZONE] in [c[-4:] for c in named.calls]


def test_no_space_for_the_copy_does_not_stop_the_apply(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    link = os.link

    def full(src: Any, dst: Any, **kw: Any) -> None:
        # The signed copy is placed; its journal is not.
        if ".signed.jnl" in str(dst):
            raise OSError(errno.ENOSPC, "No space left on device")
        link(src, dst, **kw)

    def no_copy(src: Any, dst: Any, **kw: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(bind9.os, "link", full)
    monkeypatch.setattr(bind9.shutil, "copyfile", no_copy)
    _apply(drv, _bundle(www="192.0.2.2"))
    live = tmp_path / "rendered"
    assert "192.0.2.2" in (live / FILE).read_text()
    # Both or neither: half a pair would not load.
    assert _inodes(live) == {}


def test_a_start_reads_the_tree_a_boot_hold_set_aside(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    files = _signed(tmp_path / "rendered")
    (tmp_path / "rendered").rename(tmp_path / "rendered.held")
    _apply(drv, _bundle())
    assert _inodes(tmp_path / "rendered") == files


# ── #6140 ────────────────────────────────────────────────────────────────


def _kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, serial: int) -> Bind9Driver:
    """A live zone named serves at ``serial``, later than the control plane's."""
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle(signed=False))
    assert bind9._set_rendered_serial(tmp_path / "rendered" / FILE, serial)
    return drv


@pytest.mark.parametrize(
    ("bundle", "live", "changed", "serial"),
    [
        # Nothing but the serial differs: the live one is kept.
        (_bundle(signed=False, other=1), 9, False, 9),
        # Past 2**32 the live serial is still the later one (RFC 1982).
        (_bundle(signed=False, serial=2**32 - 2), 3, False, 3),
        # A record changed: the render stands, and the zone is reloaded.
        (_bundle(signed=False, www="192.0.2.2"), 9, True, 5),
        # The control plane has passed the kept serial.
        (_bundle(signed=False, serial=20), 9, True, 20),
    ],
)
def test_a_serial_alone_does_not_make_a_zone_changed(
    tmp_path: Path,
    named: Named,
    monkeypatch: pytest.MonkeyPatch,
    bundle: dict[str, Any],
    live: int,
    changed: bool,
    serial: int,
) -> None:
    drv = _kept(tmp_path, monkeypatch, live)
    drv.render(bundle)
    drv.validate()
    differing = bind9._zones_differing(tmp_path / "rendered.new", tmp_path / "rendered")
    assert differing is not None
    assert ((ZONE, None) in differing) is changed
    assert _soa_serial(tmp_path / "rendered.new" / FILE) == serial


def test_a_serial_that_cannot_be_written_leaves_the_render(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    drv = _kept(tmp_path, monkeypatch, 9)
    drv.render(_bundle(signed=False))

    def full(path: Path, data: bytes) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(bind9, "_write_new_inode", full)
    drv.validate()
    assert _soa_serial(tmp_path / "rendered.new" / FILE) == 5


def test_a_start_does_not_read_a_zone_the_render_did_not_change(
    tmp_path: Path, named: Named, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The carried copy is past the raw file's serial as a rule, so every signed
    zone of a start gets here: two reads of each would be paid for nothing."""
    drv = _driver(tmp_path, monkeypatch)
    _apply(drv, _bundle())
    _signed(tmp_path / "rendered")
    named.calls.clear()
    _apply(drv, _bundle())
    assert _soa_serial(tmp_path / "rendered" / FILE) == 9
    read = [c for c in named.calls if "raw" not in c and "-o" in c]
    assert read == []
