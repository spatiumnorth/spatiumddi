"""RFC 2136 records outlive an agent start and a re-render (#2850).

A third party (an AD DC, a DHCP server) adds records to a dynamic zone over
RFC 2136; named holds them in its journal and, once it dumps the zone, in its
file. Every render wrote the zone's file afresh from the bundle and the swap
set named's file and journal aside, so a record the bundle did not carry was
lost at every container start (the boot-from-cache apply) and every
structural re-render. Now each dynamic zone named may hold more of is read
back (``named-compilezone -j``) before the swap and what the control plane
does not account for is carried into the staged file.

These drive the driver with a scripted ``subprocess.run``; the live half,
against a real named, is ``live_dynamic_restart_check.py`` (run by CI in the
built image).
"""

from __future__ import annotations

import errno
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.base import HeldZone
from spatium_dns_agent.drivers.bind9 import (
    Bind9Driver,
    _carried_records,
    _may_hold_unrendered,
    _NamedZoneState,
    _read_owned,
    _soa_serial,
)

ZONE = "dyn.test"
ORIGIN = "dyn.test."


def _bundle(
    records: list[tuple[str, str, str]], dynamic: bool = True
) -> dict[str, Any]:
    return {
        "options": {"forwarders": [], "recursion_enabled": False},
        "tsig_keys": [
            {"name": "grp", "secret": "c2VjcmV0", "algorithm": "hmac-sha256"}
        ],
        "zones": [
            {
                "name": ZONE + ".",
                "type": "primary",
                "ttl": 3600,
                "serial": 5,
                "dynamic_update_enabled": dynamic,
                "update_acl": [],
                "records": [
                    {"name": n, "type": t, "value": v, "ttl": 300}
                    for n, t, v in records
                ],
            }
        ],
    }


# What named holds: the last render (www, gone, the placeholder NS and its
# glue) plus a DC's A record and SRV, at serial 9. Laid out as
# ``named-compilezone -s full`` prints it.
NAMED_STATE = (
    "dyn.test.\t3600 IN SOA\tns1.dyn.test. admin.dyn.test. 9 86400 7200 3600000 3600\n"
    "dyn.test.\t3600 IN NS\tns1.dyn.test.\n"
    "_ldap._tcp.dyn.test.\t600 IN SRV\t0 100 389 dc01.dyn.test.\n"
    "dc01.dyn.test.\t600 IN A\t10.9.9.9\n"
    "gone.dyn.test.\t300 IN A\t192.0.2.2\n"
    "ns1.dyn.test.\t3600 IN A\t127.0.0.1\n"
    "www.dyn.test.\t300 IN A\t192.0.2.1\n"
)
# The same zone as named writes it back on a freeze (serial on its own line).
NAMED_DUMP = (
    "$TTL 3600\t; 1 hour\n"
    "dyn.test.\t\tIN SOA\tns1.dyn.test. admin.dyn.test. (\n"
    "\t\t\t\t9          ; serial\n"
    "\t\t\t\t86400 7200 3600000 3600 )\n"
    "\t\t\tNS\tns1.dyn.test.\n"
    "dc01\t\t\t600\tA\t10.9.9.9\n"
)


class Named:
    """A scripted ``subprocess.run``: named-compilezone prints ``state``,
    named-checkzone accepts (unless told not to), rndc answers like a named
    that serves serial 9 until a reload makes it serve the staged file."""

    def __init__(
        self,
        state: str = NAMED_STATE,
        checkzone_ok: bool = True,
        staged_state: str | None = None,
        freeze_ok: bool = True,
        compile_ok: bool = True,
        on_freeze: Any = None,
        compile_hangs: bool = False,
    ):
        self.compile_hangs = compile_hangs
        self.freeze_ok = freeze_ok
        self.compile_ok = compile_ok
        self.on_freeze = on_freeze
        self.state = state
        # What a staged (merged) file reads back as; by default not named's.
        self.staged_state = staged_state
        self.checkzone_ok = checkzone_ok
        self.calls: list[list[str]] = []
        self.reloaded = False
        self.live: Path | None = None

    def __call__(
        self, cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess:
        cmd = list(cmd)
        self.calls.append(cmd)
        tool = Path(cmd[0]).name
        out = ""
        rc = 0
        if tool == "named-compilezone" and self.compile_hangs:
            raise subprocess.TimeoutExpired(cmd, 300)
        if tool == "named-compilezone" and not self.compile_ok:
            rc, out = 1, "dyn.test: loading from master file failed"
        elif tool == "named-compilezone":
            staged = "rendered.new" in cmd[-1]
            text = self.state
            if staged:
                text = self.staged_state or self.state.replace(
                    "gone.dyn.test.\t300 IN A\t192.0.2.2\n", ""
                )
            Path(cmd[cmd.index("-o") + 1]).write_text(text)
        elif tool == "named-checkzone":
            rc = 0 if self.checkzone_ok else 1
            out = "" if self.checkzone_ok else "dyn.test: CNAME and other data"
        elif tool == "rndc":
            verb = next(
                (c for c in cmd[1:] if not c.startswith("-") and "/" not in c), ""
            )
            if verb == "reload":
                self.reloaded = True
            if verb == "freeze":
                if not self.freeze_ok:
                    return subprocess.CompletedProcess(cmd, 1, "", "refused")
                if self.on_freeze is not None:
                    self.on_freeze()
            if verb == "zonestatus":
                serial = _soa_serial(self.live) if self.reloaded and self.live else 9
                out = f"name: {ZONE}\nserial: {serial}\n"
        return subprocess.CompletedProcess(cmd, rc, out, "")

    def tool_calls(self, tool: str) -> list[list[str]]:
        return [c for c in self.calls if Path(c[0]).name == tool]


@pytest.fixture
def driver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bind9Driver:
    monkeypatch.setattr(bind9, "_ZONE_LOAD_TIMEOUT_S", 0.0)
    monkeypatch.setattr(bind9, "_ZONE_DUMP_TIMEOUT_S", 0.0)
    monkeypatch.setattr(bind9.time, "sleep", lambda _s: None)
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    return Bind9Driver(state_dir=tmp_path)


def _previous_tree(drv: Bind9Driver, records: list[tuple[str, str, str]]) -> Path:
    """What the last apply left live: its render, promoted."""
    drv.render(_bundle(records))
    live = drv.state_dir / "rendered"
    (drv.state_dir / "rendered.new").rename(live)
    return live / "zones" / f"{ZONE}.db"


def _boot(drv: Bind9Driver, monkeypatch: pytest.MonkeyPatch) -> None:
    """No named running: the swap starts one (stubbed)."""
    monkeypatch.setattr(drv, "daemon_running", lambda: False)
    monkeypatch.setattr(drv, "start_daemon", lambda: None)
    monkeypatch.setattr(drv, "_await_named_started", lambda: False)


# ── the boot-from-cache apply (the reported failure) ─────────────────────────


def test_a_start_keeps_the_records_named_held(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The issue's sequence: named took dc01 + an SRV, the container stopped,
    and the start applies a cached bundle that lacks them. The zone named
    starts on must carry them; the record the control plane deleted (gone)
    must not come back; and the serial must move past the one named served."""
    live_file = _previous_tree(
        driver, [("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]
    )
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    named = Named()
    monkeypatch.setattr(bind9.subprocess, "run", named)
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.1")]))
    driver.swap_and_reload()

    served = live_file.read_text()
    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in served
    assert "_ldap._tcp.dyn.test. 600 IN SRV 0 100 389 dc01.dyn.test." in served
    assert "gone" not in served
    assert "www 300 IN A 192.0.2.1" in served
    assert _soa_serial(live_file) == 10
    # read back with the journal applied
    assert any("-j" in c for c in named.tool_calls("named-compilezone"))


def test_a_start_after_an_upgrade_without_a_sidecar_still_carries(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tree an older agent wrote has no ``.owned`` sidecar: the start that
    upgrades into this fix is itself the restart the issue is about."""
    live_file = _previous_tree(
        driver, [("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]
    )
    live_file.with_name(live_file.name + ".owned").unlink(missing_ok=True)
    live_file.write_text(NAMED_DUMP)
    monkeypatch.setattr(bind9.subprocess, "run", Named())
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]))
    driver.swap_and_reload()

    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in live_file.read_text()


def test_a_live_file_that_is_still_a_render_is_not_read_back(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No journal and our own render: named holds nothing else, so nothing
    is read back (a views group re-renders on every record change)."""
    _previous_tree(driver, [("www", "A", "192.0.2.1")])
    named = Named()
    monkeypatch.setattr(bind9.subprocess, "run", named)
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.2")]))
    driver.swap_and_reload()

    assert named.tool_calls("named-compilezone") == []


def test_a_static_zone_is_never_read_back(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver.render(_bundle([("www", "A", "192.0.2.1")], dynamic=False))
    live = driver.state_dir / "rendered"
    (driver.state_dir / "rendered.new").rename(live)
    (live / "zones" / f"{ZONE}.db").write_text(NAMED_DUMP)
    named = Named()
    monkeypatch.setattr(bind9.subprocess, "run", named)
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.1")], dynamic=False))
    driver.swap_and_reload()

    # Nothing is carried into a static zone (its serial may still be read
    # back, #2864, so the compilezone count is not the test).
    assert "dc01" not in (live / "zones" / f"{ZONE}.db").read_text()
    assert not (live / "zones" / f"{ZONE}.db.owned").exists()


def test_a_merge_named_refuses_holds_the_zone_back_on_named_copy(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A conflict the filters miss costs the zone this render, not its
    records: named keeps serving its own copy, reported as held back."""
    live_file = _previous_tree(driver, [("www", "A", "192.0.2.1")])
    live_file.write_text(NAMED_DUMP)
    monkeypatch.setattr(bind9.subprocess, "run", Named(checkzone_ok=False))
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.9")]))
    driver.swap_and_reload()

    assert live_file.read_text() == NAMED_STATE
    assert driver.held_back == (
        HeldZone(ZONE, None, "dyn.test: CNAME and other data", True),
    )


CROWD = "".join(f"many.dyn.test.\t600 IN A\t10.9.9.{n}\n" for n in range(1, 4))


@pytest.mark.parametrize("running", [True, False])
@pytest.mark.parametrize("old_limit", [None, 5])
def test_carried_records_over_a_lowered_limit_hold_the_zone_under_the_old_one(
    driver: Bind9Driver,
    monkeypatch: pytest.MonkeyPatch,
    old_limit: int | None,
    running: bool,
) -> None:
    """named-checkzone does not apply max-records-per-type (#3582), so the
    records only named holds are counted too. The zone keeps named's copy and
    the limit it loaded under: under the new one named would refuse the thaw
    and leave the zone frozen, then not serve it after its next start."""

    def bundle(limit: int | None) -> dict[str, Any]:
        out = _bundle([("www", "A", "192.0.2.1")])
        if limit is not None:
            out["zones"][0]["max_records_per_type"] = limit
        return out

    driver.render(bundle(old_limit))
    live = driver.state_dir / "rendered"
    (driver.state_dir / "rendered.new").rename(live)
    live_file = live / "zones" / f"{ZONE}.db"
    conf = live / "named.conf"
    before = conf.read_text()
    live_file.write_text(NAMED_DUMP)
    named = Named(state=NAMED_STATE + CROWD)
    named.live = live_file
    monkeypatch.setattr(bind9.subprocess, "run", named)
    if running:
        monkeypatch.setattr(driver, "daemon_running", lambda: True)
        monkeypatch.setattr(driver, "_sync_logging_runtime", lambda base: None)
    else:
        _boot(driver, monkeypatch)

    for _ in range(2):  # held, and said, on every apply until it is put right
        driver.render(bundle(2))
        driver.validate()
        driver.swap_and_reload()
        (held,) = driver.held_back
        assert (held.zone, held.served) == (ZONE, True)
        assert "many.dyn.test. holds 3 A records" in held.reason
        assert "keeps the old setting" in held.reason
        assert "many.dyn.test.\t600 IN A\t10.9.9.3" in live_file.read_text()
        assert conf.read_text() == before

    driver.render(bundle(3))
    driver.validate()
    driver.swap_and_reload()
    assert driver.held_back == ()
    assert "max-records-per-type 3; };" in conf.read_text()
    assert "many.dyn.test. 600 IN A 10.9.9.3" in live_file.read_text()


def test_a_start_keeps_named_serial_when_the_merge_is_what_named_served(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Restarting with nothing changed must not move the serial (#2835, D5):
    the render plus the carried records is exactly what named served."""
    records = [("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]
    live_file = _previous_tree(driver, records)
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    monkeypatch.setattr(bind9.subprocess, "run", Named(staged_state=NAMED_STATE))
    _boot(driver, monkeypatch)

    driver.render(_bundle(records))
    driver.swap_and_reload()

    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in live_file.read_text()
    assert _soa_serial(live_file) == 9


# ── a structural re-render on a running named ─────────────────────────────────


def test_a_running_re_render_freezes_and_carries_an_unchanged_zone(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The render of this zone did not change, but named took an update since
    (a journal): the swap would set the journal aside and the next start
    would lose the record. The zone is frozen, read back and reloaded with
    the record carried."""
    records = [("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]
    live_file = _previous_tree(driver, records)
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    named = Named()
    named.live = live_file
    monkeypatch.setattr(bind9.subprocess, "run", named)
    monkeypatch.setattr(driver, "daemon_running", lambda: True)
    monkeypatch.setattr(driver, "_sync_logging_runtime", lambda base: None)

    driver.render(_bundle(records))
    driver.swap_and_reload()

    rndc = [c for c in named.tool_calls("rndc")]
    assert any("freeze" in c and ZONE in c for c in rndc)
    assert any("thaw" in c and ZONE in c for c in rndc)
    served = live_file.read_text()
    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in served
    assert "gone 300 IN A 192.0.2.2" in served  # still managed: the render's own
    assert served.count("192.0.2.2") == 1
    assert _soa_serial(live_file) == 10


# ── the rules ─────────────────────────────────────────────────────────────────


def _state(lines: list[str]) -> _NamedZoneState:
    records = []
    for line in lines:
        owner, _ttl, _cls, rtype, _rd = line.split(None, 4)
        records.append((f"{owner.lower()} {rtype}", line))
    return _NamedZoneState("\n".join(lines), records, 9)


def test_what_is_carried_and_what_is_not() -> None:
    state = _state(
        [
            "dyn.test. 3600 IN SOA ns1.dyn.test. a.dyn.test. 9 1 1 1 1",
            "dyn.test. 3600 IN NS ns1.dyn.test.",
            "dyn.test. 3600 IN DNSKEY 257 3 13 AAAA",
            "DC01.dyn.test. 600 IN A 10.9.9.9",
            "gone.dyn.test. 300 IN A 192.0.2.2",
            "www.dyn.test. 300 IN A 192.0.2.99",
            "alias.dyn.test. 300 IN CNAME www.dyn.test.",
            "host.dyn.test. 300 IN A 192.0.2.7",
            "sub.dyn.test. 300 IN NS ns.elsewhere.",
        ]
    )
    staged = {
        "dyn.test. SOA",
        "dyn.test. NS",
        "www.dyn.test. A",
        "alias.dyn.test. TXT",
        "host.dyn.test. CNAME",
    }
    owned = {"dyn.test. SOA", "www.dyn.test. A", "gone.dyn.test. A"}
    lines, conflicts = _carried_records(state, ORIGIN, staged, owned)
    assert lines == [
        "DC01.dyn.test. 600 IN A 10.9.9.9",  # a third party's: carried
        "sub.dyn.test. 300 IN NS ns.elsewhere.",  # a delegation below the apex
    ]
    # gone: the control plane shipped it and stopped (deleted); www: the
    # render's value wins; SOA / apex NS / DNSKEY: the daemon's own.
    assert conflicts == ["alias.dyn.test. CNAME", "host.dyn.test. A"]


def test_without_a_sidecar_everything_the_render_lacks_is_carried() -> None:
    state = _state(["gone.dyn.test. 300 IN A 192.0.2.2"])
    lines, _ = _carried_records(state, ORIGIN, set(), None)
    assert lines == ["gone.dyn.test. 300 IN A 192.0.2.2"]


def test_the_render_writes_what_the_control_plane_owns(driver: Bind9Driver) -> None:
    driver.render(
        _bundle(
            [
                ("www", "A", "192.0.2.1"),
                ("@", "MX", "10 mail"),
                ("x.dyn.test.", "TXT", "t"),
            ]
        )
    )
    owned = _read_owned(
        driver.state_dir / "rendered.new" / "zones" / f"{ZONE}.db.owned"
    )
    assert owned == {
        "dyn.test. SOA",
        "dyn.test. NS",
        "ns1.dyn.test. A",  # the placeholder glue the render writes
        "www.dyn.test. A",
        "dyn.test. MX",
        "x.dyn.test. TXT",
    }


def test_record_ops_update_the_live_sidecar(driver: Bind9Driver) -> None:
    sidecar = _previous_tree(driver, [("www", "A", "192.0.2.1")]).with_name(
        f"{ZONE}.db.owned"
    )

    def op(kind: str, name: str, members: list | None, **rec: Any) -> dict[str, Any]:
        record = {"name": name, "type": "A", "value": "192.0.2.3", **rec}
        if members is not None:
            record["rrset"] = {"members": members}
        return {"op": kind, "zone_name": ZONE, "record": record}

    driver.note_record_op_applied(op("create", "opadd", [{"value": "192.0.2.3"}]))
    assert "opadd.dyn.test. A" in (_read_owned(sidecar) or set())
    # a per-value delete may leave other values: still owned
    driver.note_record_op_applied(
        op("delete", "opadd", None, rrset_action="delete_value")
    )
    assert "opadd.dyn.test. A" in (_read_owned(sidecar) or set())
    # the RRset's last value went: no longer the control plane's
    driver.note_record_op_applied(op("delete", "www", []))
    assert "www.dyn.test. A" not in (_read_owned(sidecar) or set())
    # never raises on a malformed op
    driver.note_record_op_applied({"op": "create", "zone_name": ZONE, "record": None})
    driver.note_record_op_applied({"op": "dnssec_rollover", "zone_name": ZONE})


def test_a_zone_without_a_sidecar_takes_no_op_note(driver: Bind9Driver) -> None:
    driver.note_record_op_applied(
        {
            "op": "create",
            "zone_name": "other.test",
            "record": {"name": "a", "type": "A"},
        }
    )
    assert not list(driver.state_dir.rglob("*.owned"))


def test_which_live_files_may_hold_more_than_a_render(tmp_path: Path) -> None:
    render = tmp_path / "r.db"
    render.write_text("$TTL 3600\n@ IN SOA ns1 admin ( 5 1 1 1 1 )\n")
    assert not _may_hold_unrendered(render)
    assert not _may_hold_unrendered(tmp_path / "missing.db")
    dump = tmp_path / "d.db"
    dump.write_text(NAMED_DUMP)
    assert _may_hold_unrendered(dump)
    carried = tmp_path / "c.db"
    carried.write_text(bind9._CARRY_MARKER + "\n" + render.read_text())
    assert _may_hold_unrendered(carried)
    (tmp_path / "r.db.jnl").write_bytes(b"j")
    assert _may_hold_unrendered(render)


# ── review findings ───────────────────────────────────────────────────────────


def test_a_held_back_render_keeps_the_live_ownership(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A render named-checkzone refuses is held on the live copy; its
    ``.owned`` must be the live one too. The refused render's would say the
    control plane gave up ``gone``, which it still serves, and the next
    render would carry ``gone`` back as a third party's for good."""
    live_file = _previous_tree(
        driver, [("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]
    )
    monkeypatch.setattr(
        bind9.subprocess,
        "run",
        lambda cmd, *a, **kw: subprocess.CompletedProcess(
            cmd, 0 if "named-checkconf" in cmd[0] else 1, "zone: no address", ""
        ),
    )
    monkeypatch.setattr(driver, "_screen_zone_batches", lambda new, targets: set())
    driver.render(_bundle([("www", "A", "192.0.2.1")]))
    driver.validate()

    assert driver.held_back and driver.held_back[0].served
    staged = driver.state_dir / "rendered.new" / "zones" / f"{ZONE}.db.owned"
    assert _read_owned(staged) == _read_owned(live_file.with_name(f"{ZONE}.db.owned"))
    assert "gone.dyn.test. A" in (_read_owned(staged) or set())


def test_an_update_after_the_candidates_were_chosen_is_carried(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The live file was a bare render with no journal when the carry set was
    chosen; an update landed before the freeze, which named then wrote out.
    The frozen zone is looked at again and carried."""
    live_file = _previous_tree(driver, [("www", "A", "192.0.2.1")])

    def update_lands() -> None:
        live_file.write_text(NAMED_DUMP)
        live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")

    named = Named(on_freeze=update_lands)
    named.live = live_file
    monkeypatch.setattr(bind9.subprocess, "run", named)
    monkeypatch.setattr(driver, "daemon_running", lambda: True)
    monkeypatch.setattr(driver, "_sync_logging_runtime", lambda base: None)

    driver.render(_bundle([("www", "A", "192.0.2.9")]))
    driver.swap_and_reload()

    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in live_file.read_text()


def test_a_refused_freeze_on_a_served_zone_holds_it_back(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """named would not freeze the zone but serves it, so it may take an
    update after the read-back that the reload would drop: the zone keeps
    named's copy this apply instead of taking the render."""
    live_file = _previous_tree(driver, [("www", "A", "192.0.2.1")])
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    named = Named(freeze_ok=False)
    named.live = live_file
    monkeypatch.setattr(bind9.subprocess, "run", named)
    monkeypatch.setattr(driver, "daemon_running", lambda: True)
    monkeypatch.setattr(driver, "_sync_logging_runtime", lambda base: None)

    driver.render(_bundle([("www", "A", "192.0.2.9")]))
    driver.swap_and_reload()

    assert live_file.read_text() == NAMED_STATE
    assert [h.reason for h in driver.held_back] == ["named refused to freeze the zone"]


def test_a_zone_that_cannot_be_read_back_is_held_on_named_copy(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail closed: when named's copy cannot be read back (here, the checker
    times out), which says nothing about the file, the zone keeps named's own
    file and journal instead of the bundle-only render."""
    live_file = _previous_tree(driver, [("www", "A", "192.0.2.1")])
    live_file.write_text(NAMED_DUMP)
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    monkeypatch.setattr(bind9.subprocess, "run", Named(compile_hangs=True))
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.9")]))
    driver.swap_and_reload()

    assert live_file.read_text() == NAMED_DUMP
    assert live_file.with_name(live_file.name + ".jnl").read_bytes() == b"journal"
    assert driver.held_back == (
        HeldZone(ZONE, None, "named's copy of the zone could not be read back", True),
    )


@pytest.mark.parametrize(
    "text",
    ["", "+dyn.test. SOA", "+dyn.test. SOA\ngarbage\n", "-www.dyn.test. A\n", "\xff\n"],
)
def test_an_empty_or_damaged_sidecar_is_unknown_not_empty(
    tmp_path: Path, text: str
) -> None:
    """Read as an empty set it would say the control plane owns nothing, and
    every record it ever deleted would be carried back."""
    sidecar = tmp_path / "z.db.owned"
    sidecar.write_bytes(text.encode("latin-1"))
    assert _read_owned(sidecar) is None


def test_the_sidecar_is_written_whole(driver: Bind9Driver) -> None:
    driver.render(_bundle([("www", "A", "192.0.2.1")]))
    zones = driver.state_dir / "rendered.new" / "zones"
    assert not list(zones.glob("*.tmp"))
    assert _read_owned(zones / f"{ZONE}.db.owned")


def test_an_op_finds_the_sidecar_whatever_the_case(driver: Bind9Driver) -> None:
    sidecar = _previous_tree(driver, [("www", "A", "192.0.2.1")]).with_name(
        f"{ZONE}.db.owned"
    )
    driver.note_record_op_applied(
        {
            "op": "create",
            "zone_name": "DYN.Test.",
            "record": {"name": "OpAdd", "type": "a", "value": "192.0.2.3"},
        }
    )
    assert "opadd.dyn.test. A" in (_read_owned(sidecar) or set())


def test_a_zone_file_named_cannot_load_is_rendered_from_the_bundle(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verdict on the file, not a failure to read it: named cannot load it
    either, so holding the zone on it would leave it unserved and fail every
    apply after. The render replaces it, as before #2850."""
    live_file = _previous_tree(driver, [("www", "A", "192.0.2.1")])
    live_file.write_text(NAMED_DUMP + "bad line here !!!\n")
    monkeypatch.setattr(bind9.subprocess, "run", Named(compile_ok=False))
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.9")]))
    driver.swap_and_reload()

    served = live_file.read_text()
    assert "bad line" not in served
    assert "www 300 IN A 192.0.2.9" in served
    assert driver.held_back == ()


def test_a_damaged_sidecar_reads_ownership_from_the_previous_render(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A torn ``.owned`` is not the upgrade's missing one: ``gone``, which
    the previous render wrote and the control plane has since deleted, must
    not come back, while the third party's dc01 still is carried."""
    live_file = _previous_tree(
        driver, [("www", "A", "192.0.2.1"), ("gone", "A", "192.0.2.2")]
    )
    sidecar = live_file.with_name(f"{ZONE}.db.owned")
    sidecar.write_text(sidecar.read_text()[:-3])
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    monkeypatch.setattr(bind9.subprocess, "run", Named())
    _boot(driver, monkeypatch)

    driver.render(_bundle([("www", "A", "192.0.2.1")]))
    driver.swap_and_reload()

    served = live_file.read_text()
    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in served
    assert "gone" not in served


def test_a_type_with_a_hyphen_is_a_valid_sidecar_line(tmp_path: Path) -> None:
    sidecar = tmp_path / "z.db.owned"
    sidecar.write_text("+dyn.test. SOA\n+x.dyn.test. NSAP-PTR\n")
    assert _read_owned(sidecar) == {"dyn.test. SOA", "x.dyn.test. NSAP-PTR"}


# ── #6445: a list that ends in half a line ──────────────────────────────────


def _op(kind: str, name: str) -> dict[str, Any]:
    record = {"name": name, "type": "A", "value": "192.0.2.3"}
    return {"op": kind, "zone_name": ZONE, "record": record}


def _render_after(
    driver: Bind9Driver,
    monkeypatch: pytest.MonkeyPatch,
    live_file: Path,
    records: list[tuple[str, str, str]],
    holds: tuple[str, ...],
    dumped: bool = False,
) -> str:
    """Boot on ``records`` while named holds www, ``holds`` and a DC's."""
    state = NAMED_STATE + "".join(
        f"{n}.dyn.test.\t300 IN A\t192.0.2.3\n" for n in holds
    )
    if dumped:
        live_file.write_text(NAMED_DUMP)
    live_file.with_name(live_file.name + ".jnl").write_bytes(b"journal")
    monkeypatch.setattr(bind9.subprocess, "run", Named(state=state))
    _boot(driver, monkeypatch)
    driver.render(_bundle(records))
    driver.swap_and_reload()
    return live_file.read_text()


WWW = [("www", "A", "192.0.2.1")]


@pytest.mark.parametrize(
    "tail",
    [
        b"+www.exa",  # a power cut in the owner
        b"+",  # after the mark alone
        b"-old.dyn.te",  # in the zone's own name
        b"+x.dyn.test. AA",  # in the type: the half line reads as a record
        b"\x00" * 12,  # NUL bytes where the data never reached the disk
    ],
)
def test_a_record_noted_behind_half_a_line_can_be_deleted(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, tail: bytes
) -> None:
    live_file = _previous_tree(driver, WWW)
    sidecar = live_file.with_name(f"{ZONE}.db.owned")
    sidecar.write_bytes(sidecar.read_bytes() + tail)

    driver.note_record_op_applied(_op("create", "api"))
    driver.note_record_op_applied(_op("create", "keep"))

    # Still known to be damaged, after further appends.
    assert _read_owned(sidecar, ORIGIN) is None
    served = _render_after(driver, monkeypatch, live_file, WWW, ("api", "keep"))
    assert "api.dyn.test." not in served
    assert "keep.dyn.test." not in served
    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in served


@pytest.mark.parametrize("emptied", [False, True])
def test_a_damaged_list_after_named_rewrote_the_zone(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, emptied: bool
) -> None:
    """A freeze writes named's dump over the render. The whole lines of the
    list still tell the third party's dc01 from what was deleted; with none
    left, nothing is carried."""
    live_file = _previous_tree(driver, WWW)
    sidecar = live_file.with_name(f"{ZONE}.db.owned")
    sidecar.write_bytes(b"" if emptied else sidecar.read_bytes() + b"+www.exa")
    driver.note_record_op_applied(_op("create", "api"))

    served = _render_after(driver, monkeypatch, live_file, WWW, ("api",), dumped=True)
    assert "api.dyn.test." not in served
    assert ("dc01" in served) is not emptied


def test_a_record_noted_in_an_emptied_list_is_not_the_whole_list(
    driver: Bind9Driver,
) -> None:
    sidecar = _previous_tree(driver, WWW).with_name(f"{ZONE}.db.owned")
    sidecar.write_bytes(b"")
    driver.note_record_op_applied(_op("create", "api"))
    assert _read_owned(sidecar, ORIGIN) is None


def test_a_short_write_on_a_full_disk_is_marked_by_the_next_note(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    live_file = _previous_tree(driver, WWW)
    sidecar = live_file.with_name(f"{ZONE}.db.owned")
    real_fsync = os.fsync

    def full_disk(fd: int) -> None:
        # Only part of the line reached the disk before it filled.
        os.ftruncate(fd, os.fstat(fd).st_size - 6)
        real_fsync(fd)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(bind9.os, "fsync", full_disk)
    driver.note_record_op_applied(_op("create", "lost"))
    monkeypatch.setattr(bind9.os, "fsync", real_fsync)
    driver.note_record_op_applied(_op("create", "api"))

    assert _read_owned(sidecar, ORIGIN) is None
    served = _render_after(driver, monkeypatch, live_file, WWW, ("api",))
    assert "api.dyn.test." not in served


@pytest.mark.parametrize(
    "glued",
    [
        "+www.exa+api.dyn.test. A",
        "++api.dyn.test. A",
        "+-api.dyn.test. A",
        "+www.dyn.test.-api.dyn.test. A",
        "+www.ex\x00\x00+api.dyn.test. A",
        "+www.example.org. A",
    ],
)
def test_a_list_glued_before_the_upgrade_reads_as_damaged(
    tmp_path: Path, glued: str
) -> None:
    sidecar = tmp_path / "z.db.owned"
    sidecar.write_text(f"+dyn.test. SOA\n{glued}\n")
    assert _read_owned(sidecar, ORIGIN) is None


def test_a_record_in_a_list_glued_before_the_upgrade_can_be_deleted(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch
) -> None:
    live_file = _previous_tree(driver, WWW)
    sidecar = live_file.with_name(f"{ZONE}.db.owned")
    sidecar.write_text(sidecar.read_text() + "+www.exa+api.dyn.test. A\n")

    served = _render_after(driver, monkeypatch, live_file, WWW, ("api",))
    assert "api.dyn.test." not in served
    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in served


def test_a_rendered_name_with_a_plus_is_no_damage(tmp_path: Path) -> None:
    """A mirror of a third party's record may be spelled so."""
    sidecar = tmp_path / "z.db.owned"
    sidecar.write_text("+dyn.test. SOA\n+a+b.dyn.test. A\n")
    known = {"a+b.dyn.test. A"}
    assert _read_owned(sidecar, ORIGIN, known) == {"dyn.test. SOA", *known}


@pytest.mark.parametrize("name", ["a+b", "-old"])
def test_an_odd_name_the_render_held_can_still_be_deleted(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A mirrored or older row can hold a name no new record may have. Gone
    from the render, its line reads like a glued one: it stays the control
    plane's all the same, after named has rewritten the zone too."""
    live_file = _previous_tree(driver, [*WWW, (name, "A", "192.0.2.3")])

    served = _render_after(driver, monkeypatch, live_file, WWW, (name,), dumped=True)
    assert f"{name}.dyn.test." not in served
    assert "dc01.dyn.test. 600 IN A 10.9.9.9" in served
