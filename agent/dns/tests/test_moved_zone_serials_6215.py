"""A zone's served serial does not go back when it changes views or stops
being signed (#6215).

A signed zone is served ahead of the serial rendered, by each re-signing.
Loaded from another file, or unsigned, named starts it from the rendered one,
which a secondary holding the later serial does not transfer.

Scripted ``named-compilezone`` and ``rndc``; what named does with the result is
checked against a real one in ``live_signed_restart_check.py``.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver, _soa_serial

ZONE = "sg.test"


def _bundle(
    *views: str, signed: bool = True, serial: int = 5, www: str = "192.0.2.1"
) -> dict[str, Any]:
    zone = {
        "name": ZONE + ".",
        "type": "primary",
        "ttl": 3600,
        "serial": serial,
        "dnssec_enabled": signed,
        "update_acl": [],
        "records": [{"name": "www", "type": "A", "value": www, "ttl": 300}],
    }
    bundle: dict[str, Any] = {
        "options": {"forwarders": [], "recursion_enabled": False},
        "tsig_keys": [],
        # A record of its own keeps each view's copy a file of its own: two
        # views that render alike share one through ``in-view`` (#3551).
        "zones": [
            {
                **zone,
                "view_name": v,
                "records": zone["records"]
                + [{"name": v, "type": "A", "value": "192.0.2.7", "ttl": 300}],
            }
            for v in views
        ]
        or [zone],
    }
    if views:
        bundle["views"] = [{"name": v, "match_clients": ["any"]} for v in views]
    return bundle


def _rel(view: str | None = None) -> str:
    return f"zones/{view}/{ZONE}.db" if view else f"zones/{ZONE}.db"


class Named:
    """``rndc zonestatus`` answers from ``status`` (view or "" → serial, signed
    serial); ``named-checkzone`` refuses a file holding ``refuse``."""

    def __init__(self) -> None:
        self.status: dict[str, tuple[int, int | None]] = {}
        self.refuse = "192.0.2.66"

    def __call__(
        self, cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess:
        cmd = [str(c) for c in cmd]
        tool = Path(cmd[0]).name
        out, rc = "", 0
        if tool == "named-checkzone" and self.refuse in Path(cmd[-1]).read_text():
            out, rc = "bad zone", 1
        elif tool == "named-compilezone":
            source = Path(cmd[-1])
            # A signed copy here is its serial alone; a zone file reads back
            # as it is.
            if source.suffix == ".signed":
                serial = int(source.read_text())
                text = f"{ZONE}. 3600 IN SOA ns1.{ZONE}. a.{ZONE}. {serial} 1 1 1 1\n"
            else:
                text = source.read_text()
            Path(cmd[cmd.index("-o") + 1]).write_text(text)
        elif tool == "rndc" and "zonestatus" in cmd:
            view = cmd[-1] if cmd[-2] == "in" else ""
            if view not in self.status:
                rc = 1
            else:
                raw, signed = self.status[view]
                out = f"serial: {raw}\n"
                if signed is not None:
                    out += f"signed serial: {signed}\n"
        return subprocess.CompletedProcess(cmd, rc, out, "")


@pytest.fixture
def named(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Named:
    stub = Named()
    monkeypatch.setattr(bind9, "DNSSEC_KEY_DIR", str(tmp_path / "keys"))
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


def _serve(
    state: Path,
    named: Named,
    running: bool,
    serials: dict[str, int],
    signed: bool = True,
) -> None:
    """``serials`` (view or "" → serial) is what named serves of each copy."""
    for view, serial in serials.items():
        if running:
            named.status[view] = (5, serial) if signed else (serial, None)
        else:
            path = state / "rendered" / _rel(view or None)
            if signed:
                path.with_name(path.name + ".signed").write_text(str(serial))
            else:
                assert bind9._set_rendered_serial(path, serial)


def _served(state: Path, view: str | None = None) -> int | None:
    return _soa_serial(state / "rendered" / _rel(view))


@pytest.mark.parametrize("running", [True, False])
@pytest.mark.parametrize(
    ("before", "after"),
    [((), ("a",)), ((), ("a", "b")), (("a",), ()), (("a",), ("b",))],
)
def test_a_zone_that_changes_views_stays_ahead(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    named: Named,
    running: bool,
    before: tuple[str, ...],
    after: tuple[str, ...],
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle(*before))
    _serve(state, named, running, {v: 40 for v in before or ("",)})

    _driver(state, monkeypatch, running).apply_config(_bundle(*after))

    assert [_served(state, v) for v in after or (None,)] == [41] * len(after or "x")


@pytest.mark.parametrize("running", [True, False])
def test_two_views_to_one_go_past_the_later_of_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, running: bool
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle("a", "b"))
    _serve(state, named, running, {"a": 90, "b": 40})

    _driver(state, monkeypatch, running).apply_config(_bundle("b"))

    assert _served(state, "b") == 91


def test_a_view_kept_beside_a_new_one_keeps_its_serial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle("a"))
    named.status["a"] = (5, 40)

    _driver(state, monkeypatch, True).apply_config(_bundle("a", "b"))

    assert _served(state, "a") == 5
    assert _served(state, "b") == 41


@pytest.mark.parametrize("running", [True, False])
def test_a_zone_unsigned_and_signed_again_stays_ahead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, running: bool
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    _serve(state, named, running, {"": 40})

    _driver(state, monkeypatch, running).apply_config(_bundle(signed=False))
    assert _served(state) == 41

    _serve(state, named, running, {"": 41}, signed=False)
    _driver(state, monkeypatch, running).apply_config(_bundle())
    assert _served(state) == 42

    # And stays there while the control plane's serial is behind it.
    _serve(state, named, running, {"": 45})
    _driver(state, monkeypatch, running).apply_config(_bundle())
    assert (_served(state) or 0) >= 42


@pytest.mark.parametrize("running", [True, False])
def test_a_view_that_takes_up_another_shared_copy_does_not_go_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, running: bool
) -> None:
    """Views that render alike share one copy through ``in-view``. A view moved
    from one such copy to another moves no file."""

    def shared(**addresses: str) -> dict[str, Any]:
        bundle = _bundle()
        zone = bundle["zones"][0]
        bundle["zones"] = [
            {
                **zone,
                "view_name": v,
                "records": [{"name": "www", "type": "A", "value": a, "ttl": 300}],
            }
            for v, a in addresses.items()
        ]
        bundle["views"] = [{"name": v, "match_clients": ["any"]} for v in addresses]
        return bundle

    state = tmp_path / "state"
    one, other = "192.0.2.1", "192.0.2.2"
    _driver(state, monkeypatch).apply_config(shared(c=other, a=one, b=one))
    assert not (state / "rendered" / _rel("b")).exists()  # in-view "a"
    _serve(state, named, running, {"a": 40, "c": 7})

    _driver(state, monkeypatch, running).apply_config(shared(c=other, a=one, b=other))

    assert not (state / "rendered" / _rel("b")).exists()  # in-view "c"
    assert _served(state, "c") == 41


def test_a_later_serial_of_the_render_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    named.status[""] = (5, 40)

    _driver(state, monkeypatch, True).apply_config(_bundle("a", serial=50))

    assert _served(state, "a") == 50


@pytest.mark.parametrize(
    ("served", "rendered", "expected"),
    [
        (2**32 - 1, 5, 5),  # 5 is later: past the wrap
        (2**32 - 1, 2**32 - 2, 1),  # one past it, and 0 is no serial
        (7, 2**32 - 5, 8),  # the rendered one is behind the wrap
    ],
)
def test_serials_are_compared_as_rfc_1982_says(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    named: Named,
    served: int,
    rendered: int,
    expected: int,
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    named.status[""] = (served, None)

    _driver(state, monkeypatch, True).apply_config(_bundle("a", serial=rendered))

    assert _served(state, "a") == expected


def test_files_are_read_where_named_does_not_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    _serve(state, named, False, {"": 40})

    _driver(state, monkeypatch, True).apply_config(_bundle("a"))

    assert _served(state, "a") == 41


def test_a_named_that_stops_answering_is_not_asked_about_every_zone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    names = [f"z{n}.test." for n in range(40)]

    def many(view: str | None) -> dict[str, Any]:
        bundle = _bundle(*([view] if view else []))
        zone = bundle["zones"][0]
        bundle["zones"] = [{**zone, "name": n} for n in names]
        return bundle

    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(many(None))
    asked: list[str] = []

    def silent(base: list[str], *args: str) -> tuple[int, str, str]:
        asked.append(args[1])
        return 1, "", "rndc zonestatus timed out after 10s"

    monkeypatch.setattr(bind9, "_rndc_run", silent)
    monkeypatch.setattr(bind9, "_apply_workers", lambda: 4)
    _driver(state, monkeypatch, True).apply_config(many("a"))

    # At most the calls already under way when the first one timed out.
    assert len(asked) <= 4


def test_a_zone_refused_while_it_moves_stays_ahead_once_mended(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    named.status[""] = (5, 40)
    drv = _driver(state, monkeypatch, True)

    drv.apply_config(_bundle("a", www=named.refuse))
    assert not (state / "rendered" / _rel("a")).exists()
    named.status.clear()
    drv.apply_config(_bundle("a", www=named.refuse))
    drv.apply_config(_bundle("a", serial=6))

    assert _served(state, "a") == 41
    assert not (state / "serial-floors.json").exists()


@pytest.mark.parametrize(
    "noted", ["", "not json", "[1]", '{"sg.test": "x"}', '{"sg.test": 1e999}']
)
def test_a_damaged_note_of_serials_stops_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, noted: str
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    (state / "serial-floors.json").write_text(noted)
    named.status[""] = (5, 40)

    _driver(state, monkeypatch, True).apply_config(_bundle("a"))

    assert _served(state, "a") == 41
    assert not (state / "serial-floors.json").exists()


@pytest.mark.parametrize("running", [True, False])
def test_a_refused_zone_that_is_unsigned_serves_its_copy_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named, running: bool
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle())
    _serve(state, named, running, {"": 40})

    _driver(state, monkeypatch, running).apply_config(
        _bundle(signed=False, www=named.refuse)
    )

    text = (state / "rendered" / _rel()).read_text()
    assert "192.0.2.1" in text and named.refuse not in text
    assert _served(state) == 41


def test_nothing_is_read_for_a_zone_that_stays_where_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: Named
) -> None:
    state = tmp_path / "state"
    _driver(state, monkeypatch).apply_config(_bundle("a"))
    named.status["a"] = (5, 40)

    _driver(state, monkeypatch, True).apply_config(_bundle("a", www="192.0.2.2"))

    assert _served(state, "a") == 5
    assert not json.loads(
        (state / "serial-floors.json").read_text()
        if (state / "serial-floors.json").exists()
        else "{}"
    )
