"""#6541 — a signed zone named will not load for its TTLs is held back alone.

named holds a signed zone to its dnssec-policy's ``max-zone-ttl`` (one day in
every policy the agent renders). Neither ``named-checkconf`` nor a plain
``named-checkzone`` knows, so a zone that was only signed was dropped by
named while the apply reported OK, and once its file changed the whole server
group was rolled back on every apply.

The checker is scripted here, refusing as BIND 9.20 does: only with ``-l``,
and only a file that holds the long TTL.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.base import HeldZone
from spatium_dns_agent.drivers.bind9 import Bind9Driver
from spatium_dns_agent.sync import _partial_apply_error

SIGNING = 'dnssec-policy "default"; inline-signing yes; '
SHORT = "www 300 IN A 192.0.2.1\n"
LONG = SHORT + "old 172800 IN A 192.0.2.2\n"


class Checker:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(
        self, cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        if Path(cmd[0]).name == "named-checkzone" and "-l" in cmd:
            path = Path(cmd[-1])
            for n, line in enumerate(path.read_text().splitlines(), start=1):
                if " 172800 " in line:
                    out = (
                        f"dns_master_load: {path}:{n}: TTL 172800 exceeds "
                        "configured max-zone-ttl 86400\n"
                    )
                    return subprocess.CompletedProcess(cmd, 1, out, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def checked(self, root: Path) -> set[tuple[str, bool]]:
        return {
            (Path(c[-1]).relative_to(root).as_posix(), "-l" in c)
            for c in self.calls
            if Path(c[0]).name == "named-checkzone" and Path(c[-1]).is_relative_to(root)
        }


@pytest.fixture
def checker(monkeypatch: pytest.MonkeyPatch) -> Checker:
    run = Checker()
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    return run


def _tree(
    root: Path, zones: dict[str, tuple[str, bool]], view: str | None = None
) -> None:
    """A rendered tree: ``{zone: (records, signed)}``, optionally in a view."""
    conf = ["options {};"]
    blocks = [view] if view else [None]
    for v in blocks:
        if v:
            conf.append(f'view "{v}" {{')
        for zname, (records, signed) in zones.items():
            rel = f"zones/{v}/{zname}.db" if v else f"zones/{zname}.db"
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(records)
            clause = SIGNING if signed else ""
            conf.append(
                f'    zone "{zname}." {{ type master; file "/x/{rel}"; {clause}}};'
            )
        if v:
            conf.append("};")
    root.mkdir(parents=True, exist_ok=True)
    (root / "named.conf").write_text("\n".join(conf) + "\n")


def _signed_in_conf(root: Path, zname: str) -> bool:
    return any(
        f'zone "{zname}."' in line and SIGNING in line
        for line in (root / "named.conf").read_text().splitlines()
    )


@pytest.mark.parametrize("view", [None, "internal"])
def test_signing_a_zone_over_the_limit_is_held_and_the_zone_stays_unsigned(
    tmp_path: Path, checker: Checker, view: str | None
) -> None:
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (LONG, False), "b.test": (SHORT, False)}, view)
    # Signing is all that changed: the files are byte for byte the same.
    _tree(new, {"a.test": (LONG, True), "b.test": (SHORT, False)}, view)

    drv = Bind9Driver(tmp_path)
    drv.validate()

    assert not _signed_in_conf(new, "a.test")
    rel = f"zones/{view}/a.test.db" if view else "zones/a.test.db"
    assert (new / rel).read_text() == LONG, "served unsigned, from the new file"
    assert [(h.zone, h.view, h.served, h.unsigned) for h in drv.held_back] == [
        ("a.test", view, True, True)
    ]
    assert "old 172800 IN A" in drv.held_back[0].reason, "the record is named"
    message = _partial_apply_error(drv.held_back, ())
    assert "served unsigned" in message and "86400" in message


def test_a_zone_signed_before_the_upgrade_is_checked_and_served_again(
    tmp_path: Path, checker: Checker
) -> None:
    """The live tree already holds the signed stanza and the long TTL: named
    has refused it all along, and the render changes nothing."""
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (LONG, True)})
    _tree(new, {"a.test": (LONG, True)})

    drv = Bind9Driver(tmp_path)
    drv.validate()

    assert not _signed_in_conf(new, "a.test")
    assert [h.unsigned for h in drv.held_back] == [True]


def test_a_long_record_in_a_served_signed_zone_keeps_the_signed_copy(
    tmp_path: Path, checker: Checker
) -> None:
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (SHORT, True), "b.test": (SHORT, False)})
    _tree(
        new,
        {"a.test": (LONG, True), "b.test": (SHORT + "n 60 IN A 192.0.2.3\n", False)},
    )

    drv = Bind9Driver(tmp_path)
    drv.validate()

    assert _signed_in_conf(new, "a.test")
    assert (new / "zones/a.test.db").read_text() == SHORT
    assert "n 60" in (new / "zones/b.test.db").read_text()
    assert [(h.zone, h.served, h.unsigned) for h in drv.held_back] == [
        ("a.test", True, False)
    ]


@pytest.mark.parametrize("set_aside", ["rendered.prev", "rendered.held"])
def test_after_a_swap_cut_short_a_zone_served_signed_keeps_its_signing(
    tmp_path: Path, checker: Checker, set_aside: str
) -> None:
    """There is no live tree then (#6147): what named served signed is in the
    tree set aside, and a zone with a DS must not come back unsigned."""
    new = tmp_path / "rendered.new"
    _tree(tmp_path / set_aside, {"a.test": (SHORT, True)})
    _tree(new, {"a.test": (LONG, True)})

    Bind9Driver(tmp_path).validate()

    assert _signed_in_conf(new, "a.test")
    assert (new / "zones/a.test.db").read_text() == SHORT


def test_a_signed_zone_within_the_limit_is_checked_once(
    tmp_path: Path, checker: Checker
) -> None:
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (SHORT, True)})
    _tree(new, {"a.test": (SHORT, True)})
    drv = Bind9Driver(tmp_path)

    drv.validate()
    assert checker.checked(new) == {("zones/a.test.db", True)}
    assert drv.held_back == () and _signed_in_conf(new, "a.test")

    checker.calls.clear()
    drv.validate()
    assert checker.checked(new) == set()


def test_named_is_asked_about_a_zone_whose_signing_alone_changed(
    tmp_path: Path, checker: Checker, monkeypatch: pytest.MonkeyPatch
) -> None:
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (SHORT, False), "b.test": (SHORT, False)})
    _tree(new, {"a.test": (SHORT, True), "b.test": (SHORT, False)})
    drv = Bind9Driver(tmp_path)
    monkeypatch.setattr(drv, "daemon_running", lambda: True)
    monkeypatch.setattr(drv, "_sync_logging_runtime", lambda _base: None)
    asked: list[set] = []
    monkeypatch.setattr(
        drv, "_verify_zones_loaded", lambda _b, only, *a: asked.append(set(only))
    )

    drv.swap_and_reload()

    assert asked == [{("a.test", None)}]


def test_an_unsigned_hold_is_reported_apart_from_a_refused_file() -> None:
    message = _partial_apply_error(
        [
            HeldZone("a.test", None, "TTL 172800", True, unsigned=True),
            HeldZone("b.test", None, "bad dotted quad", True),
        ],
        (),
    )

    assert "named-checkzone refused a zone file" in message
    assert "BIND9 cannot sign a zone" in message
    assert "b.test: bad dotted quad (still served from its last good copy)" in message
    assert "a.test: TTL 172800 (served unsigned)" in message


@pytest.mark.parametrize(
    "returncode, output",
    [
        # Killed (an OOM kill, say): no verdict in words at all.
        (-9, ""),
        # A checker without -l, or anything else that is not the TTL verdict.
        (1, "named-checkzone: invalid argument -l\n"),
        (1, "zone a.test/IN: loading from master file failed: file not found\n"),
    ],
)
def test_a_failing_check_that_says_nothing_about_ttls_never_unsigns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int, output: str
) -> None:
    """A signed zone that loses its signing breaks every validating resolver
    where a DS is published: only the TTL verdict may take it away."""

    def run(cmd: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess:
        if Path(cmd[0]).name == "named-checkzone" and "-l" in cmd:
            return subprocess.CompletedProcess(cmd, returncode, output, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (SHORT, True)})
    _tree(new, {"a.test": (SHORT, True)})

    drv = Bind9Driver(tmp_path)
    drv.validate()

    assert _signed_in_conf(new, "a.test")
    assert [(h.zone, h.served, h.unsigned) for h in drv.held_back] == [
        ("a.test", True, False)
    ]


def test_new_signing_refused_for_bad_data_is_not_reported_as_a_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(cmd: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess:
        if Path(cmd[0]).name == "named-checkzone":
            return subprocess.CompletedProcess(cmd, 1, "bad dotted quad\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    _tree(live, {"a.test": (SHORT, False)})
    _tree(new, {"a.test": (SHORT, True)})

    drv = Bind9Driver(tmp_path)
    drv.validate()

    assert _signed_in_conf(new, "a.test")
    assert [h.unsigned for h in drv.held_back] == [False]


def test_a_view_served_signed_and_loadable_keeps_its_signing(
    tmp_path: Path, checker: Checker
) -> None:
    """One view's live copy is over the limit, the other's loads: only the
    first loses its signing, and a view whose new file is fine is not touched."""
    live, new = tmp_path / "rendered", tmp_path / "rendered.new"
    for root, records in ((live, (LONG, SHORT)), (new, (LONG, SHORT))):
        conf = ["options {};"]
        for view, text in zip(("one", "two"), records):
            path = root / f"zones/{view}/a.test.db"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            conf += [
                f'view "{view}" {{',
                f'    zone "a.test." {{ type master; file "/x"; {SIGNING}}};',
                "};",
            ]
        (root / "named.conf").write_text("\n".join(conf) + "\n")

    drv = Bind9Driver(tmp_path)
    drv.validate()

    assert [(h.view, h.unsigned) for h in drv.held_back] == [("one", True)]
    assert (new / "named.conf").read_text().count(SIGNING) == 1
