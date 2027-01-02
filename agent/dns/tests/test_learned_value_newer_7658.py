"""A dynamic client's newer value survives a render (#7658).

The render used to replace named's copy of a learned RRset with the value the
bundle lists, which is the one an ingest sweep last read. Driven through
``Named``, the scripted ``subprocess.run`` of
``test_dynamic_records_carry_2850``.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from spatium_dns_agent import ingest
from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver

from .test_dynamic_records_carry_2850 import ZONE, Named
from .test_learned_record_withdrawn_2850 import (
    WWW,
    _boot,
    _bundle,
    _previous_tree,
    driver,  # noqa: F401 — fixture
)

HEAD = (
    "dyn.test.\t3600 IN SOA\tns1.dyn.test. admin.dyn.test. 9 86400 7200 3600000 3600\n"
    "dyn.test.\t3600 IN NS\tns1.dyn.test.\n"
    "ns1.dyn.test.\t3600 IN A\t127.0.0.1\n"
    "www.dyn.test.\t300 IN A\t192.0.2.1\n"
)
V1, V2, V3 = "10.9.9.1", "10.9.9.2", "10.9.9.3"


def _state(*values: str, ttl: int = 300, name: str = "dc01", rtype: str = "A") -> str:
    return HEAD + "".join(f"{name}.dyn.test.\t{ttl} IN {rtype}\t{v}\n" for v in values)


def _saw(
    drv: Bind9Driver,
    *values: str,
    ttl: int = 300,
    view: str | None = None,
    name: str = "dc01",
    rtype: str = "A",
) -> None:
    """One ingest sweep reading ``values``."""
    answer = "".join(f"{name}.dyn.test.\t{ttl}\tIN\t{rtype}\t{v}\n" for v in values)
    if view is None:
        records = [{"name": name, "record_type": rtype}] if values else []
        ingest.write_seen_keys(drv.state_dir, ZONE, records)
    ingest.write_seen_values(drv.state_dir, ZONE, answer, view)


def _render_over(
    drv: Bind9Driver,
    monkeypatch: pytest.MonkeyPatch,
    held: str,
    *listed: str,
    rtype: str = "A",
    before: tuple[str, ...] | None = None,
) -> str:
    """Render a bundle listing ``listed`` as learned over a named holding
    ``held``, and return the promoted zone file."""
    learned = [("dc01", rtype, v, True) for v in listed]
    previous = [("dc01", rtype, v, True) for v in before] if before else learned
    live_file = _previous_tree(drv, [WWW, *previous])
    monkeypatch.setattr(bind9.subprocess, "run", Named(state=held, staged_state=held))
    _boot(drv, monkeypatch)
    drv.render(_bundle([WWW, *learned]))
    drv.swap_and_reload()
    return live_file.read_text()


def _served(text: str, name: str = "dc01", rtype: str = "A") -> set[tuple[str, str]]:
    out = set()
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[0].split(".")[0] == name and parts[3] == rtype:
            out.add((parts[1], parts[4]))
    return out


@pytest.mark.parametrize(
    ("held", "ttl"),
    [
        ((V2,), 300),  # changed
        ((V1, V2), 300),  # a second value added
        ((V2,), 600),  # changed, TTL too
        ((V1,), 600),  # TTL only
    ],
)
def test_a_value_the_client_changed_since_the_read_back_is_kept(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    held: tuple[str, ...],
    ttl: int,
) -> None:
    _saw(driver, V1)
    text = _render_over(driver, monkeypatch, _state(*held, ttl=ttl), V1)
    assert _served(text) == {(str(ttl), v) for v in held}


def test_one_of_several_values_the_client_deleted_stays_deleted(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _saw(driver, V1, V2, V3)
    text = _render_over(driver, monkeypatch, _state(V1, V3), V1, V2, V3)
    assert _served(text) == {("300", V1), ("300", V3)}


def test_the_value_stays_at_the_start_after_that(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _saw(driver, V1)
    _render_over(driver, monkeypatch, _state(V2), V1)
    driver.render(_bundle([WWW, ("dc01", "A", V1, True)]))
    driver.swap_and_reload()
    text = (driver.state_dir / "rendered" / "zones" / f"{ZONE}.db").read_text()
    assert _served(text) == {("300", V2)}


@pytest.mark.parametrize("listed", [(V2,), (V1, V2)])
def test_a_value_named_never_served_replaces_what_named_holds(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    listed: tuple[str, ...],
) -> None:
    """A peer server learned it, or an operator changed it."""
    _saw(driver, V1)
    text = _render_over(driver, monkeypatch, _state(V1), *listed, before=(V1,))
    assert _served(text) == {("300", v) for v in listed}


def test_a_bundle_that_lags_the_read_back_does_not_win(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """The sweep has read the new value, the cached bundle has not."""
    _saw(driver, V1)
    _saw(driver, V2)
    _saw(driver, V2)
    text = _render_over(driver, monkeypatch, _state(V2), V1)
    assert _served(text) == {("300", V2)}


@pytest.mark.parametrize("how", ["missing", "corrupt", "version", "downgrade"])
def test_when_nothing_can_be_told_named_keeps_its_value(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, how: str  # noqa: F811
) -> None:
    ingest.write_seen_keys(driver.state_dir, ZONE, [{"name": "dc01", "record_type": "A"}])
    if how != "missing":
        _saw(driver, V2)
        path = ingest.seen_values_path(driver.state_dir, ZONE)
        if how == "corrupt":
            path.write_text("{")
        elif how == "version":
            path.write_text(json.dumps({"version": 2, "rrsets": {}}))
        else:  # an older agent has rewritten the keys file since
            os.utime(path, ns=(1, 1))
    text = _render_over(driver, monkeypatch, _state(V2), V1)
    assert _served(text) == {("300", V2)}


def test_a_value_the_control_plane_manages_stays_its_own(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    records = [WWW, ("dc01", "A", V1, False)]
    live_file = _previous_tree(driver, records)
    monkeypatch.setattr(bind9.subprocess, "run", Named(state=_state(V2), staged_state=_state(V2)))
    _boot(driver, monkeypatch)
    driver.render(_bundle(records))
    driver.swap_and_reload()
    assert _served(live_file.read_text()) == {("300", V1)}


def test_the_spelling_of_the_two_readers_does_not_matter(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """dig and named-compilezone agree on meaning, not always on case."""
    _saw(driver, "Host.Dyn.Test.", rtype="CNAME")
    text = _render_over(
        driver,
        monkeypatch,
        _state("host.dyn.test.", name="dc01", rtype="CNAME"),
        "other.dyn.test.",
        rtype="CNAME",
        before=("host.dyn.test.",),
    )
    assert _served(text, rtype="CNAME") == {("300", "other.dyn.test.")}


def test_text_the_ingest_collapsed_is_not_a_newer_value(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """The control plane stores ``a  b`` as ``a b``; named's own text stays."""
    _saw(driver, '"a  b"', rtype="TXT")
    text = _render_over(driver, monkeypatch, _state('"a  b"', rtype="TXT"), "a b", rtype="TXT")
    assert _served(text, rtype="TXT") == {("300", '"a  b"')}


def test_each_view_is_judged_by_its_own_read_back(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """The client changed the value in ``a``; ``b`` holds what its sweep read
    and the bundle lists a peer's newer value for it."""
    names = ("a", "b")
    bundle = _bundle([WWW, ("dc01", "A", V1, True)])
    zone = bundle["zones"][0]
    bundle["views"] = [
        {"name": v, "match_clients": ["any"], "match_destinations": []} for v in names
    ]
    bundle["zones"] = [
        {**zone, "view_name": "a"},
        {
            **zone,
            "view_name": "b",
            "records": [{"name": "dc01", "type": "A", "value": V3, "ttl": 300, "learned": True}],
        },
    ]
    # b's last render listed what its named holds; the peer's value is new.
    before = copy.deepcopy(bundle)
    before["zones"][1]["records"][0]["value"] = V2
    driver.render(before)
    live = driver.state_dir / "rendered"
    (driver.state_dir / "rendered.new").rename(live)
    for v in names:
        (live / "zones" / v / f"{ZONE}.db.jnl").write_bytes(b"journal")
    _saw(driver, V1, view="a")
    _saw(driver, V2, view="b")

    def run(cmd: list[str], *a: Any, **kw: Any) -> Any:
        return Named(state=_state(V2), staged_state=_state(V2))(cmd, *a, **kw)

    monkeypatch.setattr(bind9.subprocess, "run", run)
    _boot(driver, monkeypatch)
    driver.render(bundle)
    driver.swap_and_reload()

    def served(view: str) -> set[tuple[str, str]]:
        return _served((live / "zones" / view / f"{ZONE}.db").read_text())

    assert served("a") == {("300", V2)}
    assert served("b") == {("300", V3)}


def test_the_history_keeps_earlier_sets_and_forgets_a_long_gone_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ingest, "_SEEN_GONE_MAX", 1)
    line = "dc01.dyn.test.\t300\tIN\tA\t{}\n"
    for value in (V1, V2, V2):
        ingest.write_seen_values(tmp_path, ZONE, line.format(value))
    seen = ingest.read_seen_values(tmp_path, ZONE, check_keys=False)
    assert seen is not None
    assert seen["dc01.dyn.test. A"] == ([[("300", V2)], [("300", V1)]], 0)
    ingest.write_seen_values(tmp_path, ZONE, "")
    seen = ingest.read_seen_values(tmp_path, ZONE, check_keys=False)
    assert seen is not None and seen["dc01.dyn.test. A"][0][0] == []
    ingest.write_seen_values(tmp_path, ZONE, "")
    assert ingest.read_seen_values(tmp_path, ZONE, check_keys=False) == {}


def test_a_sweep_records_the_values_of_the_copy_it_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = SimpleNamespace(state_dir=tmp_path, dns_port=53)
    worker = ingest.IngestWorker(cfg, ["tok"])
    answer = (
        f"{ZONE}. 3600 IN SOA ns1.{ZONE}. a.{ZONE}. 1 1 1 1 1\n" f'dc01.{ZONE}. 300 IN TXT "a  b"\n'
    )
    monkeypatch.setattr(
        ingest.subprocess,
        "run",
        lambda cmd, **_kw: SimpleNamespace(returncode=0, stdout=answer, stderr=""),
    )
    monkeypatch.setattr(worker, "_ship", lambda *a, **kw: None)
    monkeypatch.setattr(
        worker,
        "_sweep_inputs",
        lambda: [
            ingest.IngestTarget(ZONE, None, None),
            ingest.IngestTarget(ZONE, "inside", None),
        ],
    )
    worker._sweep()
    for view in (None, "inside"):
        seen = ingest.read_seen_values(tmp_path, ZONE, view)
        assert seen is not None
        assert seen[f"dc01.{ZONE}. TXT"] == ([[("300", '"a  b"')]], 0)
