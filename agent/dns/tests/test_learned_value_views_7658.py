"""An operator's edit of a learned record under views (#7658).

There the control plane retires record ops at render, so the render is the
only way an edit or a delete reaches named, and the row still ships
``learned``. The agent tells it from a client's change by what its previous
render listed.
"""

from __future__ import annotations

from pathlib import Path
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
    driver,  # noqa: F401 — fixture
)
from .test_learned_value_newer_7658 import V1, V2, V3, _served, _state

VIEW = "internal"
Listed = list[tuple[str, int]]


def _views_bundle(listed: Listed) -> dict[str, Any]:
    bundle = _bundle([WWW, *[("dc01", "A", v, True) for v, _ttl in listed]])
    zone = bundle["zones"][0]
    zone["view_name"] = VIEW
    for rec, (_v, ttl) in zip(zone["records"][1:], listed, strict=True):
        rec["ttl"] = ttl
    bundle["views"] = [{"name": VIEW, "match_clients": ["any"], "match_destinations": []}]
    return bundle


def _zone_file(drv: Bind9Driver) -> Path:
    return drv.state_dir / "rendered" / "zones" / VIEW / f"{ZONE}.db"


def _apply(
    drv: Bind9Driver, monkeypatch: pytest.MonkeyPatch, held: str, listed: Listed
) -> set[tuple[str, str]]:
    monkeypatch.setattr(bind9.subprocess, "run", Named(state=held, staged_state=held))
    _boot(drv, monkeypatch)
    drv.render(_views_bundle(listed))
    drv.swap_and_reload()
    return _served(_zone_file(drv).read_text())


def _rendered(drv: Bind9Driver, listed: Listed) -> None:
    """The last apply's render of ``listed``, with a journal beside it."""
    drv.render(_views_bundle(listed))
    (drv.state_dir / "rendered.new").rename(drv.state_dir / "rendered")
    _zone_file(drv).with_name(f"{ZONE}.db.jnl").write_bytes(b"journal")


def _swept(drv: Bind9Driver, *values: str) -> None:
    answer = "".join(f"dc01.{ZONE}.\t300\tIN\tA\t{v}\n" for v in values)
    ingest.write_seen_values(drv.state_dir, ZONE, answer, VIEW)


def test_an_edit_back_to_a_value_served_earlier_is_applied(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _swept(driver, V1)
    _swept(driver, V2)
    _rendered(driver, [(V2, 300)])
    assert _apply(driver, monkeypatch, _state(V2), [(V1, 300)]) == {("300", V1)}


def test_a_ttl_edit_is_applied(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _swept(driver, V1)
    _rendered(driver, [(V1, 300)])
    assert _apply(driver, monkeypatch, _state(V1), [(V1, 900)]) == {("900", V1)}


def test_an_edit_is_applied_when_no_sweep_can_read_the_view(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _rendered(driver, [(V1, 300)])
    assert _apply(driver, monkeypatch, _state(V1), [(V2, 300)]) == {("300", V2)}


def test_a_second_edit_before_the_next_sweep_is_applied(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """named differs from the read-back only because the first edit's render
    put it there."""
    _swept(driver, V1)
    _rendered(driver, [(V2, 300)])
    assert _apply(driver, monkeypatch, _state(V2), [(V3, 300)]) == {("300", V3)}


@pytest.mark.parametrize("swept", [True, False])
def test_one_of_two_values_the_operator_deleted_goes(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, swept: bool  # noqa: F811
) -> None:
    if swept:
        _swept(driver, V1)  # served earlier: exactly what is listed again
        _swept(driver, V1, V2)
    _rendered(driver, [(V1, 300), (V2, 300)])
    assert _apply(driver, monkeypatch, _state(V1, V2), [(V1, 300)]) == {("300", V1)}


@pytest.mark.parametrize("swept", [True, False])
def test_a_record_the_operator_deleted_goes_after_named_had_won(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, swept: bool  # noqa: F811
) -> None:
    if swept:
        _swept(driver, V1)
    _rendered(driver, [(V1, 300)])
    assert _apply(driver, monkeypatch, _state(V2), [(V1, 300)]) == {("300", V2)}
    assert _apply(driver, monkeypatch, _state(V2), []) == set()


@pytest.mark.parametrize("swept", [True, False])
def test_a_client_change_since_the_last_render_wins(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, swept: bool  # noqa: F811
) -> None:
    if swept:
        _swept(driver, V1)
    _rendered(driver, [(V1, 300)])
    # The client changed it, and the control plane has not: no news.
    assert _apply(driver, monkeypatch, _state(V2), [(V1, 300)]) == {("300", V2)}


def test_an_edit_of_what_the_client_just_changed_stands(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """On every server of the group alike: an edit renders at once under
    views, so it is the later of the two."""
    _swept(driver, V1)
    _rendered(driver, [(V1, 300)])
    assert _apply(driver, monkeypatch, _state(V2), [(V3, 300)]) == {("300", V3)}


def test_a_bundle_that_lags_the_client_keeps_named(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _swept(driver, V1)
    _rendered(driver, [(V1, 300)])
    _swept(driver, V2)
    _swept(driver, V2)
    assert _apply(driver, monkeypatch, _state(V2), [(V1, 300)]) == {("300", V2)}


def test_the_rendered_config_push_leaves_the_bookkeeping_out(tmp_path: Path) -> None:
    from spatium_dns_agent.admin_pusher import _walk_rendered

    zones = tmp_path / "rendered" / "zones"
    zones.mkdir(parents=True)
    for name in ("z.db", "z.db.owned", "z.db.listed"):
        (zones / name).write_text("x\n")
    pushed = [Path(rel).name for rel, _text in _walk_rendered(tmp_path / "rendered")]
    assert pushed == ["z.db"]
