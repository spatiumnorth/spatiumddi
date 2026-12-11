"""A refused zone is applied once its hand-made copy is deleted (#5460).

The refusal (#1775) tells the operator to delete the zone in the Technitium
console. That delete changes nothing in the bundle, so the sync loop never saw
a reason to re-apply and SpatiumDDI's zone stayed uncreated until some other
structural change reached the group.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from spatium_dns_agent.drivers.technitium import _MANAGED_ZONES_FILE, TechnitiumDriver

from .test_powerdns_zone_retire_4564 import _cp_bundle, _Driver, _loop, _poll, _Resp
from .test_technitium_render import _install_fake_request, _seed_token, _zone
from .test_technitium_serial_1779 import _SerialFake

FORWARD = "corp.test"


@pytest.fixture(autouse=True)
def _no_adopt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TECHNITIUM_ADOPT_EXISTING_ZONES", raising=False)


def _refused(tmp_path: Path) -> tuple[TechnitiumDriver, _SerialFake]:
    fake = _SerialFake({FORWARD: "Primary"})
    fake.zones[FORWARD] = []
    d = TechnitiumDriver(state_dir=tmp_path)
    (tmp_path / _MANAGED_ZONES_FILE).write_text(json.dumps([]))
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    _install_fake_request(d, fake.respond)
    d.render({"zones": [_zone(FORWARD, "primary")], "options": {}, "tsig_keys": []})
    d.validate()
    d.swap_and_reload()
    assert d._refused_zones
    return d, fake


def test_a_still_present_foreign_zone_is_not_released(tmp_path: Path) -> None:
    d, _ = _refused(tmp_path)
    assert d.released_foreign_zones() == []


def test_a_deleted_foreign_zone_is_released(tmp_path: Path) -> None:
    d, fake = _refused(tmp_path)
    del fake.zones[FORWARD]
    assert d.released_foreign_zones() == [FORWARD]


def test_nothing_is_probed_without_a_refused_zone(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    assert d.released_foreign_zones() == []
    assert calls == []


class _ReleasingDriver(_Driver):
    def __init__(self, state_dir: Path) -> None:
        super().__init__(state_dir)
        self.released: list[str] = []

    def released_foreign_zones(self) -> list[str]:
        return list(self.released)


def test_a_release_makes_the_next_poll_apply_the_same_bundle_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = _ReleasingDriver(tmp_path)
    loop = _loop(tmp_path, driver, monkeypatch)
    _poll(loop, monkeypatch, _Resp(200, _cp_bundle("e1")))
    assert driver.applied == ["e1"]

    _poll(loop, monkeypatch, _Resp(304))
    assert driver.applied == ["e1"]  # nothing released: parked as before

    driver.released = [FORWARD]
    _poll(loop, monkeypatch, _Resp(304))
    _poll(loop, monkeypatch, _Resp(200, _cp_bundle("e1")))
    assert driver.applied == ["e1", "e1"]
