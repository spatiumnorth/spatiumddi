"""Serial order at create, timers-only apex, and refused zones' serials (#1774, #1779).

* The apex NS writes each move Technitium's serial on by one, so they must come
  BEFORE the SOA write that sets ours, or the zone ends above ours.
* A zone with no Primary NS / Admin Email still gets its SOA timers.
* A zone the agent refused (the operator made it) is not reported as ours.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers.technitium import _MANAGED_ZONES_FILE, TechnitiumDriver, _zone_apex

from .test_technitium_foreign_zone_1775 import FORWARD as FOREIGN
from .test_technitium_render import _install_fake_request, _seed_token, _zone
from .test_technitium_serial_1779 import _driver, _payload, _SerialFake


class _NsBumpFake(_SerialFake):
    """Like the daemon: every apex NS write moves the stored serial on."""

    def _respond(self, path: str, params: dict[str, Any], n: int) -> dict[str, Any]:
        out = super()._respond(path, params, n)
        if path.startswith("zones/records/") and params.get("type") == "NS":
            self.soa[params["zone"]]["serial"] += 1
        return out


def test_a_new_zone_ends_at_the_control_planes_serial_not_above(tmp_path: Path) -> None:
    fake = _NsBumpFake({})
    d = _driver(tmp_path, fake)
    d._reconcile_zones("tok-1", _payload(d, 2026120700))
    assert fake.soa["example.com"]["serial"] == 2026120700


def test_a_zone_without_names_still_gets_its_timers() -> None:
    apex = _zone_apex("rev.arpa", {"refresh": 3600, "retry": 600, "ttl": 300, "records": []})
    assert apex == {"ns": [], "soa": {"refresh": 3600, "retry": 600}, "ttl": 300}
    assert _zone_apex("rev.arpa", {"records": []}) is None


def test_a_nameless_zone_is_written_once_then_left_alone(tmp_path: Path) -> None:
    """Every Primary zone now carries an apex. The first pass writes its timers;
    the next must write nothing, or each apply bumps the zone's serial, and the
    daemon's own NS stays: an empty NS set is "not ours", not "none"."""
    fake = _SerialFake({})
    d = _driver(tmp_path, fake)
    zone = {
        "name": "0.0.10.in-addr.arpa.",
        "type": "primary",
        "ttl": 3600,
        "refresh": 3600,
        "retry": 600,
        "expire": 86400,
        "minimum": 300,
        "records": [],
    }
    d.render({"zones": [zone], "options": {}})
    payload = json.loads((d.state_dir / "rendered.new" / "zones.json").read_text())
    d._reconcile_zones("tok-1", payload)
    soa = fake.soa["0.0.10.in-addr.arpa"]
    assert (soa["refresh"], soa["retry"], soa["expire"], soa["minimum"]) == (
        3600,
        600,
        86400,
        300,
    )
    assert fake.soa_ttl["0.0.10.in-addr.arpa"] == 3600
    served = soa["serial"]
    before = len(fake.writes)
    d._reconcile_zones("tok-1", payload)
    assert [w for w in fake.writes[before:] if w[1].get("type") in ("SOA", "NS")] == []
    assert fake.soa["0.0.10.in-addr.arpa"]["serial"] == served
    assert fake.ns["0.0.10.in-addr.arpa"] == ["pod-1.local"]


def test_a_refused_zones_serial_is_not_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TECHNITIUM_ADOPT_EXISTING_ZONES", raising=False)
    fake = _SerialFake({FOREIGN: "Primary"})
    fake.soa[FOREIGN]["serial"] = 2026121000
    (tmp_path / _MANAGED_ZONES_FILE).write_text(json.dumps([]))
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    _install_fake_request(d, fake.respond)
    d.render({"zones": [_zone(FOREIGN, "primary")], "options": {}, "tsig_keys": []})
    d.validate()
    d.swap_and_reload()
    assert d._refused_zones
    bundle = {"zones": [{"name": f"{FOREIGN}.", "serial": 5}]}
    assert d.served_zone_serials(bundle) == {}
    assert d.periodic_served_serials() == {}
