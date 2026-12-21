"""Per-list RPZ zone options (#3575) in the rendered named.conf."""

from __future__ import annotations

from pathlib import Path

import pytest

from spatium_dns_agent.drivers.bind9 import Bind9Driver

_VIEWS = [
    {
        "id": "v1",
        "name": "internal",
        "match_clients": ["10.0.0.0/8"],
        "match_destinations": [],
        "recursion": True,
        "order": 0,
    }
]


def _bl(zone: str, view: str | None, options: object = None, mode: str = "nxdomain") -> dict:
    bl = {
        "rpz_zone_name": zone,
        "entries": [{"domain": "ads.example.test", "action": "block", "block_mode": mode}],
        "exceptions": [],
        "view_name": view,
    }
    if options is not None:
        bl["rpz_options"] = options
    return bl


def _render(tmp_path: Path, bl: dict, views: bool) -> tuple[str, Path]:
    bundle = {
        "options": {"recursion_enabled": True, "allow_query": ["any"]},
        "views": _VIEWS if views else [],
        "zones": [],
        "tsig_keys": [],
        "blocklists": [bl],
    }
    Bind9Driver(state_dir=tmp_path).render(bundle)
    root = tmp_path / "rendered.new"
    return (root / "named.conf").read_text(), root


FULL = {"ede": "blocked", "log": False, "max_policy_ttl": 30, "recursive_only": True}
RENDERED = " ede blocked log no recursive-only yes max-policy-ttl 30"


@pytest.mark.parametrize("views", [False, True])
def test_options_render_on_the_zone_element(tmp_path: Path, views: bool) -> None:
    zone = "spatium-blocklist-internal.rpz." if views else "spatium-blocklist.rpz."
    conf, _ = _render(tmp_path, _bl(zone, "internal" if views else None, FULL), views)
    assert f'response-policy {{ zone "{zone.rstrip(".")}"{RENDERED}' in conf
    assert "break-dnssec yes qname-wait-recurse no servfail-until-ready yes" in conf


@pytest.mark.parametrize("views", [False, True])
def test_unset_options_render_as_before(tmp_path: Path, views: bool) -> None:
    zone = "spatium-blocklist-internal.rpz." if views else "spatium-blocklist.rpz."
    view = "internal" if views else None
    plain, _ = _render(tmp_path / "a", _bl(zone, view), views)
    empty, _ = _render(tmp_path / "b", _bl(zone, view, {}), views)
    assert plain.replace(str(tmp_path / "a"), "X") == empty.replace(str(tmp_path / "b"), "X")
    for word in ("ede", "max-policy-ttl", "recursive-only", " log "):
        assert word not in plain.split("response-policy", 1)[1].split("\n", 1)[0]


@pytest.mark.parametrize(
    "bad",
    [
        {"ede": "blocked; }; zone \"x\""},
        {"ede": 15},
        {"log": "yes"},
        {"recursive_only": 1},
        {"max_policy_ttl": -1},
        {"max_policy_ttl": 2**31},
        {"max_policy_ttl": True},
        {"max_policy_ttl": "30; x"},
        "ede blocked",
    ],
)
def test_agent_drops_values_outside_the_allow_list(tmp_path: Path, bad: object) -> None:
    conf, _ = _render(tmp_path, _bl("spatium-blocklist.rpz.", None, bad), False)
    line = conf.split("response-policy", 1)[1].split("\n", 1)[0]
    assert line.startswith(' { zone "spatium-blocklist.rpz"; }')


@pytest.mark.parametrize(
    "mode,rdata", [("nodata", "CNAME *."), ("drop", "CNAME rpz-drop."), ("nxdomain", "CNAME .")]
)
def test_policy_override_modes_render_their_rdata(tmp_path: Path, mode: str, rdata: str) -> None:
    _, root = _render(tmp_path, _bl("spatium-blocklist.rpz.", None, None, mode), False)
    text = (root / "zones" / "spatium-blocklist.rpz.db").read_text()
    assert f"ads.example.test {rdata}" in text
