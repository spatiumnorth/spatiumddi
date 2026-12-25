"""#3570 — ``allow-update-forwarding``, ``stale-refresh-time`` and the recursion limits.

Asserted on the rendered ``named.conf`` the BIND9 agent writes, per the #899
lesson. Update forwarding is a grant (a secondary relays client DDNS to the
primary), so it renders only when listed, only on a secondary zone, and never
with an entry that could break out of the statement.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers.bind9 import Bind9Driver, _render_rate_limit_block


def _bundle(zones: list[dict[str, Any]] | None = None, **opts: Any) -> dict[str, Any]:
    return {
        "options": {
            "forwarders": [],
            "recursion_enabled": False,
            "allow_query": ["any"],
            "dnssec_validation": "auto",
            "allow_transfer": ["none"],
            **opts,
        },
        "tsig_keys": [],
        "zones": zones or [],
    }


def _named_conf(tmp_path: Path, bundle: dict[str, Any]) -> str:
    Bind9Driver(state_dir=tmp_path).render(bundle)
    return (tmp_path / "rendered.new" / "named.conf").read_text()


def _options(conf: str) -> str:
    return conf.split("options {", 1)[1].split("\n};", 1)[0]


def _zone(name: str, ztype: str, **over: Any) -> dict[str, Any]:
    z: dict[str, Any] = {"name": name, "type": ztype, "records": []}
    if ztype in ("secondary", "stub"):
        z["masters"] = ["192.0.2.1"]
    z.update(over)
    return z


def _stanza(conf: str, name: str) -> str:
    return conf.split(f'zone "{name}"', 1)[1].split("\n", 1)[0]


# ── group-level allow-update-forwarding ─────────────────────────────────


def test_group_update_forwarding_renders_in_the_options_block(tmp_path: Path) -> None:
    conf = _named_conf(
        tmp_path, _bundle(allow_update_forwarding=["10.0.0.0/8", "!10.9.0.0/16"])
    )
    assert "    allow-update-forwarding { 10.0.0.0/8; !10.9.0.0/16; };\n" in _options(
        conf
    )


@pytest.mark.parametrize("value", [None, [], [" "]])
def test_no_update_forwarding_keeps_named_conf_byte_identical(
    tmp_path: Path, value: Any
) -> None:
    without = _named_conf(tmp_path / "a", _bundle())
    with_empty = _named_conf(tmp_path / "b", _bundle(allow_update_forwarding=value))
    assert with_empty.replace(str(tmp_path / "b"), "X") == without.replace(
        str(tmp_path / "a"), "X"
    )
    assert "update-forwarding" not in with_empty


def test_group_update_forwarding_drops_an_entry_that_breaks_the_statement(
    tmp_path: Path,
) -> None:
    conf = _named_conf(
        tmp_path,
        _bundle(allow_update_forwarding=["192.0.2.1; }; controls { };", "203.0.113.9"]),
    )
    assert "    allow-update-forwarding { 203.0.113.9; };\n" in conf
    assert "controls { };" not in _options(conf)


# ── zone-level allow-update-forwarding ──────────────────────────────────


def test_a_secondary_zone_renders_its_own_update_forwarding(tmp_path: Path) -> None:
    conf = _named_conf(
        tmp_path,
        _bundle(
            [_zone("sec.test", "secondary", allow_update_forwarding=["192.0.2.0/24"])]
        ),
    )
    assert "allow-update-forwarding { 192.0.2.0/24; };" in _stanza(conf, "sec.test")


@pytest.mark.parametrize("ztype", ["primary", "stub"])
def test_only_a_secondary_zone_takes_update_forwarding(
    tmp_path: Path, ztype: str
) -> None:
    conf = _named_conf(
        tmp_path,
        _bundle([_zone("z.test", ztype, allow_update_forwarding=["192.0.2.0/24"])]),
    )
    assert "update-forwarding" not in conf


def test_a_zone_without_its_own_list_inherits(tmp_path: Path) -> None:
    conf = _named_conf(tmp_path, _bundle([_zone("sec.test", "secondary")]))
    assert "update-forwarding" not in _stanza(conf, "sec.test")


def test_zone_update_forwarding_drops_an_unsafe_entry(tmp_path: Path) -> None:
    conf = _named_conf(
        tmp_path,
        _bundle(
            [
                _zone(
                    "sec.test",
                    "secondary",
                    allow_update_forwarding=[
                        'any; }; zone "x" { type master',
                        "192.0.2.9",
                    ],
                )
            ]
        ),
    )
    stanza = _stanza(conf, "sec.test")
    assert "allow-update-forwarding { 192.0.2.9; };" in stanza
    assert 'zone "x"' not in conf


@pytest.mark.parametrize(
    "entry", ['10.0.0.1 /*', '10.0.0.1 "x"', "10.0.0.1 // c", "10.0.0.1 # c", "a b"]
)
def test_update_forwarding_entry_outside_the_allow_list_is_dropped(
    tmp_path: Path, entry: str
) -> None:
    group = _named_conf(
        tmp_path, _bundle([], allow_update_forwarding=[entry, "192.0.2.9", "!key k1"])
    )
    assert "allow-update-forwarding { 192.0.2.9; !key k1; };" in group
    assert entry not in group


def test_zone_list_with_nothing_safe_denies_instead_of_inheriting(tmp_path: Path) -> None:
    conf = _named_conf(
        tmp_path,
        _bundle(
            [_zone("sec.test", "secondary", allow_update_forwarding=["x; y"])],
            allow_update_forwarding=["any"],
        ),
    )
    assert "allow-update-forwarding { none; };" in _stanza(conf, "sec.test")


# ── serve-stale refresh + recursion limits ──────────────────────────────


def test_new_resolver_limits_render() -> None:
    out = _render_rate_limit_block(
        {
            "serve_stale_enabled": True,
            "stale_refresh_time": 30,
            "max_recursion_queries": 75,
            "max_query_count": 300,
        }
    )
    assert "    stale-refresh-time 30;" in out
    assert "    max-recursion-queries 75;" in out
    assert "    max-query-count 300;" in out


def test_stale_refresh_time_needs_serve_stale_on() -> None:
    assert "stale-refresh-time" not in _render_rate_limit_block(
        {"stale_refresh_time": 30}
    )
    assert _render_rate_limit_block({}) == ""


def test_resolver_limits_reach_named_conf(tmp_path: Path) -> None:
    conf = _named_conf(tmp_path, _bundle(max_recursion_queries=75, max_query_count=300))
    assert "    max-recursion-queries 75;\n" in _options(conf)
    assert "    max-query-count 300;" in _options(conf)
