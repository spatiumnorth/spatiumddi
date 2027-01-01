"""The agent judges a zone index (``%...``) itself before writing an address.

``ipaddress`` takes any text after the ``%``, line breaks included, so a value
the control plane passed on has to be checked again where the file is written:
the entry is left out, a list that would widen by losing it denies, and only a
link-local server address may name an interface.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import powerdns
from spatium_dns_agent.drivers.bind9 import Bind9Driver, sinkhole_rdatas

BAD = ["fe80::1%eth0\nplain", "fe80::1%eth0 plain"]
ZONED = "fe80::1%eth0"


def _zone(name: str, **over: Any) -> dict[str, Any]:
    zone: dict[str, Any] = {
        "name": name,
        "type": "primary",
        "ttl": 3600,
        "serial": 1,
        "dynamic_update_enabled": False,
        "update_acl": [],
        "allow_transfer": None,
        "records": [],
    }
    zone.update(over)
    return zone


def _bundle(bad: str) -> dict[str, Any]:
    return {
        "options": {
            "forwarders": [bad, ZONED, "192.0.2.1"],
            "recursion_enabled": True,
            "allow_query": [bad],
            "allow_query_cache": [bad],
            "allow_recursion": [bad],
            "allow_transfer": [bad],
            "also_notify": [bad, ZONED],
            "allow_notify": [bad],
            "blackhole": [bad],
            "rrl_enabled": True,
            "rrl_exempt_clients": [bad],
            "dnssec_validation": "auto",
        },
        "acls": [{"name": "office", "entries": [{"value": bad}]}],
        "tsig_keys": [],
        "zones": [
            _zone("sec.test.", type="secondary", masters=[bad, ZONED]),
            _zone(
                "q.test.",
                allow_query=[bad],
                also_notify=[bad],
                records=[
                    {"name": "a", "type": "AAAA", "value": bad, "ttl": 60},
                    {"name": "b", "type": "AAAA", "value": "fd00::1", "ttl": 60},
                ],
            ),
            _zone("fwd.test.", type="forward", forwarders=[bad, "192.0.2.2"]),
        ],
    }


def _render(tmp_path: Path, bundle: dict[str, Any]) -> tuple[str, str]:
    Bind9Driver(state_dir=tmp_path).render(bundle)
    new = tmp_path / "rendered.new"
    zones = "".join(
        p.read_text() for p in sorted(new.rglob("*")) if p.is_file() and p.name != "named.conf"
    )
    return (new / "named.conf").read_text(), zones


@pytest.mark.parametrize("bad", BAD)
def test_no_file_holds_the_trailing_text(tmp_path: Path, bad: str) -> None:
    conf, zones = _render(tmp_path, _bundle(bad))
    assert "plain" not in conf
    assert "plain" not in zones
    assert "fd00::1" in zones
    assert f"forwarders {{ {ZONED}; 192.0.2.1; }};" in conf
    assert f"masters {{ {ZONED}; }};" in conf
    assert "allow-query { fe80::1; };" in conf
    assert "allow-recursion { fe80::1; };" in conf
    assert 'acl "office" { fe80::1; };' in conf


def test_a_view_list_matches_the_address_alone(tmp_path: Path) -> None:
    bundle = _bundle(BAD[0])
    bundle["zones"] = [_zone("v.test.", view_name="v")]
    bundle["views"] = [
        {
            "name": "v",
            "match_clients": [BAD[0]],
            "match_destinations": [BAD[0]],
            "allow_query": [BAD[0]],
            "recursion": True,
        }
    ]
    conf, _ = _render(tmp_path, bundle)
    assert "plain" not in conf
    # The agent's own health key stays; no operator address is left.
    matched = [ln.strip() for ln in conf.splitlines() if ln.startswith("    match-")]
    assert matched == [
        'match-clients { key "spatium-health-1"; fe80::1; };',
        'match-destinations { key "spatium-health-1"; fe80::1; };',
    ]


def test_sinkhole_address_with_a_zone_is_not_used() -> None:
    rdatas, usable = sinkhole_rdatas(BAD[0])
    assert usable is False
    assert rdatas == ("A 0.0.0.0", "AAAA ::")


@pytest.mark.parametrize("bad", BAD)
def test_powerdns_leaves_the_entry_out(bad: str) -> None:
    assert powerdns._pdns_masters([bad, "192.0.2.1"]) == ["192.0.2.1"]
    cidrs, _keys = powerdns._axfr_grants([bad, "192.0.2.0/24"], {}, "z.test.")
    assert cidrs == ["192.0.2.0/24"]
