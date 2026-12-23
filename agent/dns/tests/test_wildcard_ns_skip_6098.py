"""A stored wildcard NS record must not take its zone down (#6098).

named refuses the whole zone (``invalid NS owner name (wildcard)``). The API
refuses new ones; the agent leaves a stored one out and reports it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from spatium_dns_agent.drivers.bind9 import Bind9Driver

ORIGIN = "corp.example.test."


def _rec(name: str, rtype: str, value: str) -> dict[str, Any]:
    return {
        "name": name,
        "type": rtype,
        "ttl": 300,
        "value": value,
        "priority": None,
        "weight": None,
        "port": None,
    }


def _bundle(records: list[dict[str, Any]]) -> dict[str, Any]:
    zone = {
        "id": ORIGIN,
        "name": ORIGIN,
        "type": "primary",
        "ttl": 3600,
        "serial": 2026100101,
        "forwarders": [],
        "forward_only": False,
        "view_name": None,
        "primary_ns": "ns1.example.net.",
        "admin_email": "hostmaster.example.net.",
        "records": records,
    }
    return {
        "server": {"name": "s1", "driver": "bind9"},
        "options": {},
        "acls": [],
        "views": [],
        "zones": [zone],
        "blocklists": [],
        "tsig_keys": [],
        "pending_ops": [],
    }


def test_wildcard_ns_is_left_out_and_reported(tmp_path: Path) -> None:
    d = Bind9Driver(state_dir=tmp_path)
    d.render(
        _bundle(
            [
                _rec("*", "NS", "ns1.example.net."),
                _rec("*.x", "NS", "ns1.example.net."),
                _rec("sub", "NS", "ns1.example.net."),
                _rec("*.w", "A", "192.0.2.9"),
                _rec("*.d", "DNAME", "example.net."),
                _rec("www", "A", "192.0.2.1"),
            ]
        )
    )
    text = next((tmp_path / "rendered.new" / "zones").rglob("*.db")).read_text()

    assert not [ln for ln in text.splitlines() if ln.startswith("*") and " NS " in ln]
    for line in ("sub 300 IN NS", "*.w 300 IN A", "*.d 300 IN DNAME", "www 300 IN A"):
        assert line in text
    refused = d.refused_zones()
    assert len(refused) == 2
    assert all("wildcard" in r and r.startswith("corp.example.test: record ") for r in refused)
