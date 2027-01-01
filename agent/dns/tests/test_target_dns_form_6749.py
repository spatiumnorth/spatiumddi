"""#6749 — a target stored with a letter outside ASCII is served in DNS form.

The control plane stores ``xn--`` now; a row stored before reaches the agent
as typed, and writing it into a zone file served the raw bytes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from spatium_dns_agent.drivers.bind9 import Bind9Driver, _wire_value
from spatium_dns_agent.drivers.powerdns import _record_content
from spatium_dns_agent.drivers.technitium import _record_params


def _rec(name: str, rtype: str, value: str, **extra: Any) -> dict[str, Any]:
    return {"name": name, "type": rtype, "value": value, "ttl": None, **extra}


def test_zone_file_writes_the_dns_form(tmp_path: Path) -> None:
    zone = {
        "name": "example.com.",
        "serial": 7,
        "records": [
            _rec("shop", "CNAME", "www.münchen.example."),
            _rec("old", "DNAME", "straße.example."),
            _rec("near", "CNAME", "münchen"),
            _rec("@", "MX", "10 münchen.example.", priority=10),
        ],
    }
    path = tmp_path / "db.example.com"
    Bind9Driver(state_dir=tmp_path)._write_zone_file(path, zone)
    text = path.read_text()
    assert "IN CNAME www.xn--mnchen-3ya.example.\n" in text
    # IDNA2008, as the control plane: not "strasse".
    assert "IN DNAME xn--strae-oqa.example.\n" in text
    # No final dot typed, none added.
    assert "IN CNAME xn--mnchen-3ya\n" in text
    assert "IN MX 10 xn--mnchen-3ya.example.\n" in text
    assert text.isascii()


def test_record_ops_and_the_other_drivers_use_the_dns_form() -> None:
    assert _wire_value("CNAME", "straße.example.", {}) == "xn--strae-oqa.example."
    assert (
        _record_content(_rec("shop", "CNAME", "straße.example"), "example.com.")
        == "xn--strae-oqa.example.example.com."
    )
    assert _record_params("CNAME", "straße.example.", {}) == {"cname": "xn--strae-oqa.example"}
