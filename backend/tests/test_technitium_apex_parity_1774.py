"""The agentless apex translation answers as the agent's does (#1774).

``app/services/technitium/apex.py`` is ``zone_apex`` from
``agent/dns/spatium_dns_agent/drivers/technitium.py``, which cannot be shared
because the agent ships as its own package. The same zone must give the same
NS set and SOA on both, or a zone moved between the two drivers is rewritten.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from app.services.technitium.apex import zone_apex

_AGENT_ROOT = Path(__file__).parents[2] / "agent/dns"
_AGENT = _AGENT_ROOT / "spatium_dns_agent/drivers/technitium.py"


def _agent_zone_apex() -> Any:
    # Imported as the package it is: the driver's relative imports fail when it
    # is loaded as a bare file, and a skip on that failure made this test skip
    # on every run, CI's included, while it reported nothing wrong.
    sys.path.insert(0, str(_AGENT_ROOT))
    try:
        from spatium_dns_agent.drivers import technitium
    finally:
        sys.path.remove(str(_AGENT_ROOT))
    return technitium._zone_apex


_ZONES = [
    {},
    {"ttl": 3600, "refresh": 7200},
    {"ttl": 3600, "refresh": 7200, "retry": 600, "expire": 86400, "minimum": 300, "records": []},
    {"primary_ns": "ns1.example.com.", "admin_email": "hostmaster.example.com."},
    {
        "primary_ns": "ns1",
        "admin_email": "ops@example.com",
        "refresh": 1,
        "minimum": 60,
        "ttl": 300,
    },
    {
        "primary_ns": "ns1.example.com",
        "ttl": 3600,
        "records": [
            {"type": "NS", "name": "@", "value": "ns2.example.com.", "ttl": 600},
            {"type": "NS", "name": "example.com.", "value": "ns3", "ttl": None},
            {"type": "NS", "name": "kid", "value": "ns.kid.example.com."},
            {"type": "A", "name": "@", "value": "10.0.0.1"},
        ],
    },
    {"records": [{"type": "NS", "name": "@", "value": "@"}], "admin_email": "a\\.b.example.com."},
]


@pytest.mark.skipif(not _AGENT.exists(), reason="agent package not in this checkout")
@pytest.mark.parametrize("zone", _ZONES)
def test_the_same_zone_gives_the_same_apex(zone: dict[str, Any]) -> None:
    assert zone_apex("example.com", zone) == _agent_zone_apex()("example.com", zone)
