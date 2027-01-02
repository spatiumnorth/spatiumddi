"""#6797 — an MX / SRV value holding its numbers is not sent with them twice."""

from __future__ import annotations

from spatium_dns_agent.drivers.technitium import _record_params


def test_technitium_sends_the_numbers_in_their_own_fields() -> None:
    mx = _record_params("MX", "30 mail.example.com.", {"priority": 5})
    assert mx == {"exchange": "mail.example.com", "preference": 30}
    srv = _record_params(
        "SRV",
        "10 6 5061 sip.example.com.",
        {"priority": 1, "weight": 2, "port": 3},
    )
    assert srv == {
        "target": "sip.example.com",
        "priority": 10,
        "weight": 6,
        "port": 5061,
    }
