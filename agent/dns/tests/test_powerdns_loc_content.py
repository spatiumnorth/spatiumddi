"""PowerDNS: a LOC value BIND accepts is sent in the form PowerDNS accepts (#4572).

PowerDNS refuses ``52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m``
(``Not in expected format``) and wants ``... 10000.00m 10.00m``; the refused
rrset failed every structural apply of its zone.
"""

from __future__ import annotations

import pytest

from spatium_dns_agent.drivers.powerdns import _record_content

CANON = "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000.00m 10.00m"


@pytest.mark.parametrize(
    "value",
    [
        "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m",
        "52 22 23 N 4 53 32 E -2m 0m 10000m 10m",
        "52 22 23.000 n 4 53 32.000 e -2.00m 0.00m 10000m 10m",
        "  " + CANON + "  ",
    ],
)
def test_loc_sent_in_powerdns_form(value: str) -> None:
    assert _record_content({"type": "LOC", "value": value}, "example.com") == CANON


def test_unparseable_loc_is_sent_as_typed() -> None:
    assert _record_content({"type": "LOC", "value": "garbage"}, "example.com") == "garbage"


# #5432: dnspython's to_text() drops size / precisions when all three are the
# defaults, and PowerDNS refuses the short form.
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            "37 23 30.900 N 121 59 19.000 W 7m",
            "37 23 30.900 N 121 59 19.000 W 7.00m 1.00m 10000.00m 10.00m",
        ),
        (
            "37 23 30.900 N 121 59 19.000 W 7.00m 1m 10000m 10m",
            "37 23 30.900 N 121 59 19.000 W 7.00m 1.00m 10000.00m 10.00m",
        ),
        (
            "37 23 30.900 N 121 59 19.000 W 7m 5m 20000m 100m",
            "37 23 30.900 N 121 59 19.000 W 7.00m 5.00m 20000.00m 100.00m",
        ),
        (
            "37 23 30.900 N 121 59 19.000 W 7m 1m 10000m 1m",
            "37 23 30.900 N 121 59 19.000 W 7.00m 1.00m 10000.00m 1.00m",
        ),
    ],
)
def test_loc_always_prints_size_and_precisions(value: str, expected: str) -> None:
    assert _record_content({"type": "LOC", "value": value}, "example.com") == expected
