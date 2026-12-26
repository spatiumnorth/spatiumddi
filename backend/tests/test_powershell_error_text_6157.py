"""#6157: a PowerShell error record keeps its cause when it is cut to length.

The records below are what a Windows Server 2025 DNS server answered with its DNS
service stopped, copied from the API log.
"""

from __future__ import annotations

import pytest

from app.drivers import _winrm
from app.drivers._winrm import ps_error_text
from tests.test_winrm_noninteractive_6175 import _fake_session

ZONE_NOT_READ = (
    "winrm exit=1: Get-DnsServerZone : Failed to get the zone information for 6.97.10.in-addr.arpa on server WINLAB-DHCP1.\n"
    "At line:4 char:13\n"
    "+     $zone = Get-DnsServerZone -Name '6.97.10.in-addr.arpa' -ErrorActi ...\n"
    "+             ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n"
    "    + CategoryInfo          : NotSpecified: (6.97.10.in-addr.arpa:root/Microsoft/...S_DnsServerZone) [Get-DnsServerZon \n"
    "   e], CimException\n"
    "    + FullyQualifiedErrorId : WIN32 1722,Get-DnsServerZone"
)

WRITE_AND_RESTORE_FAILED = (
    "winrm exit=1: Get-DnsServerZone : Failed to get the zone information for t6157a.lab.test on server WINLAB-DHCP1.\n"
    "At line:5 char:11\n"
    "+ if (-not (Get-DnsServerZone -Name 't6157a.lab.test' -ErrorAction Sile ...\n"
    "+           ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n"
    "    + CategoryInfo          : NotSpecified: (t6157a.lab.test:root/Microsoft/...S_DnsServerZone) [Get-DnsServerZone], C \n"
    "   imException\n"
    "    + FullyQualifiedErrorId : WIN32 1722,Get-DnsServerZone\n"
    " \n"
    "Get-DnsServerResourceRecord : Failed to get the zone information for t6157a.lab.test on server WINLAB-DHCP1.\n"
    "At line:8 char:10\n"
    "+ $old = @(Get-DnsServerResourceRecord -ZoneName 't6157a.lab.test' -Nam ...\n"
    "+          ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n"
    "    + CategoryInfo          : NotSpecified: (t6157a.lab.test:root/Microsoft/...rResourceRecord) [Get-DnsServerResource \n"
    "   Record], CimException\n"
    "    + FullyQualifiedErrorId : WIN32 1722,Get-DnsServerResourceRecord\n"
    " \n"
    "Failed to get the zone information for t6157a.lab.test on server WINLAB-DHCP1. (restoring the previous records also \n"
    "failed: Failed to get the zone information for t6157a.lab.test on server WINLAB-DHCP1.)\n"
    "At line:22 char:9\n"
    '+         throw "$($f.Exception.Message) (restoring the previous record ...\n'
    "+         ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n"
    "    + CategoryInfo          : OperationStopped: (Failed to get t... WINLAB-DHCP1.):String) [], RuntimeException\n"
    "    + FullyQualifiedErrorId : Failed to get the zone information for t6157a.lab.test on server WINLAB-DHCP1. (restorin \n"
    "   g the previous records also failed: Failed to get the zone information for t6157a.lab.test on server WINLAB-DHCP1.  \n"
    "  )"
)

MESSAGE = (
    "winrm exit=1: Get-DnsServerZone : Failed to get the zone information for "
    "6.97.10.in-addr.arpa on server WINLAB-DHCP1."
)
CAUSE = "(FullyQualifiedErrorId : WIN32 1722,Get-DnsServerZone)"


def test_message_then_cause_without_the_position_block() -> None:
    assert ps_error_text(ZONE_NOT_READ) == f"{MESSAGE} {CAUSE}"


def test_what_a_windows_call_raises_is_already_shortened(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = ZONE_NOT_READ.removeprefix("winrm exit=1: ")
    _fake_session(monkeypatch, body.encode(), 1)

    with pytest.raises(RuntimeError) as caught:
        _winrm.run_ps("host", {"username": "u", "password": "p"}, "Get-Date")

    assert str(caught.value) == f"{MESSAGE} {CAUSE}"


def test_the_cause_survives_the_300_characters_the_zone_warning_keeps() -> None:
    said = ps_error_text(" ".join(ps_error_text(ZONE_NOT_READ).split()), 300)
    assert len(said) <= 300
    assert said.endswith(CAUSE)


def test_a_message_longer_than_the_cap_is_what_gets_cut() -> None:
    said = ps_error_text(ps_error_text(ZONE_NOT_READ), 120)
    assert len(said) == 120
    assert said.startswith("winrm exit=1: Get-DnsServerZone : Failed")
    assert said.endswith(f"\u2026 {CAUSE}")


def test_several_records_keep_each_message_and_quote_no_script() -> None:
    said = ps_error_text(WRITE_AND_RESTORE_FAILED)
    assert "Get-DnsServerResourceRecord : Failed to get the zone information" in said
    assert "restoring the previous records also failed" in said
    assert "WIN32 1722,Get-DnsServerResourceRecord)" in said
    assert "At line" not in said and "CategoryInfo" not in said and "~" not in said
    assert "Get-DnsServerZone -Name" not in said
    # A ``throw`` names its message as the id; it is not said twice.
    assert said.count("restoring the previous records") == 1


def test_the_source_line_with_a_credential_is_dropped() -> None:
    record = (
        "Add-Thing : Access is denied.\n"
        "At line:2 char:1\n"
        "+ Add-Thing -SharedSecret 'hunter2'\n"
        "+ ~~~~~~~~~\n"
        "    + CategoryInfo          : PermissionDenied: (x:String) [], CimException\n"
        "    + FullyQualifiedErrorId : WIN32 5,Add-Thing\n"
    )
    assert ps_error_text(record) == (
        "Add-Thing : Access is denied. (FullyQualifiedErrorId : WIN32 5,Add-Thing)"
    )


def test_text_that_is_no_error_record_is_only_cut() -> None:
    assert ps_error_text("") == ""
    assert ps_error_text("+ 1\nplain") == "+ 1\nplain"
    assert ps_error_text("x" * 100_000, 300) == "x" * 300


def test_text_that_is_only_position_lines_is_not_emptied() -> None:
    text = "winrm exit=1: At line:4 char:13\n+     Get-DnsServerZone\n    + CategoryInfo : x"

    assert ps_error_text(text) == text
