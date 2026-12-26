"""String options keep their commas: preview render and Kea import (#6538).

The agent's renderer does the same
(``agent/dhcp/tests/test_render_kea_string_escape_6538.py``).
"""

from __future__ import annotations

import json

import pytest

from app.drivers.dhcp.kea import _STRING_OPTION_CODES, _render_option_data
from app.services.dhcp_import.kea_parser import _parse_option_data

AVAYA = "MCIPADD=192.0.2.10,MCPORT=1719"


def _data(entries: list[dict]) -> dict:
    return {e.get("name") or e.get("code"): e["data"] for e in entries}


def test_the_string_codes_are_the_option_defs_typed_string() -> None:
    assert _STRING_OPTION_CODES == {132, 160, 161, 176, 242}


def test_preview_escapes_strings_and_leaves_lists() -> None:
    got = _data(
        _render_option_data(
            {
                "tftp-server-name": AVAYA,
                "bootfile-name": "a\\b,c",
                "code:242": AVAYA.replace(",", "\\,"),
                "dns-servers": ["192.0.2.1", "192.0.2.2"],
                "code:150": "192.0.2.5,192.0.2.6",
            }
        )
    )

    assert got == {
        "tftp-server-name": "MCIPADD=192.0.2.10\\,MCPORT=1719",
        "boot-file-name": "a\\\\b\\,c",
        242: "MCIPADD=192.0.2.10\\,MCPORT=1719",
        "domain-name-servers": "192.0.2.1, 192.0.2.2",
        150: "192.0.2.5,192.0.2.6",
    }


@pytest.mark.parametrize(
    "value",
    [AVAYA, "boot\\x64\\wds.com", "\\\\srv\\share,x", "ends\\", "http://h/b?a=1,2"],
)
def test_importing_our_own_render_reads_the_value_back(value: str) -> None:
    options = {"tftp-server-name": value, "bootfile-name": value, "code:242": value}
    # Through JSON, as an uploaded file is.
    rendered = json.loads(json.dumps(_render_option_data(options)))

    assert _parse_option_data(rendered, address_family="ipv4") == options


def test_importing_the_v6_boot_file_url_reads_it_back() -> None:
    options = {"bootfile-name": "http://h/b?a=1,2"}
    rendered = _render_option_data(options, address_family="ipv6")

    assert _parse_option_data(rendered, address_family="ipv6") == options


def test_import_keeps_a_bare_comma_and_still_splits_lists() -> None:
    got = _parse_option_data(
        [
            {"name": "boot-file-name", "data": "a,b"},
            {"code": 176, "data": AVAYA},
            {"name": "domain-name-servers", "data": "192.0.2.1, 192.0.2.2"},
        ],
        address_family="ipv4",
    )

    assert got == {
        "bootfile-name": "a,b",
        "code:176": AVAYA,
        "dns-servers": ["192.0.2.1", "192.0.2.2"],
    }
