"""A string option reaches Kea escaped, so the client gets all of it (#6538).

Kea splits ``data`` at every unescaped comma and a string option keeps the
first piece. The control plane's preview mirrors this
(``backend/tests/test_dhcp_option_commas_6538.py``).
"""

from __future__ import annotations

from typing import Any

import pytest

from spatium_dhcp_agent.render_kea import _STRING_OPTION_CODES, _escape_string, render

AVAYA = "MCIPADD=192.0.2.10,MCPORT=1719,HTTPSRVR=192.0.2.11"
ESCAPED = "MCIPADD=192.0.2.10\\,MCPORT=1719\\,HTTPSRVR=192.0.2.11"


def _kea_reads(data: str) -> list[str]:
    """``isc::util::str::tokens(data, ",", escape=true)`` of Kea 3.2.1."""
    out: list[str] = []
    token, escaped, in_token = "", False, False
    for c in data:
        if c == ",":
            if not in_token:
                continue
            if escaped:
                token, escaped = token + c, False
            else:
                out.append(token)
                token, in_token = "", False
        elif c == "\\":
            in_token = True
            if escaped:
                token, escaped = token + c, False
            else:
                escaped = True
        else:
            in_token = True
            if escaped:
                token, escaped = token + "\\", False
            token += c
    if escaped:
        token += "\\"
    if token:
        out.append(token)
    return out


@pytest.mark.parametrize(
    ("typed", "received"),
    [
        (AVAYA, AVAYA),
        # An operator's hand escape, the only way round before, still a comma.
        (ESCAPED, AVAYA),
        ("boot\\x64\\wdsnbp.com", "boot\\x64\\wdsnbp.com"),
        ("\\\\server\\share,x", "\\\\server\\share,x"),
        ("ends in a backslash\\", "ends in a backslash\\"),
        (",leading", ",leading"),
        ("a,,b", "a,,b"),
        ("x" * 250 + ",y", "x" * 250 + ",y"),
    ],
)
def test_the_client_receives_what_was_typed(typed: str, received: str) -> None:
    assert _kea_reads(_escape_string(typed)) == [received]


def _doc(**bundle: Any) -> dict[str, Any]:
    return render({"server": {}, **bundle})


def _data(entries: list[dict[str, Any]]) -> dict[Any, str]:
    return {e.get("name") or e.get("code"): e["data"] for e in entries}


def test_every_level_escapes_strings_and_leaves_lists() -> None:
    options = {
        "bootfile-name": "http://h/b?a=1,2",
        "tftp-server-name": "a,b",
        "dns-servers": ["192.0.2.1", "192.0.2.2"],
        "ntp-servers": "192.0.2.3, 192.0.2.4",
        "domain-search": ["a.example", "b.example"],
        "code:150": "192.0.2.5,192.0.2.6",
        **{f"code:{c}": AVAYA for c in _STRING_OPTION_CODES},
    }
    want = {
        "boot-file-name": "http://h/b?a=1\\,2",
        "tftp-server-name": "a\\,b",
        "domain-name-servers": "192.0.2.1, 192.0.2.2",
        "ntp-servers": "192.0.2.3, 192.0.2.4",
        "domain-search": "a.example, b.example",
        150: "192.0.2.5,192.0.2.6",
        **{c: ESCAPED for c in _STRING_OPTION_CODES},
    }
    doc = _doc(
        global_options=options,
        scopes=[
            {
                "subnet_cidr": "192.0.2.0/24",
                "options": options,
                "pools": [
                    {
                        "start_ip": "192.0.2.10",
                        "end_ip": "192.0.2.20",
                        "options_override": options,
                    }
                ],
                "statics": [
                    {
                        "ip_address": "192.0.2.30",
                        "mac_address": "02:00:00:00:00:01",
                        "options_override": options,
                    }
                ],
            }
        ],
        client_classes=[{"name": "c", "match_expression": "true", "options": options}],
        phone_classes=[{"name": "p", "match_expression": "true", "options": options}],
        device_policy_classes=[
            {"name": "d", "match_expression": "true", "options": options}
        ],
        option_defs=[
            {"name": f"o{c}", "code": c, "space": "dhcp4", "type": "string"}
            for c in _STRING_OPTION_CODES
        ]
        + [{"name": "o150", "code": 150, "space": "dhcp4", "type": "ipv4-address"}],
    )["Dhcp4"]

    (subnet,) = doc["subnet4"]
    levels = [doc, subnet, subnet["pools"][0], subnet["reservations"][0]]
    levels += doc["client-classes"][:3]
    for level in levels:
        got = _data([e for e in level["option-data"] if "client-classes" not in e])
        assert got == want, level


def test_the_v6_boot_file_url_is_escaped_and_the_lists_are_not() -> None:
    doc = _doc(
        scopes=[
            {
                "subnet_cidr": "2001:db8::/64",
                "address_family": "ipv6",
                "options": {
                    "bootfile-name": "http://h/b?a=1,2",
                    "dns-servers": ["2001:db8::1", "2001:db8::2"],
                },
            }
        ]
    )["Dhcp6"]

    assert _data(doc["subnet6"][0]["option-data"]) == {
        "bootfile-url": "http://h/b?a=1\\,2",
        "dns-servers": "2001:db8::1, 2001:db8::2",
    }


def test_the_string_codes_are_the_ones_the_control_plane_types_as_string() -> None:
    # Pinned on both sides; the backend derives its set from its option-defs.
    assert _STRING_OPTION_CODES == {132, 160, 161, 176, 242}
