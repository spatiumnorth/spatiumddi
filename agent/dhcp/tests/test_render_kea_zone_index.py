"""An address with a zone index (``%...``) is left out of the Kea config.

``ipaddress`` takes any text after the ``%``, and Kea refuses a whole config
over one address it cannot read, so the agent checks what it is given.
"""

from __future__ import annotations

from spatium_dhcp_agent import radvd_apply
from spatium_dhcp_agent.render_kea import (
    _options_from_mapping,
    _options_from_mapping_v6,
    render,
)

BAD = "fe80::1%eth0\nplain"


def test_v4_option_keeps_the_usable_addresses() -> None:
    out = _options_from_mapping(
        {"dns-servers": ["192.0.2.1", BAD], "ntp-servers": [BAD]}
    )
    assert [(e["name"], e["data"]) for e in out] == [
        ("domain-name-servers", "192.0.2.1")
    ]


def test_v6_option_keeps_the_usable_addresses() -> None:
    out = _options_from_mapping_v6({"dns_servers": ["fd00::1", BAD]})
    assert [e["data"] for e in out] == ["fd00::1"]
    assert _options_from_mapping_v6({"dns_servers": [BAD]}) == []


def test_relay_address_is_left_out() -> None:
    bundle = {
        "scopes": [
            {
                "subnet_cidr": "192.0.2.0/24",
                "address_family": "ipv4",
                "relay_addresses": [BAD, "192.0.2.254"],
                "pools": [],
                "statics": [],
            }
        ]
    }
    subnet = render(bundle)["Dhcp4"]["subnet4"][0]
    assert subnet["relay"] == {"ip-addresses": ["192.0.2.254"]}


def test_managed_radvd_config_is_not_replaced(tmp_path, monkeypatch) -> None:
    path = tmp_path / "radvd.conf"
    path.write_text("kept\n")
    monkeypatch.setenv("RADVD_MANAGED", "1")
    monkeypatch.setenv("RADVD_CONFIG_PATH", str(path))
    radvd_apply.apply_radvd(f"interface eth0 {{ RDNSS {BAD} {{}}; }};\n")
    assert path.read_text() == "kept\n"
