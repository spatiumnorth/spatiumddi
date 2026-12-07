"""#5063 — a directly attached DHCPv6 subnet is bound to its host interface.

Kea selects a direct client's subnet6 by the interface the SOLICIT arrived on
(the client sends from a link-local address), so a subnet6 without
``interface`` answers every direct client NoAddrsAvail. The agent derives the
interface from the host's global addresses (``v6_unicast``).
"""

from __future__ import annotations

from spatium_dhcp_agent.render_kea import render

ULA = "fd00:55::/64"


def _scope(cidr: str = ULA, **extra) -> dict:
    s = {
        "subnet_cidr": cidr,
        "address_family": "ipv6",
        "v6_address_mode": "stateful",
        "lease_time": 3600,
        "pools": [
            {
                "start_ip": "fd00:55::100",
                "end_ip": "fd00:55::1ff",
                "pool_type": "dynamic",
            }
        ],
        "options": {},
    }
    s.update(extra)
    return s


def _subnets6(scopes, v6_unicast, **server_extra) -> list[dict]:
    server = {"name": "dhcp1", "interfaces": ["*"]}
    server.update(server_extra)
    bundle = {
        "server": server,
        "global_options": {"lease_time": 3600},
        "scopes": scopes,
    }
    return render(bundle, v6_unicast=v6_unicast)["Dhcp6"]["subnet6"]


def test_prefix_on_host_interface_renders_interface() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:55::10")])
    assert sn["interface"] == "eth1"


def test_global_unicast_prefix_renders_interface() -> None:
    (sn,) = _subnets6([_scope("2001:db8:55::/64")], [("eth1", "2001:db8:55::10")])
    assert sn["interface"] == "eth1"


def test_relayed_scope_on_own_link_still_binds_interface() -> None:
    # Kea uses ``interface`` only for messages with no relay link-address,
    # so binding does not change relayed selection and serves direct clients.
    (sn,) = _subnets6(
        [_scope(relay_addresses=["fd00:55::1"])], [("eth1", "fd00:55::10")]
    )
    assert sn["interface"] == "eth1"
    assert sn["relay"] == {"ip-addresses": ["fd00:55::1"]}


def test_no_host_match_has_no_interface() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:99::10")])
    assert "interface" not in sn


def test_two_matching_interfaces_has_no_interface() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:55::10"), ("eth2", "fd00:55::11")])
    assert "interface" not in sn


def test_same_interface_two_addresses_still_binds() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:55::10"), ("eth1", "fd00:55::11")])
    assert sn["interface"] == "eth1"


def test_no_host_addresses_has_no_interface() -> None:
    (sn,) = _subnets6([_scope()], None)
    assert "interface" not in sn


def test_explicit_interface_list_without_it_has_no_interface() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:55::10")], interfaces=["eth0"])
    assert "interface" not in sn


def test_explicit_interface_list_with_it_binds() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:55::10")], interfaces=["eth1"])
    assert sn["interface"] == "eth1"


def test_relay_socket_mode_has_no_interface() -> None:
    (sn,) = _subnets6([_scope()], [("eth1", "fd00:55::10")], dhcp_socket_type="udp")
    assert "interface" not in sn


def test_v4_subnet_unaffected() -> None:
    bundle = {
        "server": {"name": "dhcp1", "interfaces": ["*"]},
        "global_options": {"lease_time": 3600},
        "scopes": [
            {
                "subnet_cidr": "192.0.2.0/24",
                "lease_time": 3600,
                "pools": [{"start_ip": "192.0.2.100", "end_ip": "192.0.2.200"}],
                "options": {},
            },
            _scope(),
        ],
    }
    out = render(bundle, v6_unicast=[("eth1", "fd00:55::10")])
    assert "interface" not in out["Dhcp4"]["subnet4"][0]


def test_interface_list_with_address_suffix_entry_binds() -> None:
    (sn,) = _subnets6(
        [_scope()], [("eth1", "fd00:55::10")], interfaces=["eth1/fd00:55::10"]
    )
    assert sn["interface"] == "eth1"
