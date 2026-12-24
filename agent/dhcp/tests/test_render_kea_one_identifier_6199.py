"""#6199 — Kea refuses a reservation that carries two identifiers."""

from __future__ import annotations

from spatium_dhcp_agent.render_kea import render


def _reservations(*statics: dict) -> list[dict]:
    doc = render(
        {
            "server": {},
            "global_options": {"lease_time": 3600},
            "scopes": [
                {
                    "subnet_cidr": "10.250.5.0/24",
                    "address_family": "ipv4",
                    "lease_time": 3600,
                    "pools": [],
                    "statics": list(statics),
                }
            ],
        }
    )
    return doc["Dhcp4"]["subnet4"][0]["reservations"]


def test_a_reservation_with_a_mac_and_a_client_id_renders_the_mac_only() -> None:
    (res,) = _reservations(
        {
            "ip_address": "10.250.5.50",
            "mac_address": "00:15:5d:0a:05:32",
            "client_id": "00-15-5d-0a-05-32",
        }
    )
    assert res == {"ip-address": "10.250.5.50", "hw-address": "00:15:5d:0a:05:32"}


def test_a_client_id_stands_in_for_a_missing_mac() -> None:
    (res,) = _reservations(
        {"ip_address": "10.250.5.51", "mac_address": None, "client_id": "ff:00:00:00:02"}
    )
    assert res == {"ip-address": "10.250.5.51", "client-id": "ff:00:00:00:02"}
