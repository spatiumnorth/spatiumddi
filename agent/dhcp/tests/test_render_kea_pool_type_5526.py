"""#5526 — the agent and the server preview apply one rule to a pool's type:
only the exact type is rendered; an empty or unknown type is not served."""

from __future__ import annotations

from typing import Any

from spatium_dhcp_agent.render_kea import render


def _pools(*pool_types: Any) -> list[str]:
    pools = [
        {"start_ip": f"10.0.9.{10 + 10 * i}", "end_ip": f"10.0.9.{19 + 10 * i}", "pool_type": t}
        for i, t in enumerate(pool_types)
    ]
    # A bundle that predates the key entirely.
    pools.append({"start_ip": "10.0.9.200", "end_ip": "10.0.9.210"})
    doc = render(
        {
            "server": {"dhcp_socket_type": "raw"},
            "global_options": {"lease_time": 3600},
            "scopes": [
                {
                    "subnet_cidr": "10.0.9.0/24",
                    "address_family": "ipv4",
                    "is_active": True,
                    "lease_time": 3600,
                    "options": {},
                    "pools": pools,
                    "statics": [],
                }
            ],
        }
    )["Dhcp4"]
    return [p["pool"] for p in doc["subnet4"][0]["pools"]]


def test_only_exact_dynamic_is_served_empty_and_unknown_are_not() -> None:
    served = _pools("dynamic", "", "Dynamic", "excluded", "xdj13-not-a-type")
    assert served == ["10.0.9.10 - 10.0.9.19", "10.0.9.200 - 10.0.9.210"]
