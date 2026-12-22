"""#5526 — the agent keeps serving a pool whose type is empty or absent as
dynamic. The control plane no longer writes either (the API normalises the
type, a migration folds stored "" to "dynamic"), but a cached previous.json
or an unmigrated older control plane can still carry one, and dropping the
range from a running server on upgrade would be a silent outage. A non-empty
unknown word, or a wrong case, is not served."""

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


def test_empty_and_absent_type_is_dynamic_unknown_word_is_not_served() -> None:
    served = _pools("dynamic", "", "Dynamic", "excluded", "xdj13-not-a-type", None)
    assert served == [
        "10.0.9.10 - 10.0.9.19",
        "10.0.9.20 - 10.0.9.29",
        "10.0.9.60 - 10.0.9.69",
        "10.0.9.200 - 10.0.9.210",
    ]
