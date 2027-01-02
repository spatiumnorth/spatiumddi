"""#6198 — Kea has no exclusion ranges, so they are cut out of the pools.

A Windows DHCP import stores a scope as Windows has it: one dynamic range with
the exclusions as ``excluded`` pools inside it.
"""

from __future__ import annotations

from spatium_dhcp_agent.render_kea import render


def _pool(start: str, end: str, pool_type: str = "dynamic", **extra: object) -> dict:
    return {"start_ip": start, "end_ip": end, "pool_type": pool_type, **extra}


def _subnet(pools: list[dict], cidr: str = "10.250.5.0/24") -> dict:
    v6 = ":" in cidr
    doc = render(
        {
            "server": {},
            "global_options": {"lease_time": 3600},
            "scopes": [
                {
                    "subnet_cidr": cidr,
                    "address_family": "ipv6" if v6 else "ipv4",
                    "lease_time": 3600,
                    "pools": pools,
                    "statics": [],
                }
            ],
        }
    )
    return doc["Dhcp6"]["subnet6"][0] if v6 else doc["Dhcp4"]["subnet4"][0]


def _ranges(pools: list[dict], cidr: str = "10.250.5.0/24") -> list[str]:
    return [p["pool"] for p in _subnet(pools, cidr).get("pools", [])]


DYN = _pool("10.250.5.110", "10.250.5.190")


def test_an_exclusion_inside_the_pool_splits_it() -> None:
    assert _ranges([DYN, _pool("10.250.5.130", "10.250.5.139", "excluded")]) == [
        "10.250.5.110 - 10.250.5.129",
        "10.250.5.140 - 10.250.5.190",
    ]


def test_several_exclusions_at_the_edges_and_inside() -> None:
    assert _ranges(
        [
            DYN,
            _pool("10.250.5.180", "10.250.5.200", "excluded"),
            _pool("10.250.5.100", "10.250.5.115", "excluded"),
            _pool("10.250.5.140", "10.250.5.140", "reserved"),
            _pool("10.250.5.141", "10.250.5.149", "excluded"),
        ]
    ) == ["10.250.5.116 - 10.250.5.139", "10.250.5.150 - 10.250.5.179"]


def test_a_pool_covered_completely_is_not_rendered() -> None:
    subnet = _subnet([DYN, _pool("10.250.5.100", "10.250.5.200", "excluded")])
    assert "pools" not in subnet


def test_each_part_keeps_the_pool_class_and_options() -> None:
    pools = _subnet(
        [
            _pool(
                "10.250.5.110",
                "10.250.5.190",
                class_restriction="phones",
                options_override={"dns-servers": ["10.9.9.9"]},
            ),
            _pool("10.250.5.150", "10.250.5.150", "excluded"),
        ]
    )["pools"]
    assert len(pools) == 2
    for pool in pools:
        assert pool["client-class"] == "phones"
        assert pool["option-data"][0]["data"] == "10.9.9.9"


def test_v6_exclusions() -> None:
    assert _ranges(
        [
            _pool("2001:db8::100", "2001:db8::1ff"),
            _pool("2001:db8::180", "2001:db8::18f", "excluded"),
        ],
        "2001:db8::/64",
    ) == ["2001:db8::100 - 2001:db8::17f", "2001:db8::190 - 2001:db8::1ff"]


def test_a_pool_nothing_overlaps_renders_as_sent() -> None:
    assert _ranges([DYN, _pool("10.250.5.20", "10.250.5.30", "excluded")]) == [
        "10.250.5.110 - 10.250.5.190"
    ]
