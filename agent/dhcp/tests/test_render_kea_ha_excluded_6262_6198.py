"""#6262 with #6198: excluded ranges are cut first, what is left is split.

The two fixes reached this branch from different sides, and git merges the
renderer without a conflict. These hold the combination: the two servers'
shares never overlap, neither holds an excluded address, and the control
plane having cut the pools already (or not) changes nothing.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest

from spatium_dhcp_agent.render_kea import render

GOLDEN_BUNDLE = Path(__file__).parent / "fixtures" / "kea_golden_bundle.json"


def _range(start: str, end: str, kind: str = "dynamic", **extra: object) -> dict:
    return {"start_ip": start, "end_ip": end, "pool_type": kind, **extra}


def _bundle(pools: list[dict], mode: str, this: str = "kea-1") -> dict:
    bundle = json.loads(GOLDEN_BUNDLE.read_text())
    bundle["failover"]["mode"] = mode
    bundle["failover"]["this_server_name"] = this
    bundle["failover"]["peers"][1]["role"] = (
        "standby" if mode == "hot-standby" else "secondary"
    )
    bundle["client_classes"] = [{"name": "phones", "match_expression": "1 == 1"}]
    bundle["scopes"][0]["subnet_cidr"] = "192.0.2.0/24"
    bundle["scopes"][0]["statics"] = []
    bundle["scopes"][0]["pools"] = pools
    return bundle


def _addresses(text: str) -> set[int]:
    low, _, high = text.partition(" - ")
    return set(
        range(
            int(ipaddress.IPv4Address(low)),
            int(ipaddress.IPv4Address(high.strip())) + 1,
        )
    )


def _ip(last: int) -> int:
    return int(ipaddress.IPv4Address(f"192.0.2.{last}"))


def _rendered(bundle: dict) -> list[dict]:
    return render(bundle)["Dhcp4"]["subnet4"][0]["pools"]


def _owned(pools: list[dict]) -> tuple[set[int], set[int], set[int]]:
    """Addresses of the primary's slices, the secondary's, and the unsplit ones."""
    first: set[int] = set()
    second: set[int] = set()
    shared: set[int] = set()
    for pool in pools:
        classes = pool.get("client-classes")
        if not classes:
            target = shared
        elif classes[0] in ("HA_kea-1", "SPATIUM_HA1_phones"):
            target = first
        else:
            assert classes[0] in ("HA_kea-2", "SPATIUM_HA2_phones"), classes
            target = second
        addresses = _addresses(pool["pool"])
        assert not addresses & (first | second | shared), pool
        target |= addresses
    return first, second, shared


DYNAMIC = _range("192.0.2.10", "192.0.2.200")
EXCLUDED = [
    _range("192.0.2.20", "192.0.2.29", "excluded"),
    _range("192.0.2.100", "192.0.2.100", "reserved"),
    # One address left between these two.
    _range("192.0.2.180", "192.0.2.189", "excluded"),
    _range("192.0.2.191", "192.0.2.200", "excluded"),
]
WITHHELD = {_ip(n) for n in [*range(20, 30), 100, *range(180, 190), *range(191, 201)]}
SERVED = {_ip(n) for n in range(10, 201)} - WITHHELD


def _cut(restriction: dict) -> list[dict]:
    """The pools as a control plane with #6198 sends them."""
    parts = [(10, 19), (30, 99), (101, 179), (190, 190)]
    return [
        _range(f"192.0.2.{a}", f"192.0.2.{b}", **restriction) for a, b in parts
    ] + EXCLUDED


@pytest.mark.parametrize("restriction", [{}, {"class_restriction": "phones"}])
def test_load_balancing_shares_only_what_is_served(restriction: dict) -> None:
    pools = [{**DYNAMIC, **restriction}, *EXCLUDED]
    primary = _rendered(_bundle(pools, "load-balancing", "kea-1"))
    # Both servers must cut the pool the same way.
    assert _rendered(_bundle(pools, "load-balancing", "kea-2")) == primary

    first, second, shared = _owned(primary)
    assert first | second | shared == SERVED
    # A part of one address cannot be cut, and stays on both.
    assert shared == {_ip(190)}
    assert abs(len(first) - len(second)) <= 4  # at most one per part
    if restriction:
        lone = next(p for p in primary if "client-classes" not in p)
        assert lone["client-class"] == "phones"


@pytest.mark.parametrize("mode", ["load-balancing", "hot-standby"])
@pytest.mark.parametrize("restriction", [{}, {"class_restriction": "phones"}])
def test_a_bundle_cut_by_the_control_plane_renders_the_same(
    mode: str, restriction: dict
) -> None:
    stored = [{**DYNAMIC, **restriction}, *EXCLUDED]
    assert _rendered(_bundle(_cut(restriction), mode)) == _rendered(
        _bundle(stored, mode)
    )


def test_hot_standby_cuts_and_does_not_split() -> None:
    pools = _rendered(_bundle([DYNAMIC, *EXCLUDED], "hot-standby"))
    first, second, shared = _owned(pools)
    assert (first, second, shared) == (set(), set(), SERVED)
