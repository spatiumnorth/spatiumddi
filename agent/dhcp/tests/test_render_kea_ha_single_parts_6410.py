"""#6410 — single addresses left between excluded ranges are divided too.

A load-balancing pair splits each part of a pool (#6262). A part of one address
could not be cut and stayed on both servers, so with many of them (every second
address excluded) two new clients were offered the same address again.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest

from spatium_dhcp_agent.render_kea import render

GOLDEN_BUNDLE = Path(__file__).parent / "fixtures" / "kea_golden_bundle.json"
BASE = int(ipaddress.IPv4Address("10.64.0.0"))


def _ip(offset: int) -> str:
    return str(ipaddress.IPv4Address(BASE + offset))


def _range(first: int, last: int, kind: str = "dynamic", **extra: object) -> dict:
    return {"start_ip": _ip(first), "end_ip": _ip(last), "pool_type": kind, **extra}


def _excluding(first: int, last: int, excluded: set[int], **extra: object) -> list:
    return [_range(first, last, **extra)] + [
        _range(n, n, "excluded") for n in sorted(excluded)
    ]


def _bundle(
    pools: list[dict],
    *,
    mode: str = "load-balancing",
    this: str = "kea-1",
    classes: list[dict] | None = None,
    statics: list[dict] | None = None,
) -> dict:
    bundle = json.loads(GOLDEN_BUNDLE.read_text())
    bundle["failover"]["mode"] = mode
    bundle["failover"]["this_server_name"] = this
    bundle["failover"]["peers"][1]["role"] = (
        "standby" if mode == "hot-standby" else "secondary"
    )
    bundle["client_classes"] = classes or []
    bundle["scopes"][0]["subnet_cidr"] = "10.64.0.0/16"
    bundle["scopes"][0]["statics"] = statics or []
    bundle["scopes"][0]["pools"] = pools
    return bundle


def _rendered(bundle: dict) -> list[dict]:
    return render(bundle)["Dhcp4"]["subnet4"][0]["pools"]


def _owners(pools: list[dict]) -> dict[int, int | None]:
    """Offset to 0 (primary), 1 (secondary) or ``None`` (both offer it)."""
    owners: dict[int, int | None] = {}
    for pool in pools:
        classes = pool.get("client-classes")
        owner = None
        if classes:
            first = classes[0]
            assert first.startswith(("HA_kea-", "SPATIUM_HA1_", "SPATIUM_HA2_")), first
            owner = 0 if first == "HA_kea-1" or first.startswith("SPATIUM_HA1_") else 1
        low, _, high = pool["pool"].partition(" - ")
        for address in range(
            int(ipaddress.IPv4Address(low)), int(ipaddress.IPv4Address(high)) + 1
        ):
            assert address - BASE not in owners, pool
            owners[address - BASE] = owner
    return owners


def _totals(owners: dict[int, int | None]) -> tuple[int, int, int]:
    values = list(owners.values())
    return values.count(0), values.count(1), values.count(None)


@pytest.mark.parametrize("parity", [0, 1])
@pytest.mark.parametrize("size", [64, 256, 4096])
def test_every_second_address_excluded(parity: int, size: int) -> None:
    first, last = 0, size - 1
    excluded = {n for n in range(size) if n % 2 != parity}
    pools = _excluding(first, last, excluded)
    owners = _owners(_rendered(_bundle(pools)))

    assert set(owners) == set(range(size)) - excluded
    one, two, both = _totals(owners)
    assert both == 0
    assert abs(one - two) <= 1
    # A server takes from the low end, so the two must be level there too.
    lead = 0
    for n in sorted(owners):
        lead += 1 if owners[n] == 0 else -1
        assert abs(lead) <= 3, n
    assert _rendered(_bundle(pools, this="kea-2")) == _rendered(_bundle(pools))


@pytest.mark.parametrize(
    "excluded",
    [
        pytest.param({n for n in range(1024) if n % 3}, id="singles-every-third"),
        pytest.param({n for n in range(1024) if n % 6 == 5}, id="parts-of-five"),
        pytest.param({n for n in range(1024) if n % 8 == 7}, id="parts-of-seven"),
        pytest.param({n for n in range(1024) if n % 12 in (3, 5, 11)}, id="mixed"),
        pytest.param(
            {n for n in range(1024) if (n * 2654435761 >> 7) % 5 < 2}, id="irregular"
        ),
    ],
)
def test_the_whole_pool_is_balanced_not_only_each_part(excluded: set[int]) -> None:
    owners = _owners(_rendered(_bundle(_excluding(10, 1000, excluded))))
    assert set(owners) == set(range(10, 1001)) - excluded
    one, two, both = _totals(owners)
    assert both == 0
    assert abs(one - two) <= 1


def test_single_addresses_take_turns() -> None:
    """Every second address: the two get a block's addresses alternately."""
    excluded = {n for n in range(64) if n % 2}
    owners = _owners(_rendered(_bundle(_excluding(0, 63, excluded))))
    for block in range(4):
        row = [owners[n] for n in range(block * 16, block * 16 + 16, 2)]
        assert row in ([0, 1] * 4, [1, 0] * 4), (block, row)


@pytest.mark.parametrize("step", [3, 5, 6, 12])
def test_single_addresses_stay_level_from_the_low_end(step: int) -> None:
    excluded = {n for n in range(256) if n % step}
    owners = _owners(_rendered(_bundle(_excluding(0, 255, excluded))))
    lead = 0
    for n in sorted(owners):
        lead += 1 if owners[n] == 0 else -1
        assert abs(lead) <= 6, n


@pytest.mark.parametrize("step", [2, 3, 5])
def test_one_more_exclusion_moves_few_addresses(step: int) -> None:
    """A changed owner can renumber a client that sends DHCPDISCOVER."""
    excluded = {n for n in range(256) if n % step}
    before = _owners(_rendered(_bundle(_excluding(0, 255, excluded))))
    for gone in sorted(before):
        after = _owners(_rendered(_bundle(_excluding(0, 255, excluded | {gone}))))
        moved = [n for n in after if after[n] != before[n]]
        # The rest of its block, and at most one that evens out the totals.
        outside = [n for n in moved if n // 16 != gone // 16]
        assert len(moved) <= 8 and len(outside) <= 1, (gone, moved)


@pytest.mark.parametrize("size", [3, 7, 33, 101, 255])
def test_an_odd_pool_on_its_own_is_cut_as_before(size: int) -> None:
    """Nothing moves at the upgrade where there is nothing to even out."""
    for first in (1, 10, 13):
        owners = _owners(_rendered(_bundle([_range(first, first + size - 1)])))
        one, two, _ = _totals(owners)
        over = 0 if one > two else 1
        assert over == (BASE + first).bit_count() % 2


def test_several_pools_of_one_scope_share_the_balance() -> None:
    pools = [_range(n * 4, n * 4) for n in range(21)] + [
        _range(100 + n * 8, 100 + n * 8 + 2) for n in range(10)
    ]
    one, two, both = _totals(_owners(_rendered(_bundle(pools))))
    assert (one + two, both) == (51, 0)
    assert abs(one - two) == 1
    # The order the bundle lists them in does not matter.
    reordered = {p["pool"]: p for p in _rendered(_bundle(pools[::-1]))}
    assert reordered == {p["pool"]: p for p in _rendered(_bundle(pools))}


def test_each_restriction_is_balanced_by_itself() -> None:
    classes = [{"name": "phones", "match_expression": "1 == 1"}]
    pools = [
        *_excluding(0, 63, {n for n in range(64) if n % 2}),
        *_excluding(
            100,
            163,
            {n for n in range(100, 164) if n % 2},
            class_restriction="phones",
        ),
    ]
    rendered = _rendered(_bundle(pools, classes=classes))
    for low, high in [(0, 63), (100, 163)]:
        owners = _owners(rendered)
        part = {n: o for n, o in owners.items() if low <= n <= high}
        assert _totals(part) == (16, 16, 0)
    restricted = [
        p["client-classes"]
        for p in rendered
        if int(ipaddress.IPv4Address(p["pool"].split(" - ")[0])) >= BASE + 100
    ]
    assert {c[0] for c in restricted} == {"SPATIUM_HA1_phones", "SPATIUM_HA2_phones"}


def test_the_only_address_of_a_restriction_stays_on_both() -> None:
    classes = [{"name": "phones", "match_expression": "1 == 1"}]
    pools = [
        *_excluding(0, 2, {0, 2}),
        _range(10, 19),
        _range(30, 30, class_restriction="phones"),
    ]
    rendered = _rendered(_bundle(pools[:-1], classes=classes))
    # .1 is one address of many the same clients may use, so it is divided.
    assert _totals(_owners(rendered))[2] == 0
    rendered = _rendered(_bundle(pools, classes=classes))
    lone = [p for p in rendered if "client-classes" not in p]
    assert lone == [{"pool": f"{_ip(30)} - {_ip(30)}", "client-class": "phones"}]
    assert _totals(_owners(_rendered(_bundle(_excluding(0, 2, {0, 2}))))) == (0, 0, 1)


def test_a_reservation_on_a_single_part_is_still_rendered() -> None:
    reserved = {"ip_address": _ip(4), "mac_address": "02:00:00:00:00:04"}
    pools = _excluding(0, 15, set(range(1, 16, 2)))
    subnet = render(_bundle(pools, statics=[reserved]))["Dhcp4"]["subnet4"][0]
    assert [r["ip-address"] for r in subnet["reservations"]] == [_ip(4)]
    assert _owners(subnet["pools"])[4] in (0, 1)


def test_hot_standby_single_parts_are_left_as_they_are() -> None:
    pools = _excluding(0, 63, set(range(1, 64, 2)))
    assert _rendered(_bundle(pools, mode="hot-standby")) == [
        {"pool": f"{_ip(n)} - {_ip(n)}"} for n in range(0, 64, 2)
    ]
