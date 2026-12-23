"""#6262 — a load-balancing pair must not offer from one shared pool.

Kea's load balancing picks which server answers a client; it does not divide
the addresses. With the whole pool on both, two new clients arriving together
were offered the same address (measured on a live kea-dhcp4 3.2.1 pair, one
DISCOVER-to-ACK exchange per client sent to both servers):

    clients              one shared pool            split
    10 at once           1-2 addresses given twice  none
    600 within 2 s       65-71 given twice          none

So the agent cuts each dynamic pool into thin slices, given to the two servers
in turn, and lets a DHCPREQUEST use any of them so that leases taken before the
cut keep their address. Not two halves: a running pair's leases sit at the low
end of a pool, so right after the upgrade the primary's half was full. Measured
on a pair with 115 of 200 addresses in use, 40 new clients: two halves served
about half of them.

``kea_golden_dhcp4_ha_lb.json`` is loaded by CI's ``kea-dhcp4 -t`` step (see
``scripts/kea-config-check.sh``). Regenerate it after an intended change with
``SPATIUM_UPDATE_GOLDEN=1 python -m pytest tests/test_render_kea_ha_pool_split_6262.py``.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path

import pytest

from spatium_dhcp_agent.render_kea import render

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN_BUNDLE = FIXTURES / "kea_golden_bundle.json"
GOLDEN_LB = FIXTURES / "kea_golden_dhcp4_ha_lb.json"

REQUEST = "SPATIUM_HA_REQUEST"
OWN = (["HA_kea-1", REQUEST], ["HA_kea-2", REQUEST])


def _pool(start: str, end: str, **extra: object) -> dict:
    return {"start_ip": start, "end_ip": end, "pool_type": "dynamic", **extra}


def _bundle(
    *pools: dict,
    mode: str = "load-balancing",
    classes: list[dict] | None = None,
    this: str = "kea-1",
) -> dict:
    bundle = json.loads(GOLDEN_BUNDLE.read_text())
    bundle["failover"]["mode"] = mode
    bundle["failover"]["this_server_name"] = this
    bundle["failover"]["peers"][1]["role"] = (
        "standby" if mode == "hot-standby" else "secondary"
    )
    if classes is not None:
        bundle["client_classes"] = classes
    if pools:
        bundle["scopes"][0]["pools"] = list(pools)
    return bundle


def _pools(bundle: dict) -> list[tuple[str, list[str] | str | None]]:
    subnet = render(bundle)["Dhcp4"]["subnet4"][0]
    return [
        (p["pool"], p.get("client-classes", p.get("client-class")))
        for p in subnet["pools"]
    ]


def _owners(start: str, end: str) -> list[int]:
    """Per address of the pool, in order: 0 for the primary, 1 the secondary."""
    owners: dict[int, int] = {}
    for text, allowed in _pools(_bundle(_pool(start, end), classes=[])):
        low, _, high = text.partition(" - ")
        for address in range(
            int(ipaddress.IPv4Address(low)), int(ipaddress.IPv4Address(high)) + 1
        ):
            assert address not in owners
            owners[address] = OWN.index(allowed)
    first = int(ipaddress.IPv4Address(start))
    last = int(ipaddress.IPv4Address(end))
    assert sorted(owners) == list(range(first, last + 1))
    return [owners[a] for a in range(first, last + 1)]


def _at(start: str, offset: int) -> str:
    return str(ipaddress.IPv4Address(start) + offset)


def _class(name: str, test: str | None) -> dict:
    return {"name": name, "match_expression": test, "address_family": "ipv4"}


def _rendered_classes(bundle: dict) -> dict[str, str | None]:
    return {
        c["name"]: c.get("test")
        for c in render(bundle)["Dhcp4"].get("client-classes", [])
    }


def test_the_two_servers_get_slices_of_the_pool_in_turn() -> None:
    bundle = _bundle(_pool("10.54.0.100", "10.54.0.199"), classes=[])
    pools = _pools(bundle)
    assert pools[:4] == [
        ("10.54.0.100 - 10.54.0.103", OWN[0]),
        ("10.54.0.104 - 10.54.0.111", OWN[1]),
        ("10.54.0.112 - 10.54.0.119", OWN[0]),
        ("10.54.0.120 - 10.54.0.127", OWN[1]),
    ]
    assert len(pools) == 14
    # A renewal names the address it has: it may be in either server's slices,
    # or a lease from before the split would be NAKed.
    assert _rendered_classes(bundle)[REQUEST] == "pkt4.msgtype == 3"


@pytest.mark.parametrize("size", [50, 100, 200, 254, 1000])
def test_both_servers_keep_free_addresses_as_a_pool_fills_from_the_low_end(
    size: int,
) -> None:
    """A pair that ran on one shared pool has its leases at the low end."""
    start = "10.54.0.10"
    owners = _owners(start, _at(start, size - 1))
    for in_use in range(size + 1):
        free = owners[in_use:]
        assert abs(free.count(0) - free.count(1)) <= size // 7, in_use


@pytest.mark.parametrize("start", ["10.54.0.0", "10.54.0.1", "10.54.0.13"])
@pytest.mark.parametrize("size", [2, 3, 7, 32, 33, 100, 255, 256, 257, 1000])
def test_the_two_totals_differ_by_at_most_one(start: str, size: int) -> None:
    owners = _owners(start, _at(start, size - 1))
    assert abs(owners.count(0) - owners.count(1)) == size % 2


def test_a_large_pool_is_cut_into_few_slices() -> None:
    bundle = _bundle(_pool("10.60.0.1", "10.60.255.254"), classes=[])
    assert len(_pools(bundle)) <= 17


def test_resizing_a_pool_leaves_the_other_addresses_with_their_server() -> None:
    """A moved border would renumber clients that send DHCPDISCOVER."""
    before = _owners("10.54.0.20", "10.54.0.219")
    for start, end in [
        ("10.54.0.10", "10.54.0.219"),
        ("10.54.0.20", "10.54.0.229"),
        ("10.54.0.30", "10.54.0.209"),
    ]:
        after = _owners(start, end)
        shift = int(ipaddress.IPv4Address(start)) - int(
            ipaddress.IPv4Address("10.54.0.20")
        )
        common = [
            (before[i], after[i - shift])
            for i in range(len(before))
            if 0 <= i - shift < len(after)
        ]
        # Only the few addresses at the very top, which even out the totals.
        assert sum(a != b for a, b in common) <= 16, (start, end)


def test_many_tiny_pools_do_not_all_favour_one_server() -> None:
    bundle = _bundle(
        *[_pool(f"10.54.0.{i}", f"10.54.0.{i + 2}") for i in range(0, 240, 8)],
        classes=[],
    )
    count = {0: 0, 1: 0}
    for text, allowed in _pools(bundle):
        low, _, high = text.partition(" - ")
        count[OWN.index(allowed)] += (
            int(ipaddress.IPv4Address(high)) - int(ipaddress.IPv4Address(low)) + 1
        )
    assert sum(count.values()) == 90
    assert abs(count[0] - count[1]) <= 10


def test_both_members_render_the_same_slices() -> None:
    pools = [_pool("10.54.0.100", "10.54.0.199")]
    first = render(_bundle(*pools))["Dhcp4"]
    second = render(_bundle(*pools, this="kea-2"))["Dhcp4"]
    assert first["subnet4"] == second["subnet4"]
    assert first["client-classes"] == second["client-classes"]


@pytest.mark.parametrize(
    ("end", "expected"),
    [
        ("10.54.0.101", ["10.54.0.100 - 10.54.0.100", "10.54.0.101 - 10.54.0.101"]),
        # Three addresses: one server gets two of them.
        ("10.54.0.102", ["10.54.0.100 - 10.54.0.100", "10.54.0.101 - 10.54.0.102"]),
    ],
)
def test_tiny_pools_alternate_by_single_addresses(
    end: str, expected: list[str]
) -> None:
    assert [p for p, _ in _pools(_bundle(_pool("10.54.0.100", end)))] == expected


def test_a_pool_of_one_address_stays_shared() -> None:
    bundle = _bundle(_pool("10.54.0.100", "10.54.0.100"), classes=[])
    assert _pools(bundle) == [("10.54.0.100 - 10.54.0.100", None)]
    assert REQUEST not in _rendered_classes(bundle)


def test_every_pool_is_split_and_keeps_its_options() -> None:
    bundle = _bundle(
        _pool("10.54.0.10", "10.54.0.19", options_override={"routers": ["10.54.0.2"]}),
        _pool("10.54.0.30", "10.54.0.39"),
    )
    pools = render(bundle)["Dhcp4"]["subnet4"][0]["pools"]
    assert [p["pool"] for p in pools] == [
        f"10.54.0.{a} - 10.54.0.{a}" for a in (*range(10, 20), *range(30, 40))
    ]
    assert all(p["option-data"] == pools[0]["option-data"] != [] for p in pools[:10])


def test_a_restricted_pool_needs_both_its_class_and_the_server() -> None:
    """Kea reads a pool's classes as alternatives, so the two conditions have
    to meet in one class."""
    bundle = _bundle(
        _pool("10.54.0.100", "10.54.0.109", class_restriction="phones"),
        _pool("10.54.0.120", "10.54.0.129", class_restriction="phones"),
        classes=[_class("phones", "option[60].hex == 'phone'")],
    )
    assert [c for _, c in _pools(bundle)] == [
        ["SPATIUM_HA1_phones"],
        ["SPATIUM_HA2_phones"],
    ] * 10
    classes = render(bundle)["Dhcp4"]["client-classes"]
    names = [c["name"] for c in classes]
    # ``member()`` of a class Kea has not read yet fails the whole config.
    assert names.index("phones") < names.index("SPATIUM_HA1_phones")
    assert names.index(REQUEST) < names.index("SPATIUM_HA1_phones")
    assert names.count("SPATIUM_HA1_phones") == 1
    assert _rendered_classes(bundle)["SPATIUM_HA2_phones"] == (
        f"member('phones') and (member('HA_kea-2') or member('{REQUEST}'))"
    )


def test_a_built_in_class_restriction_is_split_too() -> None:
    bundle = _bundle(
        _pool("10.54.0.100", "10.54.0.109", class_restriction="KNOWN"), classes=[]
    )
    assert [c for _, c in _pools(bundle)] == [
        ["SPATIUM_HA1_KNOWN"],
        ["SPATIUM_HA2_KNOWN"],
    ] * 5


@pytest.mark.parametrize(
    ("restriction", "classes"),
    [
        ("by-reservation", [_class("by-reservation", None)]),
        ("not-defined", []),
        ("o'brien", [_class("o'brien", "option[60].hex == 'x'")]),
    ],
)
def test_a_restriction_member_cannot_name_keeps_the_pool_whole(
    restriction: str, classes: list[dict]
) -> None:
    """Splitting it anyway would emit a config Kea refuses, or a pool whose
    halves nobody matches."""
    bundle = _bundle(
        _pool("10.54.0.100", "10.54.0.109", class_restriction=restriction),
        classes=classes,
    )
    assert _pools(bundle) == [("10.54.0.100 - 10.54.0.109", restriction)]


@pytest.mark.parametrize(
    "restrictions",
    [
        # The workaround from the issue.
        ("HA_kea-1", "HA_kea-2"),
        # The HA manual's way of combining it with a class of one's own.
        ("phones_1", "phones_2"),
    ],
)
def test_a_pool_split_by_hand_is_left_as_written(
    restrictions: tuple[str, str],
) -> None:
    classes = [
        _class("phones", "option[60].hex == 'phone'"),
        _class("phones_1", "member('phones') and member('HA_kea-1')"),
        _class("phones_2", "member('phones') and member('HA_kea-2')"),
    ]
    bundle = _bundle(
        _pool("10.54.0.100", "10.54.0.109", class_restriction=restrictions[0]),
        _pool("10.54.0.110", "10.54.0.119", class_restriction=restrictions[1]),
        classes=classes,
    )
    assert _pools(bundle) == [
        ("10.54.0.100 - 10.54.0.109", restrictions[0]),
        ("10.54.0.110 - 10.54.0.119", restrictions[1]),
    ]


def test_an_operator_class_named_like_an_ha_class_is_still_split() -> None:
    """``HA_sensors`` is not one of the pair's servers, so a pool restricted to
    it is not split by hand: left whole it would be shared again."""
    bundle = _bundle(
        _pool("10.54.0.100", "10.54.0.109", class_restriction="HA_sensors"),
        classes=[_class("HA_sensors", "option[60].hex == 'ha'")],
    )
    assert [c for _, c in _pools(bundle)] == [
        ["SPATIUM_HA1_HA_sensors"],
        ["SPATIUM_HA2_HA_sensors"],
    ] * 5


@pytest.mark.parametrize("mode", ["hot-standby", "standalone", None])
def test_only_load_balancing_splits(mode: str | None) -> None:
    bundle = _bundle(_pool("10.54.0.100", "10.54.0.109"), classes=[])
    if mode is None:
        bundle.pop("failover")
    else:
        bundle = _bundle(_pool("10.54.0.100", "10.54.0.109"), mode=mode, classes=[])
    assert _pools(bundle) == [("10.54.0.100 - 10.54.0.109", None)]
    assert REQUEST not in _rendered_classes(bundle)


def test_dhcpv6_pools_are_not_split() -> None:
    """HA is DHCPv4 only (#1238): no ``HA_`` class exists in kea-dhcp6."""
    bundle = _bundle()
    bundle["scopes"].append(
        {
            "subnet_cidr": "2001:db8:62::/64",
            "address_family": "ipv6",
            "lease_time": 3600,
            "options": {},
            "pools": [_pool("2001:db8:62::10", "2001:db8:62::1f")],
            "statics": [],
        }
    )
    assert render(bundle)["Dhcp6"]["subnet6"][0]["pools"] == [
        {"pool": "2001:db8:62::10 - 2001:db8:62::1f"}
    ]


def _golden_render() -> dict:
    bundle = _bundle()
    bundle["scopes"][0]["pools"] += [
        _pool("10.54.0.130", "10.54.0.139", class_restriction="VENDOR_CLASS_phone"),
        _pool("10.54.0.140", "10.54.0.149", class_restriction="HA_kea-2"),
        _pool("10.54.0.150", "10.54.0.150"),
    ]
    return {"Dhcp4": render(bundle)["Dhcp4"]}


def test_golden_load_balancing_config_matches_the_renderer() -> None:
    rendered = _golden_render()
    if os.environ.get("SPATIUM_UPDATE_GOLDEN"):
        GOLDEN_LB.write_text(json.dumps(rendered, indent=2, sort_keys=True) + "\n")
    assert rendered == json.loads(GOLDEN_LB.read_text())
