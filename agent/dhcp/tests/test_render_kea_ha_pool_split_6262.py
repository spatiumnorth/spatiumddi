"""#6262 — a load-balancing pair must not offer from one shared pool.

Kea's load balancing picks which server answers a client; it does not divide
the addresses. With the whole pool on both, two new clients arriving together
were offered the same address (measured on a live kea-dhcp4 3.2.1 pair, one
DISCOVER-to-ACK exchange per client sent to both servers):

    clients              one shared pool            split
    10 at once           1-2 addresses given twice  none
    600 within 2 s       65-71 given twice          none

So the agent cuts each dynamic pool in two, one half per server, and lets a
DHCPREQUEST use either half so that leases taken before the cut keep their
address.

``kea_golden_dhcp4_ha_lb.json`` is loaded by CI's ``kea-dhcp4 -t`` step (see
``scripts/kea-config-check.sh``). Regenerate it after an intended change with
``SPATIUM_UPDATE_GOLDEN=1 python -m pytest tests/test_render_kea_ha_pool_split_6262.py``.
"""

from __future__ import annotations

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


def _class(name: str, test: str | None) -> dict:
    return {"name": name, "match_expression": test, "address_family": "ipv4"}


def _rendered_classes(bundle: dict) -> dict[str, str | None]:
    return {
        c["name"]: c.get("test")
        for c in render(bundle)["Dhcp4"].get("client-classes", [])
    }


def test_each_server_of_a_load_balancing_pair_gets_its_own_half() -> None:
    bundle = _bundle(_pool("10.54.0.100", "10.54.0.199"), classes=[])
    assert _pools(bundle) == [
        ("10.54.0.100 - 10.54.0.149", OWN[0]),
        ("10.54.0.150 - 10.54.0.199", OWN[1]),
    ]
    # A renewal names the address it has: it may be in either half, or a lease
    # from before the split would be NAKed.
    assert _rendered_classes(bundle)[REQUEST] == "pkt4.msgtype == 3"


def test_both_members_render_the_same_halves() -> None:
    pools = [_pool("10.54.0.100", "10.54.0.199")]
    first = render(_bundle(*pools))["Dhcp4"]
    second = render(_bundle(*pools, this="kea-2"))["Dhcp4"]
    assert first["subnet4"] == second["subnet4"]
    assert first["client-classes"] == second["client-classes"]


@pytest.mark.parametrize(
    ("end", "expected"),
    [
        ("10.54.0.101", ["10.54.0.100 - 10.54.0.100", "10.54.0.101 - 10.54.0.101"]),
        ("10.54.0.102", ["10.54.0.100 - 10.54.0.101", "10.54.0.102 - 10.54.0.102"]),
        ("10.54.0.106", ["10.54.0.100 - 10.54.0.103", "10.54.0.104 - 10.54.0.106"]),
    ],
)
def test_odd_and_tiny_pools(end: str, expected: list[str]) -> None:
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
        "10.54.0.10 - 10.54.0.14",
        "10.54.0.15 - 10.54.0.19",
        "10.54.0.30 - 10.54.0.34",
        "10.54.0.35 - 10.54.0.39",
    ]
    assert pools[0]["option-data"] == pools[1]["option-data"] != []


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
    ] * 2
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
    ]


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
    ]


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
