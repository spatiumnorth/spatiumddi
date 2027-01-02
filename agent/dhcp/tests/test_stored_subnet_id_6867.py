"""#6867 - the Kea subnet id the control plane stored is the one rendered.

Kea files leases under it, so it has to stay when the subnet's CIDR changes.
A bundle without it (older control plane, cached bundle) keeps the number made
from the CIDR.
"""

from __future__ import annotations

from typing import Any

import pytest

from spatium_dhcp_agent import incremental
from spatium_dhcp_agent.render_kea import render

# The numbers every release so far has made from these CIDRs. The control
# plane's migration stores exactly these, so they must not move.
V4 = ("10.6.20.0/24", "10.6.20.0/23", 1203415715)
V6 = ("2001:db8:20::/64", "2001:db8:20::/63", 3536322997)


def _ids(cidr: str, **extra: Any) -> list[int]:
    v6 = ":" in cidr
    scope = {
        "subnet_cidr": cidr,
        "address_family": "ipv6" if v6 else "ipv4",
        "pools": [],
        "statics": [],
        **extra,
    }
    doc = render({"scopes": [scope]})
    return [s["id"] for s in doc["Dhcp6" if v6 else "Dhcp4"]["subnet6" if v6 else "subnet4"]]


@pytest.mark.parametrize(("born", "grown", "number"), [V4, V6])
def test_the_sent_number_survives_a_resize(born: str, grown: str, number: int) -> None:
    assert _ids(born, kea_subnet_id=number) == [number]
    assert _ids(grown, kea_subnet_id=number) == [number]


@pytest.mark.parametrize(("born", "grown", "number"), [V4, V6])
@pytest.mark.parametrize("extra", [{}, {"kea_subnet_id": None}, {"kea_subnet_id": 0}])
def test_without_a_usable_number_it_is_made_from_the_cidr(
    born: str, grown: str, number: int, extra: dict[str, Any]
) -> None:
    assert _ids(born, **extra) == [number]
    assert _ids(grown, **extra) != [number]


def test_a_resize_is_one_subnet_update_not_a_new_subnet() -> None:
    """Applied in memory, the grown subnet keeps its leases and hosts too."""

    def doc(cidr: str) -> dict[str, Any]:
        scope = {
            "subnet_cidr": cidr,
            "kea_subnet_id": V4[2],
            "pools": [{"start_ip": "10.6.20.100", "end_ip": "10.6.20.109"}],
            "statics": [{"ip_address": "10.6.20.20", "mac_address": "02:00:00:00:00:20"}],
        }
        return render({"scopes": [scope]})["Dhcp4"]

    plan = incremental.plan_subnet_diff(doc(V4[0]), doc(V4[1]))
    assert plan is not None
    assert [command for command, _ in plan.commands] == ["subnet4-update"]
    assert plan.expected_ids == [V4[2]]
