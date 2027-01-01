"""Split's work grows with the rows it moves, not rows times new subnets
(#7166), and the answers are those of trying every new subnet.
"""

from __future__ import annotations

import ipaddress
import random
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.address_set import AddressSet
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress
from app.services.ipam import subnet_split
from app.services.ipam.subnet_dependents import _set_pieces
from app.services.ipam.subnet_split import (
    commit_subnet_split,
    longest_split_prefix,
    preview_subnet_split,
)
from tests.test_split_large_7444 import _subnet


@pytest.mark.asyncio
async def test_addresses_are_not_tried_against_every_new_subnet(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """200 addresses into 64 subnets: trying each against each reads an
    address some 30,000 times; sorting them once reads each a few times."""
    rows = 200
    subnet = await _subnet(db_session, "10.20.0.0/22")
    for i in range(rows):
        db_session.add(
            IPAddress(
                subnet_id=subnet.id,
                address=f"10.20.{i // 50}.{i % 50 * 4 + 1}",
                status="allocated",
            )
        )
    await db_session.flush()

    real = ipaddress.ip_address
    calls = 0

    def counted(value: Any) -> Any:
        nonlocal calls
        calls += 1
        return real(value)

    monkeypatch.setattr(ipaddress, "ip_address", counted)
    preview = await preview_subnet_split(db_session, subnet, 28)
    assert preview.conflicts == []
    assert sum(c.allocations_count for c in preview.children) == rows
    assert calls <= 3 * rows, calls

    calls = 0
    await commit_subnet_split(db_session, subnet, 28, confirm_cidr="10.20.0.0/22")
    assert calls <= 6 * rows, calls


def _inside(net: Any, value: str) -> bool:
    try:
        return ipaddress.ip_address(value) in net
    except ValueError:
        return False


@pytest.mark.parametrize(
    "parent",
    ["10.1.0.0/22", "192.0.2.0/27", "192.0.2.4/30", "2001:db8::/120", "2001:db8:1::/64"],
)
def test_arithmetic_agrees_with_trying_every_new_subnet(parent: str) -> None:
    rng = random.Random(parent)
    net = ipaddress.ip_network(parent)
    for _ in range(300):
        longest = min(longest_split_prefix(net), net.max_prefixlen)
        new = rng.randint(net.prefixlen + 1, max(longest, net.prefixlen + 1))
        kids = list(net.subnets(new_prefix=new))

        def pick() -> str:
            kid = rng.choice(kids)
            value = rng.choice(
                [kid[0], kid[-1], kid[rng.randrange(kid.num_addresses)], net[0], net[-1]]
            )
            offset = rng.choice([0, 0, 0, -1, 1])
            if rng.random() < 0.1:
                return rng.choice(["junk", "203.0.113.9", "2001:db8:ffff::1"])
            return str(value + offset)

        points = [pick() for _ in range(rng.randrange(4))]
        for p in points:
            want = next((i for i, k in enumerate(kids) if _inside(k, p)), None)
            assert subnet_split._child_index(net, new, p) == want, (p, new)
        want_home = next(
            (i for i, k in enumerate(kids) if points and all(_inside(k, p) for p in points)),
            None,
        )
        assert subnet_split._home_child(net, new, points) == want_home, (points, new)

        start, end = sorted((pick(), pick()), key=len)
        if start == "junk" or end == "junk":
            continue
        _assert_set_pieces(kids, start, end, [pick() for _ in range(6)])


def _assert_set_pieces(kids: list[Any], start: str, end: str, explicit: list[str]) -> None:
    a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
    if a.version == b.version == kids[0].version:
        aset = AddressSet(range_kind="contiguous", start_address=start, end_address=end)
        want = [
            (i, {"start_address": str(max(a, k[0])), "end_address": str(min(b, k[-1]))})
            for i, k in enumerate(kids)
            if max(a, k[0]) <= min(b, k[-1])
        ]
        assert _set_pieces(aset, kids) == want, (start, end)
    aset = AddressSet(range_kind="explicit", explicit_addresses=explicit)
    want = [
        (i, {"explicit_addresses": inside})
        for i, k in enumerate(kids)
        if (inside := [x for x in explicit if _inside(k, x)])
    ]
    assert _set_pieces(aset, kids) == want, explicit


@pytest.mark.asyncio
async def test_rows_and_pools_on_the_borders_go_where_they_belong(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the reading, sorting and writing done two rows at a time, so every
    pause between chunks is taken."""
    monkeypatch.setattr(subnet_split, "_CHUNK", 2)
    subnet = await _subnet(db_session, "10.30.0.0/24")
    subnet.gateway = "10.30.0.129"
    hosts = ["10.30.0.1", "10.30.0.62", "10.30.0.65", "10.30.0.129", "10.30.0.254"]
    for h in hosts:
        db_session.add(IPAddress(subnet_id=subnet.id, address=h, status="allocated"))
    group = DHCPServerGroup(name="g-7444")
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="s")
    db_session.add(scope)
    await db_session.flush()
    db_session.add(
        DHCPPool(
            scope_id=scope.id,
            start_ip="10.30.0.65",
            end_ip="10.30.0.126",
            pool_type="dynamic",
        )
    )
    await db_session.flush()

    preview = await preview_subnet_split(db_session, subnet, 26)
    assert preview.conflicts == []
    assert [c.allocations_count for c in preview.children] == [2, 1, 1, 1]
    assert [c.dhcp_pool_count for c in preview.children] == [0, 1, 0, 0]

    result = await commit_subnet_split(db_session, subnet, 26, confirm_cidr="10.30.0.0/24")
    await db_session.flush()
    by_id = {c.id: ipaddress.ip_network(str(c.network)) for c in result.children}
    moved = (
        await db_session.execute(select(IPAddress).where(IPAddress.subnet_id.in_(by_id)))
    ).scalars()
    seen = 0
    for row in moved:
        assert ipaddress.ip_address(str(row.address)) in by_id[row.subnet_id]
        seen += row.status == "allocated"
    assert seen == len(hosts)
    await db_session.refresh(scope)
    assert str(by_id[scope.subnet_id]) == "10.30.0.64/26"
    assert [str(c.gateway) for c in result.children] == ["None", "None", "10.30.0.129", "None"]
