"""An address argument that no query can read is answered, never a crash
(#6395). The network tools are only ever given input they refuse, so nothing
here sends a packet."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

import app.services.ai.tools  # noqa: F401 — registers every tool
from app.models.auth import User
from app.models.dhcp import (
    DHCPMACBlock,
    DHCPScope,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.ai.tools.base import REGISTRY, ToolArgumentError
from tests.test_copilot_tool_bad_id_6395 import _superadmin

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize(
    ("tool", "argument", "value"),
    [
        ("find_dhcp_leases", "ip_address", "10.0."),
        ("find_dhcp_leases", "mac_address", "aa:bb"),
        ("find_dhcp_lease_history", "ip_address", "printer"),
        ("list_dhcp_statics", "ip_address", "printer"),
        ("list_dhcp_statics", "mac_address", "aa:bb"),
        ("list_dhcp_mac_blocks", "mac_address", "printer"),
        ("find_multicast_group", "address", "239.1."),
        ("find_switchport", "ip", "printer"),
        ("forward_dns", "servers", ["my resolver"]),
        ("reverse_dns", "servers", ["my resolver"]),
    ],
)
async def test_a_bad_value_is_refused_by_name(
    db_session: AsyncSession, tool: str, argument: str, value: Any
) -> None:
    user = await _superadmin(db_session)
    args: dict[str, Any] = {argument: value}
    if tool == "forward_dns":
        args["name"] = "host.example.com"
    if tool == "reverse_dns":
        args["address"] = "192.0.2.1"

    with pytest.raises(ToolArgumentError) as exc:
        await REGISTRY.call(tool, args, db=db_session, user=user)

    assert argument in exc.value.detail and "must be" in exc.value.detail


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("network_ping", {"host": "not a host"}),
        ("network_traceroute", {"host": "not a host"}),
        ("network_whois", {"query": "not a host"}),
    ],
)
async def test_a_refused_host_is_an_answer(
    db_session: AsyncSession, tool: str, args: dict[str, str]
) -> None:
    user = await _superadmin(db_session)

    result = await REGISTRY.call(tool, args, db=db_session, user=user)

    assert "must be" in result["error"], result


async def _dhcp_rows(db: AsyncSession) -> User:
    user = await _superadmin(db)
    space = IPSpace(name="s")
    group = DHCPServerGroup(name="g")
    db.add_all([space, group])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.0.1.0/24", name="n")
    db.add(subnet)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc")
    db.add(scope)
    await db.flush()
    mac = "0a:0b:0c:0d:0e:0f"
    db.add_all(
        [
            DHCPStaticAssignment(scope_id=scope.id, ip_address="10.0.1.6", mac_address=mac),
            DHCPMACBlock(group_id=group.id, mac_address=mac),
        ]
    )
    await db.commit()
    await db.refresh(user, ["groups"])
    return user


# Spellings the database read before the argument was checked.
@pytest.mark.parametrize(
    "mac",
    [
        "0A:0B:0C:0D:0E:0F",
        "0a-0b-0c-0d-0e-0f",
        "0a0b.0c0d.0e0f",
        "0a0b0c0d0e0f",
        "0a0b0c:0d0e0f",
        " 0a:0b:0c:0d:0e:0f ",
        "a:b:c:d:e:f",
    ],
)
async def test_every_mac_spelling_still_finds_the_row(db_session: AsyncSession, mac: str) -> None:
    user = await _dhcp_rows(db_session)

    for tool in ("list_dhcp_statics", "list_dhcp_mac_blocks"):
        rows = await REGISTRY.call(tool, {"mac_address": mac}, db=db_session, user=user)
        assert len(rows) == 1, (tool, rows)


@pytest.mark.parametrize("ip", ["10.0.1.6", "10.0.1.6/32", "010.000.001.006", ""])
async def test_address_spellings_still_find_the_row(db_session: AsyncSession, ip: str) -> None:
    user = await _dhcp_rows(db_session)

    rows = await REGISTRY.call("list_dhcp_statics", {"ip_address": ip}, db=db_session, user=user)

    assert len(rows) == 1, rows
