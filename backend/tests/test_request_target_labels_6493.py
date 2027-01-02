"""#6493 — two zones, or two subnets, of one name are told apart.

The picker and the request row name the server group / view or IP space to a
reader of those, and give anyone else a short id, never the name.
"""

from __future__ import annotations

import ipaddress

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from tests.test_request_resource_picker import (
    REQUESTER_PERMS,
    _auth,
    _enable_module,
    _user,
)

OPTIONS = "/api/v1/requests/resource-options"


async def _twin_zones(db: AsyncSession) -> list[DNSZone]:
    zones = []
    for group_name in ("inside", "public"):
        grp = DNSServerGroup(name=group_name)
        db.add(grp)
        await db.flush()
        zone = DNSZone(group_id=grp.id, name="corp.example.com.", zone_type="primary")
        db.add(zone)
        zones.append(zone)
    await db.flush()
    return zones


async def _twin_subnets(db: AsyncSession) -> list[Subnet]:
    subnets = []
    for space_name in ("office", "customer"):
        space = IPSpace(name=space_name)
        db.add(space)
        await db.flush()
        block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
        db.add(block)
        await db.flush()
        cidr = str(ipaddress.ip_network("10.85.0.0/28"))
        sub = Subnet(space_id=space.id, block_id=block.id, network=cidr, name="desks")
        db.add(sub)
        subnets.append(sub)
    await db.flush()
    return subnets


async def _options(client: AsyncClient, token: str, resource: str) -> list[dict]:
    resp = await client.get(OPTIONS, headers=_auth(token), params={"resource": resource})
    assert resp.status_code == 200, resp.text
    return resp.json()["options"]


def _sublabels(options: list[dict]) -> list[str]:
    return sorted(o["sublabel"] or "" for o in options)


@pytest.mark.asyncio
async def test_twins_are_named_to_a_reader_and_numbered_for_others(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _twin_zones(db_session)
    await _twin_subnets(db_session)
    base = REQUESTER_PERMS + [
        {"action": "read", "resource_type": "dns_zone"},
        {"action": "read", "resource_type": "subnet"},
    ]
    _, reader = await _user(
        db_session,
        permissions=base
        + [
            {"action": "read", "resource_type": "dns_group"},
            {"action": "read", "resource_type": "ip_space"},
        ],
    )
    _, other = await _user(db_session, permissions=base)
    await db_session.commit()

    assert _sublabels(await _options(client, reader, "dns_zone")) == [
        "server group inside",
        "server group public",
    ]
    assert _sublabels(await _options(client, reader, "subnet")) == [
        "desks · IP space customer",
        "desks · IP space office",
    ]
    for resource in ("dns_zone", "subnet"):
        shown = _sublabels(await _options(client, other, resource))
        assert shown[0] != shown[1], shown
        assert not any(w in " ".join(shown) for w in ("inside", "public", "office", "customer"))


@pytest.mark.asyncio
async def test_request_row_names_the_group_to_the_approver_only(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    zones = await _twin_zones(db_session)
    public = zones[1]
    public_id, public_group = str(public.id), str(public.group_id)
    _, requester = await _user(
        db_session,
        permissions=REQUESTER_PERMS + [{"action": "read", "resource_type": "dns_zone"}],
    )
    _, approver = await _user(db_session, superadmin=True)
    await db_session.commit()

    made = await client.post(
        "/api/v1/requests",
        headers=_auth(requester),
        json={
            "kind": "dns_record",
            "args": {
                "zone_id": public_id,
                "name": "payroll",
                "record_type": "A",
                "value": "10.85.0.9",
            },
            "justification": "needed",
        },
    )
    assert made.status_code == 201, made.text
    rid = made.json()["id"]
    assert made.json()["target_context"] == f"server group {public_group[:8]}"

    theirs = (await client.get(f"/api/v1/requests/{rid}", headers=_auth(approver))).json()
    assert theirs["target_context"] == "server group public"
    listed = (await client.get("/api/v1/requests", headers=_auth(approver))).json()
    assert listed[0]["target_context"] == "server group public"
