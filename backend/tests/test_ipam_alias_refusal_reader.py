"""An alias refusal describes the other record only to a caller who may read it.

The same rule the host-name door keeps: without read on the zone the answer
says which rule was hit, and without read on the holding address it does not
say which address that is.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from tests._tenancy_helpers import bearer, make_user, reset_scope, send


@dataclass
class World:
    mine: uuid.UUID
    address: uuid.UUID
    txt: DNSRecord
    host: str
    writer: dict[str, str]
    admin: dict[str, str]


@pytest.fixture
async def world(db_session: AsyncSession) -> World:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    zone = DNSZone(group_id=group.id, name="shared.test.", zone_type="primary")
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}")
    db_session.add_all([zone, space])
    await db_session.flush()
    space.dns_group_ids = [str(group.id)]
    space.dns_zone_id = str(zone.id)
    block = IPBlock(space_id=space.id, network="10.60.0.0/16", name="b")
    db_session.add(block)
    await db_session.flush()
    nets = [
        Subnet(space_id=space.id, block_id=block.id, network=n, name=n)
        for n in ("10.60.1.0/24", "10.60.2.0/24")
    ]
    db_session.add_all(nets)
    await db_session.flush()
    mine = IPAddress(subnet_id=nets[0].id, address="10.60.1.40", hostname="m40", status="allocated")
    other = IPAddress(
        subnet_id=nets[1].id, address="10.60.2.77", hostname="h77", status="allocated"
    )
    db_session.add_all([mine, other])
    await db_session.flush()
    txt = DNSRecord(
        zone_id=zone.id,
        name="taken",
        fqdn="taken.shared.test",
        record_type="TXT",
        value="marker-text",
    )
    host = DNSRecord(
        zone_id=zone.id,
        name="h77",
        fqdn="h77.shared.test",
        record_type="A",
        value="10.60.2.77",
        ip_address_id=other.id,
        auto_generated=True,
    )
    db_session.add_all([txt, host])
    writer = await make_user(
        db_session,
        permissions=[
            {"action": "write", "resource_type": "subnet", "resource_id": str(nets[0].id)}
        ],
    )
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    reset_scope(db_session)
    return World(nets[0].id, mine.id, txt, "10.60.2.77", bearer(writer), bearer(admin))


async def _asks(client, db, world: World, headers, name: str, rtype: str):
    """The doors that run the alias rule: add-alias and the address create."""
    alias = {"name": name, "record_type": rtype}
    return [
        await send(
            client,
            db,
            "POST",
            f"/api/v1/ipam/addresses/{world.address}/aliases",
            headers,
            json=alias,
        ),
        await send(
            client,
            db,
            "POST",
            f"/api/v1/ipam/subnets/{world.mine}/addresses",
            headers,
            json={"address": "10.60.1.91", "hostname": "p8", "aliases": [alias]},
        ),
    ]


@pytest.mark.parametrize("who", ["writer", "admin"])
@pytest.mark.parametrize(
    ("name", "rtype", "secret"),
    [
        ("taken", "CNAME", "marker-text"),
        ("h77", "CNAME", "10.60.2.77"),
        ("h77", "A", "10.60.2.77"),
    ],
)
async def test_refusal_fits_the_caller(
    client: AsyncClient,
    db_session: AsyncSession,
    world: World,
    who: str,
    name: str,
    rtype: str,
    secret: str,
) -> None:
    headers = getattr(world, who)
    for r in await _asks(client, db_session, world, headers, name, rtype):
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert name in detail
        assert (secret in detail) is (who == "admin"), detail
        if who == "writer":
            assert "(id " not in detail and "shared.test" not in detail
