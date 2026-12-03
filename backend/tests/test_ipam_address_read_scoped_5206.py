"""#5206: reading one address by id needs a read that covers its subnet.

Edit Address reads the address afresh; an address-set delegate holding a read
scoped to the set's subnet (#2438) was refused it, though the same user lists
that address in the subnet's address list.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress, Subnet
from tests.test_ipam_subnet_scoped_grant import _rw, _two_subnets, _user


async def _addr(db: AsyncSession, subnet: Subnet, ip: str) -> IPAddress:
    row = IPAddress(subnet_id=subnet.id, address=ip, status="allocated", hostname="h")
    db.add(row)
    await db.commit()
    return row


@pytest.mark.asyncio
async def test_subnet_scoped_reader_reads_its_own_address_by_id(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.20")
    theirs = await _addr(db_session, y, "10.0.6.20")
    set_id = str(uuid.uuid4())
    h = await _user(
        db_session,
        [
            {"action": "admin", "resource_type": "address_set", "resource_id": set_id},
            {"action": "read", "resource_type": "subnet", "resource_id": str(x.id)},
        ],
    )
    await db_session.commit()

    r = await client.get(f"/api/v1/ipam/addresses/{mine.id}", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["address"] == "10.0.5.20"
    # Negative control: an address in another subnet stays refused.
    assert (await client.get(f"/api/v1/ipam/addresses/{theirs.id}", headers=h)).status_code == 403


@pytest.mark.asyncio
async def test_subnet_scoped_read_write_holder_reads_by_id(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.21")
    theirs = await _addr(db_session, y, "10.0.6.21")
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    assert (await client.get(f"/api/v1/ipam/addresses/{mine.id}", headers=h)).status_code == 200
    assert (await client.get(f"/api/v1/ipam/addresses/{theirs.id}", headers=h)).status_code == 403


@pytest.mark.asyncio
async def test_write_only_scope_and_set_grant_alone_cannot_read_by_id(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.22")
    w = await _user(
        db_session,
        [{"action": "write", "resource_type": "subnet", "resource_id": str(x.id)}],
    )
    s = await _user(
        db_session,
        [{"action": "admin", "resource_type": "address_set", "resource_id": str(uuid.uuid4())}],
    )
    await db_session.commit()

    assert (await client.get(f"/api/v1/ipam/addresses/{mine.id}", headers=w)).status_code == 403
    assert (await client.get(f"/api/v1/ipam/addresses/{mine.id}", headers=s)).status_code == 403
