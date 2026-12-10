"""#5206: reading one address by id needs a read that covers its subnet.

Edit Address reads the address afresh; an address-set delegate holding a read
scoped to the set's subnet (#2438) was refused it, though the same user lists
that address in the subnet's address list.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import generate_api_token
from app.models.auth import APIToken, User
from app.models.ipam import IPAddress, Subnet
from tests.test_ipam_subnet_scoped_grant import _make_user, _rw, _two_subnets, _user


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


async def _token(db: AsyncSession, owner: User, grants: list[dict]) -> dict[str, str]:
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name=f"t-{uuid.uuid4().hex[:6]}",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=grants,
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db.commit()
    return {"Authorization": f"Bearer {raw}"}


@pytest.mark.asyncio
async def test_resource_scoped_token_reads_by_id_as_it_lists(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A token narrows the subnet-scoped owner the same way on the by-id read
    as on the subnet's address list."""
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.23")
    owner = await _make_user(
        db_session,
        [
            {"action": "read", "resource_type": "subnet", "resource_id": str(x.id)},
            {"action": "read", "resource_type": "subnet", "resource_id": str(y.id)},
        ],
    )
    on_x = await _token(
        db_session, owner, [{"action": "read", "resource_type": "subnet", "resource_id": str(x.id)}]
    )
    on_y = await _token(
        db_session, owner, [{"action": "read", "resource_type": "subnet", "resource_id": str(y.id)}]
    )
    on_zone = await _token(
        db_session,
        owner,
        [{"action": "read", "resource_type": "dns_zone", "resource_id": str(uuid.uuid4())}],
    )

    for h, want in ((on_x, 200), (on_y, 403), (on_zone, 403)):
        listed = await client.get(f"/api/v1/ipam/subnets/{x.id}/addresses", headers=h)
        by_id = await client.get(f"/api/v1/ipam/addresses/{mine.id}", headers=h)
        assert listed.status_code == want, listed.text
        assert by_id.status_code == want, by_id.text


@pytest.mark.asyncio
async def test_address_in_trashed_subnet_is_not_found_for_scoped_reader(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.24")
    h = await _user(
        db_session, [{"action": "read", "resource_type": "subnet", "resource_id": str(x.id)}]
    )
    x.deleted_at = datetime.now(UTC)
    await db_session.commit()

    assert (await client.get(f"/api/v1/ipam/addresses/{mine.id}", headers=h)).status_code == 404
