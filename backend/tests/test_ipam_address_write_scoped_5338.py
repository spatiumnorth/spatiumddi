"""#5338: a write grant on ONE subnet edits and deletes that subnet's addresses.

``POST /subnets/{id}/addresses`` honoured the grant while ``PUT`` / ``DELETE
/addresses/{id}`` asked a write on subnets as a type. The gate now admits the
holder and the handler checks the grant against the address's own subnet.
"""

from __future__ import annotations

import uuid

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


def _g(action: str, subnet: Subnet) -> dict:
    return {"action": action, "resource_type": "subnet", "resource_id": str(subnet.id)}


async def _exists(db: AsyncSession, ip_id: uuid.UUID) -> bool:
    db.expire_all()
    return (await db.get(IPAddress, ip_id)) is not None


@pytest.mark.asyncio
async def test_scoped_writer_edits_own_subnet_address_only(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.30")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.30")
    theirs_id = theirs.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    r = await client.put(
        f"/api/v1/ipam/addresses/{mine_id}", json={"description": "edited"}, headers=h
    )
    assert r.status_code == 200, r.text
    assert r.json()["description"] == "edited"
    r = await client.put(
        f"/api/v1/ipam/addresses/{theirs_id}", json={"description": "no"}, headers=h
    )
    assert r.status_code == 403, r.text
    await db_session.refresh(theirs)
    assert theirs.description != "no"


@pytest.mark.asyncio
async def test_scoped_writer_deletes_own_subnet_address_only(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.31")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.31")
    theirs_id = theirs.id
    h = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()

    r = await client.delete(f"/api/v1/ipam/addresses/{theirs_id}?permanent=true", headers=h)
    assert r.status_code == 403, r.text
    assert await _exists(db_session, theirs_id)
    r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}?permanent=true", headers=h)
    assert r.status_code == 204, r.text
    assert not await _exists(db_session, mine_id)


@pytest.mark.asyncio
async def test_scoped_writer_without_delete_cannot_delete(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.32")
    mine_id = mine.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}?permanent=true", headers=h)
    assert r.status_code == 403, r.text
    assert await _exists(db_session, mine_id)


@pytest.mark.asyncio
async def test_reader_without_write_still_refused(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.33")
    mine_id = mine.id
    scoped = await _user(db_session, [_g("read", x)])
    typed = await _user(db_session, [{"action": "read", "resource_type": "subnet"}])
    await db_session.commit()

    for h in (scoped, typed):
        r = await client.put(
            f"/api/v1/ipam/addresses/{mine_id}", json={"description": "no"}, headers=h
        )
        assert r.status_code == 403, r.text
        r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}", headers=h)
        assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_scoped_token_edits_only_inside_its_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    in_x = await _addr(db_session, x, "10.0.5.34")
    in_y = await _addr(db_session, y, "10.0.6.34")
    owner = await _make_user(db_session, [*_rw(x), *_rw(y)])
    on_x = await _token(db_session, owner, _rw(x))
    on_y = await _token(db_session, owner, _rw(y))

    for h, row, want in ((on_x, in_x, 200), (on_x, in_y, 403), (on_y, in_x, 403)):
        r = await client.put(
            f"/api/v1/ipam/addresses/{row.id}", json={"description": "tok"}, headers=h
        )
        assert r.status_code == want, (row.address, r.text)


@pytest.mark.asyncio
async def test_bulk_edit_and_delete_touch_only_the_granted_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.35")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.35")
    theirs_id = theirs.id
    h = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        json={"ip_ids": [str(mine_id), str(theirs_id)], "changes": {"description": "bulk"}},
        headers=h,
    )
    assert r.status_code == 200, r.text
    assert r.json()["updated_count"] == 1
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-delete",
        json={"ip_ids": [str(mine_id), str(theirs_id)], "permanent": True},
        headers=h,
    )
    assert r.status_code == 200, r.text
    assert await _exists(db_session, theirs_id)
    assert not await _exists(db_session, mine_id)


@pytest.mark.asyncio
async def test_unrelated_routes_stay_closed_to_scoped_writer(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.36")
    mine_id = mine.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()
    r = await client.post(f"/api/v1/ipam/addresses/{mine_id}/wake", headers=h)
    assert r.status_code == 403, r.text
    assert "on each of" in r.json()["detail"]
    r = await client.put(f"/api/v1/ipam/addresses/{uuid.uuid4()}", json={}, headers=h)
    assert r.status_code == 404, r.text
