"""#5641 — a delegate holding only ``write`` / ``delete`` on an address set is
answered the sets it holds that grant on.

``write`` implies no ``read``, so ``GET /address-sets`` refused such a delegate
(403) and the subnet page drew every row closed although the server takes its
edit of an address inside the set. The list now admits it and narrows each row
to the sets the caller holds a write / delete grant on, still behind a read of
the parent subnet.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_address_set_security import _auth, _set, _subnet, _user


def _grant(action: str, rt: str, rid: object = None) -> dict:
    g: dict = {"action": action, "resource_type": rt}
    if rid is not None:
        g["resource_id"] = str(rid)
    return g


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["write", "delete"])
async def test_delegate_lists_only_its_own_set(
    client: AsyncClient, db_session: AsyncSession, action: str
) -> None:
    subnet = await _subnet(db_session)
    mine = await _set(db_session, subnet, name="mine")
    other = await _set(db_session, subnet, name="other", start="10.0.5.150", end="10.0.5.160")
    _, token = await _user(
        db_session,
        name="delegate",
        permissions=[_grant(action, "address_set", mine.id), _grant("read", "subnet", subnet.id)],
    )
    r = await client.get(
        "/api/v1/address-sets", headers=_auth(token), params={"subnet_id": str(subnet.id)}
    )
    assert r.status_code == 200, r.text
    assert [s["id"] for s in r.json()] == [str(mine.id)]
    assert (
        await client.get(f"/api/v1/address-sets/{mine.id}", headers=_auth(token))
    ).status_code == 200
    assert (
        await client.get(f"/api/v1/address-sets/{other.id}", headers=_auth(token))
    ).status_code == 404


@pytest.mark.asyncio
async def test_delegate_without_subnet_read_sees_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet = await _subnet(db_session)
    mine = await _set(db_session, subnet)
    _, token = await _user(
        db_session, name="blind", permissions=[_grant("write", "address_set", mine.id)]
    )
    r = await client.get("/api/v1/address-sets", headers=_auth(token))
    assert r.status_code == 200
    assert r.json() == []


@pytest.mark.asyncio
async def test_subnet_reader_without_address_set_grant_still_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet = await _subnet(db_session)
    await _set(db_session, subnet)
    _, token = await _user(
        db_session, name="reader", permissions=[_grant("read", "subnet", subnet.id)]
    )
    r = await client.get("/api/v1/address-sets", headers=_auth(token))
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_write_grant_does_not_open_set_mutations(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet = await _subnet(db_session)
    mine = await _set(db_session, subnet)
    _, token = await _user(
        db_session,
        name="delegate",
        permissions=[_grant("write", "address_set", mine.id), _grant("read", "subnet", subnet.id)],
    )
    r = await client.delete(f"/api/v1/address-sets/{mine.id}", headers=_auth(token))
    assert r.status_code in (403, 404)


@pytest.mark.asyncio
async def test_read_holder_list_unchanged(client: AsyncClient, db_session: AsyncSession) -> None:
    subnet = await _subnet(db_session)
    a = await _set(db_session, subnet, name="a")
    b = await _set(db_session, subnet, name="b", start="10.0.5.150", end="10.0.5.160")
    _, token = await _user(
        db_session,
        name="reader",
        permissions=[_grant("read", "address_set"), _grant("read", "subnet", subnet.id)],
    )
    r = await client.get("/api/v1/address-sets", headers=_auth(token))
    assert {s["id"] for s in r.json()} == {str(a.id), str(b.id)}
    assert uuid.UUID(r.json()[0]["id"])
