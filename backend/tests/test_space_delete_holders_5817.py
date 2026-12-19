"""Delete IP Space is refused while a row the Trash does not take holds it (#5817).

A multicast group (or device / integration target) keeps the space through a RESTRICT
foreign key and stays live, so a soft delete left the space in the Trash where no purge
could ever remove it.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPSpace
from app.models.multicast import MulticastGroup
from tests.test_approval_workflows import _auth, _user


@pytest.mark.asyncio
async def test_space_delete_refused_naming_multicast_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    space = IPSpace(name="sp-5817")
    db_session.add(space)
    await db_session.flush()
    db_session.add(MulticastGroup(space_id=space.id, address="239.1.2.3", name="g"))
    await db_session.commit()
    _, token = await _user(db_session, name="su", superadmin=True)

    r = await client.delete(f"/api/v1/ipam/spaces/{space.id}", headers=_auth(token))
    assert r.status_code == 409, r.text
    assert "1 multicast group" in r.json()["detail"]

    # Nothing moved to the Trash.
    await db_session.refresh(space)
    assert space.deleted_at is None


@pytest.mark.asyncio
async def test_space_delete_allowed_without_holders(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    space = IPSpace(name="sp-5817-free")
    db_session.add(space)
    await db_session.commit()
    _, token = await _user(db_session, name="su", superadmin=True)

    r = await client.delete(f"/api/v1/ipam/spaces/{space.id}", headers=_auth(token))
    assert r.status_code == 204, r.text
