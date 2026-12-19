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


@pytest.mark.asyncio
async def test_permanent_space_delete_refused_naming_multicast_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    space = IPSpace(name="sp-5817-perm")
    db_session.add(space)
    await db_session.flush()
    db_session.add(MulticastGroup(space_id=space.id, address="239.1.2.4", name="g"))
    await db_session.commit()
    _, token = await _user(db_session, name="su", superadmin=True)

    r = await client.delete(f"/api/v1/ipam/spaces/{space.id}?permanent=true", headers=_auth(token))
    assert r.status_code == 409, r.text
    assert "1 multicast group" in r.json()["detail"]


@pytest.mark.asyncio
async def test_every_holder_query_runs_and_covers_every_restrict_fk(
    db_session: AsyncSession,
) -> None:
    """Every _SPACE_HOLDERS entry names a real model + column (a typo would 500 every
    space delete), and every non-cascading FK to ip_space is listed or is IPBlock."""
    import importlib

    from app.models.base import Base
    from app.services.ai.operations_risky import _SPACE_HOLDERS, _space_holders_detail

    space = IPSpace(name="sp-5817-cover")
    db_session.add(space)
    await db_session.commit()
    assert await _space_holders_detail(db_session, space.id, space.name) is None

    listed = set()
    for module, cls, column, _label in _SPACE_HOLDERS:
        model = getattr(importlib.import_module(f"app.models.{module}"), cls)
        listed.add((model.__tablename__, column))

    found = set()
    for table in Base.metadata.tables.values():
        for fk in table.foreign_keys:
            if fk.column.table.name == "ip_space" and fk.ondelete not in ("CASCADE", "SET NULL"):
                found.add((table.name, fk.parent.name))
    # IPBlock and Subnet are the space's own subtree, handled by the not-empty / Trash batch.
    found.discard(("ip_block", "space_id"))
    found.discard(("subnet", "space_id"))
    assert found == listed
