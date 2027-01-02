"""#6208: a rename of an address beside a write of its DHCP reservation.

The edit read the address without its row lock and, at its end, brought the
reservation in line with what it had read: one made meanwhile was deleted while
the address still read ``static_dhcp``, and one deleted meanwhile was made
again. Both requests answered 200.

The first writer is held with its transaction open until the second is parked
on it, as in ``test_ipam_delete_beside_edit_6208``.
"""

# ruff: noqa: F811  (pytest fixtures imported from the sibling module)

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dhcp import statics
from app.api.v1.ipam import router
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401  (fixtures)
    Net,
    Race,
    _reservation,
    add_address,
    engine,
    make_net,
    race,
    succeeded,
)

pytestmark = pytest.mark.asyncio


def rename(address_id: uuid.UUID) -> Any:
    async def _write(db: AsyncSession, user: User) -> Any:
        return await router.update_address(
            address_id, router.IPAddressUpdate(hostname="renamed"), user, db
        )

    return _write


async def _state(engine: AsyncEngine, net: Net, address_id: uuid.UUID) -> tuple[Any, ...]:
    """The address's name and status, and the reservations at it."""
    async with AsyncSession(engine) as db:
        ip = await db.get(IPAddress, address_id)
        assert ip is not None
        found = await db.scalars(
            select(DHCPStaticAssignment.hostname)
            .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
            .where(DHCPScope.subnet_id == net.subnet_id)
        )
        return ip.hostname, ip.status, found.all()


async def test_a_rename_beside_an_edit_that_reserves_keeps_the_reservation(
    client: AsyncClient, db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    net = await make_net(client, db_session, 110)
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    db_session.add(DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True))
    await db_session.commit()
    address_id = await add_address(engine, net, 30)

    async def _reserve(db: AsyncSession, user: User) -> Any:
        body = router.IPAddressUpdate(status="static_dhcp", mac_address="aa:bb:cc:62:08:41")
        return await router.update_address(address_id, body, user, db)

    # Held with the reservation written and not committed.
    race.hold(router, "settle_refused_reservation")
    reserved, renamed = await race.run(net.user_id, _reserve, rename(address_id))

    succeeded(reserved, renamed)
    hostname, status, reservations = await _state(engine, net, address_id)
    assert (hostname, status) == ("renamed", "static_dhcp")
    assert reservations == ["renamed"]


async def test_a_rename_beside_a_delete_of_the_reservation_does_not_bring_it_back(
    client: AsyncClient, db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    net = await make_net(client, db_session, 111)
    static_id, address_id = await _reservation(db_session, engine, net)

    async def _delete(db: AsyncSession, user: User) -> Any:
        return await statics.delete_static(static_id, db, user)

    # Held with the reservation gone and not committed.
    race.hold(statics, "publish_handover_ddns")
    deleted, renamed = await race.run(net.user_id, _delete, rename(address_id))

    assert not isinstance(deleted, BaseException), repr(deleted)
    async with AsyncSession(engine) as db:
        left = await db.get(IPAddress, address_id)
        reservations = (
            await db.scalars(
                select(DHCPStaticAssignment.id)
                .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
                .where(DHCPScope.subnet_id == net.subnet_id)
            )
        ).all()
    assert reservations == []
    # The delete takes the address's mirror row with it or frees it; the
    # rename then finds nothing to rename, or renames a free address.
    if left is None:
        assert getattr(renamed, "status_code", None) == 404, repr(renamed)
    else:
        assert left.status != "static_dhcp"


async def test_a_reservation_is_taken_off_the_server_under_the_lock_of_its_address(
    client: AsyncClient, db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    """Pushed before the lock, a rename still saw the reservation and put it on
    the Windows server again after the delete had taken it off."""
    net = await make_net(client, db_session, 113)
    static_id, address_id = await _reservation(db_session, engine, net)

    async def _delete(db: AsyncSession, user: User) -> Any:
        return await statics.delete_static(static_id, db, user)

    # Held before the removal is sent to the server: the rename has to wait.
    race.hold(statics, "push_static_change")
    deleted, _renamed = await race.run(net.user_id, _delete, rename(address_id))

    assert not isinstance(deleted, BaseException), repr(deleted)
    assert race.parked is True
