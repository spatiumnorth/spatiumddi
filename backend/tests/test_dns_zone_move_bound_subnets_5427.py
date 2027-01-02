"""#5427 — a zone with IPAM subnets bound to it cannot move groups."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock, IPSpace, Subnet
from tests.test_dns_zone_move_same_provider_3805 import (  # noqa: F401
    _A,
    _B,
    _FakeProvider,
    _move,
    _setup,
    _token,
    provider,  # noqa: F401
)


async def _space_block(db: AsyncSession, **block_kw: object) -> tuple[IPSpace, IPBlock]:
    space = IPSpace(name="s5427")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b", **block_kw)
    db.add(block)
    await db.flush()
    return space, block


@pytest.mark.asyncio
async def test_move_refused_while_subnet_bound_to_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    zone, dst = await _setup(db_session, _A, _B)
    space, block = await _space_block(db_session)
    db_session.add(
        Subnet(
            space_id=space.id,
            block_id=block.id,
            network="10.0.5.0/24",
            name="n",
            dns_inherit_settings=False,
            dns_group_ids=[str(zone.group_id)],
            dns_zone_id=str(zone.id),
        )
    )
    await db_session.flush()

    resp = await _move(client, token, zone, dst)

    assert resp.status_code == 422, resp.text
    assert "10.0.5.0/24" in resp.text
    await db_session.refresh(zone)
    assert zone.group_id != dst.id


@pytest.mark.asyncio
async def test_move_refused_for_inherited_binding(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    zone, dst = await _setup(db_session, _A, _B)
    space, block = await _space_block(
        db_session,
        dns_inherit_settings=False,
        dns_group_ids=[str(zone.group_id)],
        dns_zone_id=str(zone.id),
    )
    db_session.add(Subnet(space_id=space.id, block_id=block.id, network="10.0.6.0/24", name="n"))
    await db_session.flush()

    resp = await _move(client, token, zone, dst)

    assert resp.status_code == 422, resp.text
    assert "10.0.6.0/24" in resp.text


@pytest.mark.asyncio
async def test_unbound_zone_still_moves(
    client: AsyncClient, db_session: AsyncSession, provider: _FakeProvider  # noqa: F811
) -> None:
    token = await _token(db_session)
    zone, dst = await _setup(db_session, _A, _B)
    resp = await _move(client, token, zone, dst)
    assert resp.status_code == 200, resp.text
