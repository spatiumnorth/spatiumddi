"""spatiumddi#5670 — a Split hands the parent's wide reverse zone to the first
child, so the next DNS write in another child must count that zone as covering
it. Before, it made its own /24 zones inside the wide zone, which still held the
child's earlier PTRs, and every reverse lookup of them hit an empty zone."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSZone
from app.models.ipam import Subnet
from app.services.dns.reverse_zone import ensure_reverse_zones_for_subnet
from tests.test_reverse_zone_follow_5145 import _group, _mk_subnet, _space_block, _zone
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers


async def _fixture(client: AsyncClient, db: AsyncSession, other_space: bool):
    headers = await _admin_headers(db)
    grp, _ = await _group(db)
    fwd = _zone(grp.id, "sp.test.", "forward")
    db.add(fwd)
    await db.flush()
    space, block = await _space_block(db, "10.0.0.0/15", grp, fwd)
    space2, block2 = await _space_block(db, "10.0.0.0/15", grp, fwd)
    await db.commit()
    first = await _mk_subnet(client, headers, space, block, "10.0.0.0/17")
    second_space, second_block = (space2, block2) if other_space else (space, block)
    second = await _mk_subnet(client, headers, second_space, second_block, "10.0.128.0/17")
    return grp, first, second


@pytest.mark.asyncio
@pytest.mark.parametrize("other_space", [False, True])
async def test_sibling_does_not_make_zones_inside_the_split_parents_zone_5670(
    client: AsyncClient, db_session: AsyncSession, other_space: bool
) -> None:
    grp, first, second = await _fixture(client, db_session, other_space)
    # Undo the zones the two creations made, then stand in for a Split: the
    # /16 zone belongs to the first child.
    for z in (await db_session.execute(select(DNSZone).where(DNSZone.kind == "reverse"))).scalars():
        await db_session.delete(z)
    await db_session.flush()
    wide = _zone(grp.id, "0.10.in-addr.arpa.", "reverse")
    wide.is_auto_generated = True
    wide.linked_subnet_id = uuid.UUID(first)
    db_session.add(wide)
    await db_session.commit()

    sub = await db_session.get(Subnet, uuid.UUID(second))
    assert sub is not None
    await ensure_reverse_zones_for_subnet(db_session, sub, None)
    await db_session.commit()

    names = {
        z.name
        for z in (
            await db_session.execute(select(DNSZone).where(DNSZone.kind == "reverse"))
        ).scalars()
    }
    if other_space:
        # #844: a zone IPAM made for a subnet of another space is not adopted.
        assert len(names) == 129
    else:
        assert names == {"0.10.in-addr.arpa."}
