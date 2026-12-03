"""spatiumddi#5145 / #5146 / #5147 — a subnet's auto reverse zone sits where its
PTRs go: in the view of its effective (inherited) forward zone, never inside a
wider reverse zone its group already holds, and it follows its forward zone when
Edit Zone moves that zone to another view."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPBlock, IPSpace
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers


def _zone(
    gid: uuid.UUID,
    name: str,
    kind: str,
    view_id: uuid.UUID | None = None,
    zone_type: str = "primary",
) -> DNSZone:
    return DNSZone(
        group_id=gid,
        view_id=view_id,
        name=name,
        zone_type=zone_type,
        kind=kind,
        primary_ns="ns1.x.",
        admin_email="a.x.",
        masters=["192.0.2.53"] if zone_type in {"secondary", "stub"} else [],
        forwarders=["192.0.2.53"] if zone_type == "forward" else [],
    )


async def _group(db: AsyncSession, views: bool = False) -> tuple[DNSServerGroup, list[DNSView]]:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    vs = []
    if views:
        vs = [DNSView(group_id=grp.id, name="inside"), DNSView(group_id=grp.id, name="outside")]
        db.add_all(vs)
        await db.flush()
    return grp, vs


async def _space_block(
    db: AsyncSession,
    net: str,
    grp: DNSServerGroup | None = None,
    fwd: DNSZone | None = None,
) -> tuple[IPSpace, IPBlock]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=net, name="b")
    if grp is not None:
        block.dns_inherit_settings = False
        block.dns_group_ids = [str(grp.id)]
        block.dns_zone_id = str(fwd.id) if fwd else None
    db.add(block)
    await db.flush()
    return space, block


async def _mk_subnet(
    client: AsyncClient, headers: dict, space: IPSpace, block: IPBlock, net: str, **extra: str
) -> str:
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={"space_id": str(space.id), "block_id": str(block.id), "network": net, **extra},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _zones(db: AsyncSession, name: str) -> list[DNSZone]:
    return list((await db.execute(select(DNSZone).where(DNSZone.name == name))).scalars().all())


@pytest.mark.asyncio
async def test_inheriting_subnet_gets_reverse_zone_in_forward_zones_view_5145(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    rev = "11.11.10.in-addr.arpa."
    fwd = _zone(grp.id, "fa.test.", "forward", inside.id)
    db_session.add_all([fwd, _zone(grp.id, rev, "reverse", outside.id)])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.11.0.0/16", grp, fwd)
    await db_session.commit()

    sid = await _mk_subnet(client, headers, space, block, "10.11.11.0/24")  # inherits

    by_view = {z.view_id: z for z in await _zones(db_session, rev)}
    assert set(by_view) == {outside.id, inside.id}
    assert str(by_view[inside.id].linked_subnet_id) == sid


@pytest.mark.asyncio
async def test_subnet_makes_no_zone_inside_a_covering_forwarder_5146(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, _ = await _group(db_session)
    fwd = _zone(grp.id, "fd.test.", "forward")
    db_session.add_all([fwd, _zone(grp.id, "5.10.in-addr.arpa.", "reverse", None, "forward")])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.5.0.0/16")
    await db_session.commit()

    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.16.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )

    assert await _zones(db_session, "16.5.10.in-addr.arpa.") == []


@pytest.mark.asyncio
async def test_subnet_makes_no_zone_inside_a_wider_primary_5146(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, _ = await _group(db_session)
    fwd = _zone(grp.id, "fe.test.", "forward")
    wide = _zone(grp.id, "5.10.in-addr.arpa.", "reverse")
    db_session.add_all([fwd, wide])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.5.0.0/16")
    await db_session.commit()

    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.20.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    assert await _zones(db_session, "20.5.10.in-addr.arpa.") == []

    # A subnet in a group with no covering zone still gets its own (control).
    grp2, _ = await _group(db_session)
    fwd2 = _zone(grp2.id, "ff.test.", "forward")
    db_session.add(fwd2)
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.30.0/24",
        dns_group_id=str(grp2.id),
        dns_zone_id=str(fwd2.id),
    )
    assert len(await _zones(db_session, "30.5.10.in-addr.arpa.")) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["none", "outside"])
async def test_edit_zone_view_move_carries_reverse_zones_5147(
    client: AsyncClient, db_session: AsyncSession, target: str
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    fwd = _zone(grp.id, "fm.test.", "forward", inside.id)
    db_session.add(fwd)
    await db_session.flush()
    space, block = await _space_block(db_session, "10.11.0.0/16")
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.11.40.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    rev = "40.11.10.in-addr.arpa."
    assert [z.view_id for z in await _zones(db_session, rev)] == [inside.id]

    outside_id = outside.id
    new_view = None if target == "none" else str(outside_id)
    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{fwd.id}",
        headers=headers,
        json={"view_id": new_view},
    )
    assert resp.status_code == 200, resp.text

    db_session.expire_all()
    zones = await _zones(db_session, rev)
    assert len(zones) == 1
    assert zones[0].view_id == (None if target == "none" else outside_id)
