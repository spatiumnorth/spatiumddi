"""Split hands each auto reverse zone to the child it covers (#5669), so
deleting one child never retires a reverse zone the other child lives in."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dns.reverse_zone import retire_auto_reverse_zones
from app.services.ipam.subnet_split import commit_subnet_split


async def _setup(db: AsyncSession, network: str) -> tuple[Subnet, dict[str, DNSZone]]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    fwd = DNSZone(group_id=group.id, name="example.test.", zone_type="primary", kind="forward")
    db.add(fwd)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    await db.flush()
    sub = Subnet(
        space_id=space.id,
        block_id=block.id,
        network=network,
        name="s",
        total_ips=100,
        dns_inherit_settings=False,
        dns_group_ids=[str(group.id)],
        dns_zone_id=str(fwd.id),
    )
    db.add(sub)
    await db.flush()
    zones: dict[str, DNSZone] = {}
    for third in range(40, 44):
        name = f"{third}.0.10.in-addr.arpa."
        z = DNSZone(
            group_id=group.id,
            name=name,
            zone_type="primary",
            kind="reverse",
            is_auto_generated=True,
            linked_subnet_id=sub.id,
        )
        db.add(z)
        zones[name] = z
    await db.flush()
    return sub, zones


@pytest.mark.asyncio
async def test_split_links_each_reverse_zone_to_the_child_it_covers(
    db_session: AsyncSession,
) -> None:
    sub, zones = await _setup(db_session, "10.0.40.0/22")
    res = await commit_subnet_split(db_session, sub, 23, confirm_cidr="10.0.40.0/22")
    first_id, second_id = (c.id for c in res.children)
    assert str(res.children[1].network) == "10.0.42.0/23"
    db_session.expire_all()
    linked = {
        z.name: z.linked_subnet_id
        for z in (await db_session.execute(select(DNSZone).where(DNSZone.kind == "reverse")))
        .scalars()
        .all()
    }
    assert linked["40.0.10.in-addr.arpa."] == first_id
    assert linked["41.0.10.in-addr.arpa."] == first_id
    assert linked["42.0.10.in-addr.arpa."] == second_id
    assert linked["43.0.10.in-addr.arpa."] == second_id


@pytest.mark.asyncio
async def test_deleting_the_first_child_keeps_the_second_childs_zones(
    db_session: AsyncSession,
) -> None:
    sub, zones = await _setup(db_session, "10.0.40.0/22")
    res = await commit_subnet_split(db_session, sub, 23, confirm_cidr="10.0.40.0/22")
    first = res.children[0]
    retired, _, _ = await retire_auto_reverse_zones(db_session, first)
    assert {z.name for z in retired} == {"40.0.10.in-addr.arpa.", "41.0.10.in-addr.arpa."}


@pytest.mark.asyncio
async def test_a_zone_a_wider_live_subnet_lives_in_is_not_retired(
    db_session: AsyncSession,
) -> None:
    """The survivor test asks whether the subnet overlaps the zone, not whether
    it lies inside it: a /23 under a /24 zone still uses that zone."""
    sub, zones = await _setup(db_session, "10.0.40.0/24")
    other = Subnet(
        space_id=sub.space_id,
        block_id=sub.block_id,
        network="10.0.42.0/23",
        name="o",
        total_ips=100,
        dns_inherit_settings=False,
        dns_group_ids=sub.dns_group_ids,
        dns_zone_id=sub.dns_zone_id,
    )
    db_session.add(other)
    await db_session.flush()
    zones["42.0.10.in-addr.arpa."].linked_subnet_id = sub.id
    await db_session.flush()
    retired, _, _ = await retire_auto_reverse_zones(db_session, sub)
    names = {z.name for z in retired}
    assert "42.0.10.in-addr.arpa." not in names
    assert "40.0.10.in-addr.arpa." in names
