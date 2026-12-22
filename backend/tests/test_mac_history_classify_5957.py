"""#5957 - ``record_mac_history`` stamps ``is_randomized`` + ``classification``
and the observation upsert heals ``is_randomized`` on an existing row."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertRule
from app.models.ipam import IPAddress, IPBlock, IpMacHistory, IPSpace, MACAllowlist, Subnet
from app.services.alerts import _matching_new_mac_seen_subjects
from app.services.ipam.discovery import record_mac_observation
from app.services.ipam.mac_history import record_mac_history

RANDOM_MAC = "da:a1:19:00:00:01"  # locally administered bit set
GLOBAL_MAC = "00:11:22:33:44:55"


async def _ip(db: AsyncSession, addr: str = "10.57.0.5") -> IPAddress:
    space = IPSpace(name=f"mh5957-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.57.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.57.0.0/24", name="s")
    db.add(subnet)
    await db.flush()
    ip = IPAddress(subnet_id=subnet.id, address=addr, status="allocated")
    db.add(ip)
    await db.flush()
    return ip


async def _hist(db: AsyncSession, ip: IPAddress) -> IpMacHistory:
    return (
        await db.execute(select(IpMacHistory).where(IpMacHistory.ip_address_id == ip.id))
    ).scalar_one()


@pytest.mark.asyncio
async def test_record_mac_history_flags_randomized(db_session: AsyncSession) -> None:
    ip = await _ip(db_session)
    await record_mac_history(db_session, ip.id, RANDOM_MAC, source="ipam")
    row = await _hist(db_session, ip)
    assert row.is_randomized is True

    rule = AlertRule(name="r", rule_type="new_mac_seen", severity="info")
    assert await _matching_new_mac_seen_subjects(db_session, rule) == []


@pytest.mark.asyncio
async def test_record_mac_history_classifies_allowlisted(db_session: AsyncSession) -> None:
    ip = await _ip(db_session)
    db_session.add(MACAllowlist(mac_address=GLOBAL_MAC))
    await db_session.flush()
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    row = await _hist(db_session, ip)
    assert row.classification == "known"
    assert row.is_randomized is False


@pytest.mark.asyncio
async def test_observation_heals_is_randomized(db_session: AsyncSession) -> None:
    ip = await _ip(db_session)
    await record_mac_history(db_session, ip.id, RANDOM_MAC, source="ipam")
    await db_session.execute(
        update(IpMacHistory).where(IpMacHistory.ip_address_id == ip.id).values(is_randomized=False)
    )
    await db_session.flush()
    await record_mac_observation(db_session, ip.id, RANDOM_MAC)
    await db_session.refresh(await _hist(db_session, ip))
    assert (await _hist(db_session, ip)).is_randomized is True


@pytest.mark.asyncio
async def test_conflict_keeps_acknowledged_classification(db_session: AsyncSession) -> None:
    ip = await _ip(db_session)
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await db_session.execute(
        update(IpMacHistory)
        .where(IpMacHistory.ip_address_id == ip.id)
        .values(classification="acknowledged")
    )
    await db_session.flush()
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await db_session.refresh(await _hist(db_session, ip))
    assert (await _hist(db_session, ip)).classification == "acknowledged"
