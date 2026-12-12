"""#5260 — a PTR held in another reverse zone names that zone on its row.

``pick_reverse_zone`` prefers the longer covering zone, so a PTR written into
a wider /16 before the /24 zone was added is listed as mismatched; its row must
carry the /16's name (the zone it is in now), not an empty ``zone_name``.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dns.sync_check import compute_subnet_dns_drift


@pytest.mark.asyncio
async def test_ptr_in_wider_reverse_zone_names_its_zone(db_session: AsyncSession) -> None:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(grp)
    await db_session.flush()

    def _zone(name: str, kind: str) -> DNSZone:
        return DNSZone(
            group_id=grp.id,
            name=name,
            zone_type="primary",
            kind=kind,
            primary_ns=f"ns1.{name}",
            admin_email=f"admin.{name}",
        )

    fwd = _zone("corp.example.", "forward")
    wide = _zone("30.172.in-addr.arpa.", "reverse")
    narrow = _zone("31.30.172.in-addr.arpa.", "reverse")
    db_session.add_all([fwd, wide, narrow])
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="172.30.0.0/16", name="blk")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="172.30.31.0/24",
        name="sn",
        dns_zone_id=str(fwd.id),
        dns_group_ids=[str(grp.id)],
        dns_inherit_settings=False,
    )
    db_session.add(subnet)
    await db_session.flush()
    ip = IPAddress(subnet_id=subnet.id, address="172.30.31.10", status="allocated", hostname="h1")
    db_session.add(ip)
    await db_session.flush()
    db_session.add_all(
        [
            DNSRecord(
                zone_id=fwd.id,
                name="h1",
                fqdn="h1.corp.example.",
                record_type="A",
                value="172.30.31.10",
                auto_generated=True,
                ip_address_id=ip.id,
            ),
            DNSRecord(
                zone_id=wide.id,
                name="10.31",
                fqdn="10.31.30.172.in-addr.arpa.",
                record_type="PTR",
                value="h1.corp.example.",
                auto_generated=True,
                ip_address_id=ip.id,
            ),
        ]
    )
    await db_session.commit()

    report = await compute_subnet_dns_drift(db_session, subnet.id)
    ptrs = [m for m in report.mismatched if m.record_type == "PTR"]
    assert len(ptrs) == 1
    assert ptrs[0].zone_id == wide.id
    assert ptrs[0].zone_name == "30.172.in-addr.arpa."


async def _other_group_ptr(
    db_session: AsyncSession, hostname: str | None
) -> tuple[Subnet, DNSZone]:
    """A subnet bound to one group whose address's PTR sits in a reverse zone
    of another group (the subnet was rebound): that zone is no reverse
    candidate of the subnet, so its name is only found by the lookup."""
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    old = DNSServerGroup(name=f"o-{uuid.uuid4().hex[:6]}")
    db_session.add_all([grp, old])
    await db_session.flush()

    def _zone(group: DNSServerGroup, name: str, kind: str) -> DNSZone:
        return DNSZone(
            group_id=group.id,
            name=name,
            zone_type="primary",
            kind=kind,
            primary_ns=f"ns1.{name}",
            admin_email=f"admin.{name}",
        )

    fwd = _zone(grp, "corp.example.", "forward")
    narrow = _zone(grp, "31.30.172.in-addr.arpa.", "reverse")
    elsewhere = _zone(old, "30.172.in-addr.arpa.", "reverse")
    db_session.add_all([fwd, narrow, elsewhere])
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="172.30.0.0/16", name="blk")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="172.30.31.0/24",
        name="sn",
        dns_zone_id=str(fwd.id),
        dns_group_ids=[str(grp.id)],
        dns_inherit_settings=False,
    )
    db_session.add(subnet)
    await db_session.flush()
    ip = IPAddress(
        subnet_id=subnet.id, address="172.30.31.10", status="allocated", hostname=hostname
    )
    db_session.add(ip)
    await db_session.flush()
    db_session.add(
        DNSRecord(
            zone_id=elsewhere.id,
            name="10.31",
            fqdn="10.31.30.172.in-addr.arpa.",
            record_type="PTR",
            value="h1.corp.example.",
            auto_generated=True,
            ip_address_id=ip.id,
        )
    )
    await db_session.commit()
    return subnet, elsewhere


@pytest.mark.asyncio
async def test_ptr_in_non_candidate_zone_names_its_zone(db_session: AsyncSession) -> None:
    subnet, elsewhere = await _other_group_ptr(db_session, "h1")
    report = await compute_subnet_dns_drift(db_session, subnet.id)
    ptrs = [m for m in report.mismatched if m.record_type == "PTR"]
    assert [(m.zone_id, m.zone_name) for m in ptrs] == [(elsewhere.id, "30.172.in-addr.arpa.")]


@pytest.mark.asyncio
async def test_stale_ptr_of_hostless_address_names_its_zone(db_session: AsyncSession) -> None:
    subnet, elsewhere = await _other_group_ptr(db_session, None)
    report = await compute_subnet_dns_drift(db_session, subnet.id)
    ptrs = [s for s in report.stale if s.record_type == "PTR"]
    assert [(s.zone_id, s.zone_name, s.reason) for s in ptrs] == [
        (elsewhere.id, "30.172.in-addr.arpa.", "no-hostname")
    ]
