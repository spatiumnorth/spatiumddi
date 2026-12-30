"""A Trash purge's approval request counts what the purge takes (#5217)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress
from tests.test_trash_purge_approval import (
    _module,
    _policy,
    _superadmin,
    _trashed,
)


async def _scope_and_ip(db: AsyncSession, subnet_id: uuid.UUID) -> None:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(
        DHCPScope(
            group_id=group.id,
            subnet_id=subnet_id,
            name="sc",
            deleted_at=datetime.now(UTC),
        )
    )
    db.add(IPAddress(subnet_id=subnet_id, address="10.77.1.5", status="allocated"))
    await db.flush()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["subnet", "ip_block"])
async def test_trash_purge_request_counts_scopes_and_addresses(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    from sqlalchemy import select

    from app.models.ipam import Subnet

    await _module(db_session, True)
    await _policy(db_session, kind, applies_to_superadmin=True)
    _, row_id = await _trashed(db_session, kind)
    sn = (
        await db_session.execute(
            select(Subnet).execution_options(include_deleted=True).where(Subnet.name == "s")
        )
    ).scalar_one()
    await _scope_and_ip(db_session, sn.id)
    _, h = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/{kind}/{row_id}", headers=h)
    assert r.status_code == 202, r.text
    assert "cascades 1 DHCP scope(s) + 1 IP row(s) + auto DNS cleanup" in r.json()["preview_text"]


@pytest.mark.asyncio
async def test_trash_purge_request_for_a_space_counts_the_subnets_scopes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A space's purge request counts what every trashed subnet under it takes,
    and names the DNS cleanup the subnet's own permanent delete names."""
    from sqlalchemy import select

    from app.models.ipam import IPBlock, IPSpace, Subnet

    await _module(db_session, True)
    await _policy(db_session, "ip_space", applies_to_superadmin=True)
    _, block_id = await _trashed(db_session, "ip_block")
    block = (
        await db_session.execute(
            select(IPBlock).execution_options(include_deleted=True).where(IPBlock.id == block_id)
        )
    ).scalar_one()
    space = (
        await db_session.execute(
            select(IPSpace)
            .execution_options(include_deleted=True)
            .where(IPSpace.id == block.space_id)
        )
    ).scalar_one()
    space.deleted_at = datetime.now(UTC)
    sn = (
        await db_session.execute(
            select(Subnet)
            .execution_options(include_deleted=True)
            .where(Subnet.block_id == block_id)
        )
    ).scalar_one()
    await _scope_and_ip(db_session, sn.id)
    _, h = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/ip_space/{space.id}", headers=h)
    assert r.status_code == 202, r.text
    text = r.json()["preview_text"]
    assert "also removes 1 subnet(s) and 1 block(s)" in text
    assert "cascades 1 DHCP scope(s) + 1 IP row(s) + auto DNS cleanup" in text


@pytest.mark.asyncio
async def test_trash_purge_request_for_a_scope_counts_pools_and_reservations(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.dhcp import DHCPPool, DHCPStaticAssignment

    await _module(db_session, True)
    await _policy(db_session, "dhcp_scope", applies_to_superadmin=True)
    _, subnet_id = await _trashed(db_session, "subnet")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    now = datetime.now(UTC)
    scope = DHCPScope(group_id=group.id, subnet_id=subnet_id, name="sc", deleted_at=now)
    db_session.add(scope)
    await db_session.flush()
    db_session.add_all(
        [
            DHCPPool(
                scope_id=scope.id, start_ip="10.77.1.100", end_ip="10.77.1.150", deleted_at=now
            ),
            DHCPStaticAssignment(
                scope_id=scope.id,
                ip_address="10.77.1.50",
                mac_address="aa:bb:cc:00:52:17",
                deleted_at=now,
            ),
        ]
    )
    await db_session.flush()
    _, h = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/dhcp_scope/{scope.id}", headers=h)
    assert r.status_code == 202, r.text
    text = r.json()["preview_text"]
    assert "cascades 1 DHCP pool(s) + 1 reservation(s)" in text
    # #5653 — and the addresses the reservations kept through the Trash.
    assert "addresses those reservations kept through the Trash" in text
    assert "DNS aliases" in text
    assert "E911 location binding" in text


@pytest.mark.asyncio
async def test_trash_purge_request_for_a_zone_counts_its_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.dns import DNSRecord, DNSServerGroup, DNSZone

    await _module(db_session, True)
    await _policy(db_session, "dns_zone", applies_to_superadmin=True)
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    now = datetime.now(UTC)
    zone = DNSZone(
        group_id=group.id,
        name=f"z{uuid.uuid4().hex[:6]}.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
        deleted_at=now,
    )
    db_session.add(zone)
    await db_session.flush()
    for n in ("a", "b"):
        db_session.add(
            DNSRecord(
                zone_id=zone.id,
                name=n,
                fqdn=f"{n}.{zone.name}",
                record_type="A",
                value="192.0.2.9",
                deleted_at=now,
            )
        )
    await db_session.flush()
    _, h = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/dns_zone/{zone.id}", headers=h)
    assert r.status_code == 202, r.text
    assert "cascades 2 DNS record(s)" in r.json()["preview_text"]


@pytest.mark.asyncio
async def test_trash_purge_approval_refuses_when_the_cascade_grew(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The counts are re-rendered at approve time: a scope trashed onto the
    subnet after the request was queued makes the request stale, rather than
    approving a purge larger than the one the approver read."""
    from sqlalchemy import select

    from app.models.ipam import Subnet

    await _module(db_session, True)
    await _policy(db_session, "subnet", applies_to_superadmin=True)
    _, row_id = await _trashed(db_session, "subnet")
    _, requester = await _superadmin(db_session)
    _, approver = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/subnet/{row_id}", headers=requester)
    assert r.status_code == 202, r.text
    assert "cascades 0 DHCP scope(s) + 0 IP row(s)" in r.json()["preview_text"]

    sn = (
        await db_session.execute(
            select(Subnet).execution_options(include_deleted=True).where(Subnet.id == row_id)
        )
    ).scalar_one()
    await _scope_and_ip(db_session, sn.id)

    r2 = await client.post(
        f"/api/v1/change-requests/{r.json()['change_request_id']}/approve",
        headers=approver,
        json={},
    )
    assert r2.status_code == 409, r2.text
