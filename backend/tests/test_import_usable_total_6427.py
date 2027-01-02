"""An imported subnet counts its usable addresses, as a hand-made one does (#6427)."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.kubernetes import KubernetesCluster
from app.services.netbox_import.canonical import (
    ImportedAddress,
    ImportedSubnet,
    ImportPreview,
)
from app.services.netbox_import.commit import commit_import
from app.tasks.ipam_utilization_recount import recount_utilization

# prefix -> the total New Subnet gives it (``router._total_ips``).
_USABLE = {
    "10.20.0.0/24": 254,
    "10.20.1.0/29": 6,
    "10.20.1.8/30": 2,
    "10.20.1.12/31": 2,
    "10.20.1.14/32": 1,
    "224.1.1.0/29": 6,
    "2001:db8:1::/120": 256,
    "2001:db8:2::/64": 2**63 - 1,
}


async def _make_admin(db: AsyncSession) -> User:
    user = User(
        username="total-6427",
        email="total-6427@example.com",
        display_name="total-6427",
        hashed_password="x",
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["netbox", "phpipam"])
async def test_imported_subnet_total_matches_a_hand_made_one(
    db_session: AsyncSession, source: str
) -> None:
    actor = await _make_admin(db_session)
    await db_session.commit()
    # The /29 is full, and its own network + broadcast addresses come along as
    # used addresses: the source records them, so they are kept and counted.
    hosts = [f"10.20.1.{i}" for i in range(1, 7)]
    preview = ImportPreview(
        source=source,  # type: ignore[arg-type]
        subnets=[ImportedSubnet(network=n, space_name="S") for n in _USABLE],
        addresses=[ImportedAddress(address=a, subnet_cidr="10.20.1.0/29") for a in hosts],
    )

    async def _commit() -> None:
        space = IPSpace(name="S")
        db_session.add(space)
        await db_session.commit()
        result = await commit_import(
            db_session,
            preview=preview,
            conflict_actions={},
            space_strategy="single",
            target_space_id=space.id,
            actor=actor,
        )
        assert result.total_failed == 0, [e.error for e in result.entities if e.error]

    await _commit()

    rows = (await db_session.execute(select(Subnet))).scalars().all()
    assert {str(s.network): s.total_ips for s in rows} == _USABLE

    await recount_utilization(db_session)
    full = next(s for s in rows if str(s.network) == "10.20.1.0/29")
    await db_session.refresh(full)
    assert (full.allocated_ips, full.total_ips, float(full.utilization_percent)) == (6, 6, 100.0)

    db_session.add_all(
        IPAddress(subnet_id=full.id, address=a, status="allocated")
        for a in ("10.20.1.0", "10.20.1.7")
    )
    await db_session.flush()
    await recount_utilization(db_session)
    await db_session.refresh(full)
    assert (full.allocated_ips, full.total_ips) == (8, 6)


async def _stored(
    db: AsyncSession, block: IPBlock, network: str, total: int, **kwargs: object
) -> Subnet:
    row = Subnet(
        space_id=block.space_id,
        block_id=block.id,
        network=network,
        name=network,
        total_ips=total,
        **kwargs,
    )
    db.add(row)
    await db.flush()
    return row


@pytest.mark.asyncio
async def test_recount_corrects_only_an_imported_whole_range_total(
    db_session: AsyncSession,
) -> None:
    space = IPSpace(name=f"fix-{uuid.uuid4().hex[:6]}")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.30.0.0/16", name="b")
    v6 = IPBlock(space_id=space.id, network="2001:db8::/32", name="b6")
    db_session.add_all([block, v6])
    cluster = KubernetesCluster(
        name="c",
        api_server_url="https://k8s.example.invalid",
        token_encrypted=b"x",
        ipam_space_id=space.id,
    )
    db_session.add(cluster)
    await db_session.flush()

    netbox = await _stored(db_session, block, "10.30.0.0/29", 8, import_source="netbox")
    phpipam = await _stored(db_session, block, "10.30.0.8/30", 4, import_source="phpipam")
    for i in (9, 10):
        db_session.add(IPAddress(subnet_id=phpipam.id, address=f"10.30.0.{i}", status="allocated"))
    untouched = [
        # An overlay mirror counts the whole range on purpose, and an import
        # overwrite can have stamped it.
        await _stored(
            db_session,
            block,
            "10.30.1.0/29",
            8,
            import_source="netbox",
            kubernetes_cluster_id=cluster.id,
        ),
        await _stored(db_session, block, "10.30.2.0/29", 8),
        await _stored(db_session, block, "10.30.3.0/31", 2, import_source="netbox"),
        await _stored(db_session, block, "10.30.3.2/32", 1, import_source="netbox"),
        await _stored(db_session, block, "10.30.4.0/29", 6, import_source="netbox"),
        await _stored(db_session, v6, "2001:db8::/120", 256, import_source="netbox"),
    ]
    before = [s.total_ips for s in untouched]
    await db_session.flush()

    await recount_utilization(db_session)
    for row in (netbox, phpipam, *untouched):
        await db_session.refresh(row)

    assert netbox.total_ips == 6
    assert (phpipam.total_ips, phpipam.allocated_ips) == (2, 2)
    assert float(phpipam.utilization_percent) == 100.0
    assert [s.total_ips for s in untouched] == before

    # Converged: a second run changes nothing.
    assert await recount_utilization(db_session) == {
        "subnets_corrected": 0,
        "blocks_corrected": 0,
    }
