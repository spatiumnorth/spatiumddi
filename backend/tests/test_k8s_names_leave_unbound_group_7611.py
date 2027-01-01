"""#7611 — a cluster's names leave the DNS group the cluster leaves.

The update of the cluster takes them out, while it still knows the old group.
The sync does not: a zone Move zone took elsewhere looks the same to it.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSServerGroup, DNSZone
from app.models.kubernetes import KubernetesCluster
from app.services.kubernetes.reconcile import reconcile_cluster
from tests.test_dns_zone_group_move import _auth, _commit, _superadmin
from tests.test_kubernetes_reconcile import (
    _FakeClient,
    _K8sIngress,
    _make_cluster,
    _make_dns_group_with_zone,
    _make_space,
    _patch_client,
)


def _ingresses() -> _FakeClient:
    return _FakeClient(
        ingresses=[
            _K8sIngress(
                namespace="prod",
                name="api",
                hosts=["api.apps.example.com"],
                target_ip="10.50.0.42",
                target_hostname=None,
            )
        ]
    )


async def _synced(
    db: AsyncSession,
) -> tuple[KubernetesCluster, DNSServerGroup, DNSZone]:
    """A cluster with one mirrored name, beside a record a person made."""
    space = await _make_space(db)
    group, zone = await _make_dns_group_with_zone(db, "apps.example.com.")
    db.add(
        DNSServer(group_id=group.id, driver="bind9", host="192.0.2.1", name="ns1", is_primary=True)
    )
    cluster = await _make_cluster(db, space, dns_group_id=group.id)
    db.add(
        DNSRecord(
            zone_id=zone.id,
            name="mine",
            fqdn="mine.apps.example.com.",
            record_type="A",
            value="10.0.0.9",
        )
    )
    await db.commit()
    with _patch_client(_ingresses()):
        assert (await reconcile_cluster(db, cluster)).records_created == 1
    return cluster, group, zone


async def _names(db: AsyncSession, zone: DNSZone) -> list[str]:
    rows = await db.execute(
        select(DNSRecord.name).where(DNSRecord.zone_id == zone.id).order_by(DNSRecord.name)
    )
    return list(rows.scalars())


async def _deleted_on_the_server(db: AsyncSession) -> list[Any]:
    ops = (await db.execute(select(DNSRecordOp.op, DNSRecordOp.record))).all()
    return [o.record["name"] for o in ops if o.op == "delete"]


async def _rebind(
    client: AsyncClient, db: AsyncSession, cluster: KubernetesCluster, group_id: Any
) -> None:
    token = await _superadmin(db)
    await db.commit()
    r = await client.put(
        f"/api/v1/kubernetes/clusters/{cluster.id}",
        json={"dns_group_id": None if group_id is None else str(group_id)},
        headers=_auth(token),
    )
    assert r.status_code == 200, r.text
    await db.refresh(cluster)


@pytest.mark.asyncio
@pytest.mark.parametrize("rebound", ["none", "group_without_the_zone"])
async def test_the_change_takes_the_old_groups_names_out(
    client: AsyncClient, db_session: AsyncSession, rebound: str
) -> None:
    cluster, _group, zone = await _synced(db_session)
    other, _ = await _make_dns_group_with_zone(db_session, "other.example.com.")
    await db_session.commit()

    await _rebind(client, db_session, cluster, None if rebound == "none" else other.id)

    assert await _names(db_session, zone) == ["mine"]
    assert await _deleted_on_the_server(db_session) == ["api"]


@pytest.mark.asyncio
async def test_a_name_the_new_group_has_a_zone_for_moves_with_the_next_sync(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    cluster, _group, zone = await _synced(db_session)
    other, theirs = await _make_dns_group_with_zone(db_session, "apps.example.com.")
    await db_session.commit()

    await _rebind(client, db_session, cluster, other.id)
    assert await _names(db_session, zone) == ["api", "mine"]
    with _patch_client(_ingresses()):
        await reconcile_cluster(db_session, cluster)

    assert await _names(db_session, zone) == ["mine"]
    assert await _names(db_session, theirs) == ["api"]
    assert await _deleted_on_the_server(db_session) == ["api"]


@pytest.mark.asyncio
async def test_a_zone_taken_elsewhere_by_move_zone_keeps_the_names(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    cluster, _group, zone = await _synced(db_session)
    other, _ = await _make_dns_group_with_zone(db_session, "other.example.com.")
    db_session.add(
        DNSServer(group_id=other.id, driver="bind9", host="192.0.2.2", name="ns2", is_primary=True)
    )
    token = await _superadmin(db_session)
    await db_session.commit()
    other_id = other.id
    r = await _commit(client, token, zone, other)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    await db_session.refresh(cluster)
    await db_session.refresh(zone)
    assert zone.group_id == other_id

    with _patch_client(_ingresses()):
        summary = await reconcile_cluster(db_session, cluster)

    assert summary.ok and summary.records_deleted == 0
    assert await _names(db_session, zone) == ["api", "mine"]


@pytest.mark.asyncio
async def test_a_sync_under_way_does_not_write_into_the_group_left(
    db_session: AsyncSession,
) -> None:
    cluster, _group, zone = await _synced(db_session)
    await db_session.execute(
        DNSRecord.__table__.delete().where(DNSRecord.kubernetes_cluster_id == cluster.id)
    )
    # The sync holds the row as it was before the change.
    await db_session.execute(
        update(KubernetesCluster)
        .where(KubernetesCluster.id == cluster.id)
        .values(dns_group_id=None)
        .execution_options(synchronize_session=False)
    )
    await db_session.commit()
    assert cluster.dns_group_id is not None

    with _patch_client(_ingresses()):
        summary = await reconcile_cluster(db_session, cluster)

    assert summary.ok and summary.records_created == 0
    assert await _names(db_session, zone) == ["mine"]
