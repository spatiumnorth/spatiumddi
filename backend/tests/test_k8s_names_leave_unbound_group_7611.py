"""#7611 — a cluster's names leave DNS with its DNS group."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSRecordOp, DNSServer
from app.services.kubernetes.reconcile import reconcile_cluster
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


@pytest.mark.asyncio
@pytest.mark.parametrize("rebound", ["none", "group_without_the_zone"])
async def test_the_old_groups_names_are_taken_out(db_session: AsyncSession, rebound: str) -> None:
    space = await _make_space(db_session)
    group, zone = await _make_dns_group_with_zone(db_session, "apps.example.com.")
    other, _ = await _make_dns_group_with_zone(db_session, "other.example.com.")
    db_session.add(
        DNSServer(group_id=group.id, driver="bind9", host="192.0.2.1", name="ns1", is_primary=True)
    )
    cluster = await _make_cluster(db_session, space, dns_group_id=group.id)
    # A person's record in the same zone stays.
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="mine",
            fqdn="mine.apps.example.com.",
            record_type="A",
            value="10.0.0.9",
        )
    )
    await db_session.commit()
    with _patch_client(_ingresses()):
        assert (await reconcile_cluster(db_session, cluster)).records_created == 1

    cluster.dns_group_id = None if rebound == "none" else other.id
    await db_session.commit()
    with _patch_client(_ingresses()):
        summary = await reconcile_cluster(db_session, cluster)

    assert summary.records_deleted == 1
    names = (
        await db_session.execute(select(DNSRecord.name).where(DNSRecord.zone_id == zone.id))
    ).scalars()
    assert list(names) == ["mine"]
    # The server is told.
    ops = (await db_session.execute(select(DNSRecordOp.op, DNSRecordOp.record))).all()
    assert [o.record["name"] for o in ops if o.op == "delete"] == ["api"]
