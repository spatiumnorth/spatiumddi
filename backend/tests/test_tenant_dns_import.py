"""Populate from DNS and the NAT count follow the tenant rules (#4263).

The DNS and NAT pages refuse a tenant user; the IPAM import from DNS and the
NAT mapping count on an address do the same. Users outside every tenant are
unchanged.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, NATMapping
from tests._tenancy_helpers import (
    IPAM_ADMIN,
    Side,
    bearer,
    make_side,
    make_user,
    reset_scope,
    send,
)

REFUSED = "This endpoint is not available to tenant users"
DNS_READER = [*IPAM_ADMIN, {"action": "read", "resource_type": "dns_zone"}]
RECORD_ADDRESS = "10.50.1.20"


async def _zone_with_record(db: AsyncSession) -> DNSZone:
    """An install-wide zone with an A record inside the tenant's subnet range."""
    group = DNSServerGroup(name="shared-group")
    db.add(group)
    await db.flush()
    zone = DNSZone(
        group_id=group.id,
        name="shared.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.shared.test.",
        admin_email="admin.shared.test.",
    )
    db.add(zone)
    await db.flush()
    db.add(
        DNSRecord(
            zone_id=zone.id,
            name="printer",
            fqdn="printer.shared.test",
            record_type="A",
            value=RECORD_ADDRESS,
        )
    )
    await db.commit()
    return zone


async def _rows(db: AsyncSession, side: Side) -> int:
    reset_scope(db)
    return (
        await db.execute(
            select(func.count()).select_from(IPAddress).where(IPAddress.subnet_id == side.subnet.id)
        )
    ).scalar_one()


@pytest.mark.parametrize("step", ["preview", "commit"])
@pytest.mark.parametrize("scope", ["subnet_id", "block_id", "space_id"])
async def test_a_tenant_user_is_refused(
    client: AsyncClient, db_session: AsyncSession, step: str, scope: str
):
    a = await make_side(db_session, "Acme")
    zone = await _zone_with_record(db_session)
    reset_scope(db_session)
    reader = await make_user(
        db_session, tenant=a.tenant, permissions=DNS_READER, group_name="Readers"
    )
    await db_session.commit()
    ids = {"subnet_id": a.subnet.id, "block_id": a.block.id, "space_id": a.space.id}
    before = await _rows(db_session, a)

    for body in ({}, {"zone_ids": [str(zone.id)]}):
        r = await send(
            client,
            db_session,
            "POST",
            f"/api/v1/ipam/import/dns/{step}",
            bearer(reader),
            json={scope: str(ids[scope]), **body},
        )
        assert r.status_code == 403, r.text
        assert r.json()["detail"] == REFUSED
        assert "printer" not in r.text
    assert await _rows(db_session, a) == before


async def test_a_user_outside_every_tenant_still_imports(
    client: AsyncClient, db_session: AsyncSession
):
    a = await make_side(db_session, "Acme")
    await _zone_with_record(db_session)
    reset_scope(db_session)
    user = await make_user(db_session, permissions=DNS_READER)
    await db_session.commit()
    body = {"subnet_id": str(a.subnet.id)}
    path = "/api/v1/ipam/import/dns"

    r = await send(client, db_session, "POST", f"{path}/preview", bearer(user), json=body)
    assert r.status_code == 200, r.text
    assert [i["address"] for i in r.json()["items"]] == [RECORD_ADDRESS]
    r = await send(client, db_session, "POST", f"{path}/commit", bearer(user), json=body)
    assert r.status_code == 200, r.text
    assert r.json()["created"] == 1


async def test_the_nat_count_is_not_given_to_a_tenant_user(
    client: AsyncClient, db_session: AsyncSession
):
    a = await make_side(db_session, "Acme")
    db_session.add(NATMapping(name="edge", kind="hide", internal_ip=str(a.address.address)))
    await db_session.commit()
    reset_scope(db_session)
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    paths = [
        f"/api/v1/ipam/subnets/{a.subnet.id}/addresses",
        f"/api/v1/ipam/addresses/{a.address.id}",
        "/api/v1/ipam/addresses/search?q=acme-host",
    ]

    def count(payload: object) -> int:
        if isinstance(payload, dict) and "items" in payload:
            payload = payload["items"]
        rows = payload if isinstance(payload, list) else [payload]
        (row,) = [x for x in rows if x["id"] == str(a.address.id)]
        return row["nat_mapping_count"]

    for path in paths:
        r = await send(client, db_session, "GET", path, a.headers)
        assert r.status_code == 200, r.text
        assert count(r.json()) == 0, path
        r = await send(client, db_session, "GET", path, bearer(admin))
        assert r.status_code == 200, r.text
        assert count(r.json()) == 1, path
