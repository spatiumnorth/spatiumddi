"""An install with no tenants is not changed by the tenant refusals (#6529).

The same requests are served as before for an ordinary (not superadmin) user:
a name in use is a warning that ``force`` confirms, shared objects may be
named, and no address write looks for other tenants' names.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from httpx import AsyncClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.ownership import Customer
from tests._tenancy_helpers import bearer, make_user, send


@contextmanager
def _statements(db: AsyncSession) -> Iterator[list[str]]:
    seen: list[str] = []
    engine = db.bind.sync_engine  # type: ignore[union-attr]

    def _record(_conn, _cursor, statement, *_args) -> None:  # type: ignore[no-untyped-def]
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", _record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", _record)


async def _estate(db: AsyncSession) -> tuple[Subnet, dict[str, str], Customer]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(group_id=group.id, name="plain.test.", zone_type="primary")
    customer = Customer(name=f"c-{uuid.uuid4().hex[:6]}")
    db.add_all([zone, customer])
    await db.flush()
    space = IPSpace(name="plain", dns_group_ids=[str(group.id)], dns_zone_id=str(zone.id))
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.90.0.0/16")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.90.1.0/24")
    db.add(subnet)
    user = await make_user(db)
    await db.commit()
    return subnet, bearer(user), customer


async def test_address_writes_are_as_before(client: AsyncClient, db_session: AsyncSession) -> None:
    subnet, headers, customer = await _estate(db_session)
    base = f"/api/v1/ipam/subnets/{subnet.id}"
    with _statements(db_session) as seen:
        r = await send(
            client,
            db_session,
            "POST",
            f"{base}/addresses",
            headers,
            json={"address": "10.90.1.10", "hostname": "web"},
        )
        assert r.status_code == 201, r.text
        second = {"address": "10.90.1.11", "hostname": "web"}
        r = await send(client, db_session, "POST", f"{base}/addresses", headers, json=second)
        assert r.status_code == 409 and r.json()["detail"]["requires_confirmation"], r.text
        r = await send(
            client, db_session, "POST", f"{base}/addresses", headers, json=second | {"force": True}
        )
        assert r.status_code == 201, r.text
        ip_id = r.json()["id"]
        r = await send(
            client,
            db_session,
            "POST",
            f"{base}/next",
            headers,
            json={"hostname": "web", "dns_zone_id": "", "force": True},
        )
        assert r.status_code == 201, r.text
        r = await send(
            client,
            db_session,
            "PUT",
            f"/api/v1/ipam/addresses/{ip_id}",
            headers,
            json={"hostname": "web2", "dns_zone_id": "", "owner_user_id": None},
        )
        assert r.status_code == 200, r.text
        r = await send(
            client,
            db_session,
            "POST",
            "/api/v1/ipam/addresses/bulk-edit",
            headers,
            json={"ip_ids": [ip_id], "changes": {"status": "available"}},
        )
        assert r.json()["updated_count"] == 1, r.text
        r = await send(
            client,
            db_session,
            "POST",
            "/api/v1/ipam/addresses/bulk-edit",
            headers,
            json={"ip_ids": [ip_id], "changes": {"status": "allocated"}},
        )
        assert r.json()["updated_count"] == 1, r.text
        r = await send(
            client,
            db_session,
            "POST",
            f"{base}/bulk-allocate",
            headers,
            json={
                "range_start": "10.90.1.20",
                "range_end": "10.90.1.22",
                "hostname_template": "node-{n}",
                "create_dns_records": False,
            },
        )
        assert r.status_code == 200 and r.json()["created"] == 3, r.text
    # The lookup of other tenants' names is the only statement that says this.
    assert seen
    assert not [s for s in seen if "ip_space.tenant_id NOT IN" in s]

    r = await send(
        client,
        db_session,
        "PUT",
        f"/api/v1/ipam/subnets/{subnet.id}",
        headers,
        json={"customer_id": str(customer.id)},
    )
    assert r.status_code == 200 and r.json()["customer_id"] == str(customer.id), r.text
    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/aggregation-snoozes/dismiss",
        headers,
        json={"candidate_key": "a-key-of-no-block"},
    )
    assert r.status_code == 204, r.text
