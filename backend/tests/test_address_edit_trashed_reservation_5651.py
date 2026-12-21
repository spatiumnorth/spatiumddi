"""#5651: an address kept live through its scope's Trash stays editable and deletable.

A scope's delete keeps a reservation's address when an alias hangs off it, linked to the
reservation in the Trash. The edit and the delete of that address must reach the
reservation, or the scope's Restore copies the stale values back over (or re-creates) it.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress
from app.models.ot import OTDevice
from tests.test_dhcp_static_readdress_live_lease import (
    MAC,
    OLD,
    _group,
    _reservation,
    _row,
    _scope,
    _superadmin_token,
)

NEW_MAC = "aa:bb:cc:dd:ee:99"


async def _setup_trashed(client: AsyncClient, db: AsyncSession, *, alias: bool = True):
    """Reservation + kept address (a DNS alias, or an OT descriptor when ``alias`` is
    False), then the scope through the real Trash delete.

    The delete tests use the OT descriptor: a DNS-zoned address with a reservation trips the
    lock-order guard in ``delete_address`` today, with or without a Trash (#3503)."""
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    grp, _ = await _group(db, servers=0)
    subnet, scope = await _scope(db, grp)
    await _reservation(db, scope)
    row = await _row(db, subnet, OLD)
    assert row is not None
    if not alias:
        db.add(OTDevice(ip_address_id=row.id, ot_protocol="profinet"))
    else:
        dgrp = DNSServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
        db.add(dgrp)
        await db.flush()
        z = DNSZone(
            group_id=dgrp.id,
            name="za.example.",
            zone_type="primary",
            kind="forward",
            primary_ns="ns1.example.",
            admin_email="admin.example.",
        )
        db.add(z)
        await db.flush()
        db.add(
            DNSRecord(
                zone_id=z.id,
                name="al1",
                fqdn="al1.za.example.",
                record_type="CNAME",
                value="h1.za.example.",
                auto_generated=True,
                ip_alias=True,
                ip_address_id=row.id,
            )
        )
    ids = (subnet.id, scope.id, row.id)
    await db.commit()
    subnet_id, scope_id, row_id = ids
    assert (await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)).status_code == 204
    db.expire_all()
    kept = await db.get(IPAddress, row_id)
    assert kept is not None and kept.status == "static_dhcp"
    return h, subnet_id, scope_id, row_id


async def _statics(db: AsyncSession) -> list[DHCPStaticAssignment]:
    db.expire_all()
    res = await db.execute(select(DHCPStaticAssignment).execution_options(include_deleted=True))
    return list(res.scalars().all())


@pytest.mark.asyncio
async def test_edit_then_scope_restore_keeps_the_edit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, subnet_id, scope_id, row_id = await _setup_trashed(client, db_session)
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}",
        headers=h,
        json={"mac_address": NEW_MAC, "hostname": "host-2"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["dhcp_static_warning"] is None
    (st,) = await _statics(db_session)
    assert st.deleted_at is not None and str(st.mac_address) == NEW_MAC
    assert st.hostname == "host-2"

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    row = await db_session.get(IPAddress, row_id)
    assert row is not None
    assert str(row.mac_address) == NEW_MAC and row.hostname == "host-2"
    link = row.static_assignment_id
    (st,) = await _statics(db_session)
    assert st.deleted_at is None and str(st.mac_address) == NEW_MAC
    assert st.hostname == "host-2" and link == str(st.id)


@pytest.mark.asyncio
async def test_status_change_then_scope_restore_stays_off_static(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _subnet_id, scope_id, row_id = await _setup_trashed(client, db_session)
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=h, json={"status": "allocated"}
    )
    assert r.status_code == 200, r.text
    assert await _statics(db_session) == []
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    row = await db_session.get(IPAddress, row_id)
    assert row is not None and row.status == "allocated" and row.static_assignment_id is None
    assert await _statics(db_session) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("permanent", [False, True])
async def test_delete_address_takes_the_trashed_reservation(
    client: AsyncClient, db_session: AsyncSession, permanent: bool
) -> None:
    h, _subnet_id, scope_id, row_id = await _setup_trashed(client, db_session, alias=False)
    url = f"/api/v1/ipam/addresses/{row_id}" + ("?permanent=true" if permanent else "")
    r = await client.delete(url, headers=h)
    assert r.status_code == 204, r.text
    assert await _statics(db_session) == []
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    row = await db_session.get(IPAddress, row_id)
    if permanent:
        assert row is None
    else:
        assert row is not None and row.status == "orphan"


@pytest.mark.asyncio
async def test_edit_clashing_with_a_live_reservation_warns_and_leaves_trash_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _subnet_id, scope_id, row_id = await _setup_trashed(client, db_session)
    (trashed,) = await _statics(db_session)
    scope = (
        await db_session.execute(
            select(DHCPScope)
            .where(DHCPScope.id == scope_id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one()
    grp = await db_session.get(DHCPServerGroup, scope.group_id)
    assert grp is not None
    _, other_scope = await _scope(db_session, grp, network="10.1.0.0/24")
    db_session.add(
        DHCPStaticAssignment(
            scope_id=other_scope.id, ip_address="10.1.0.5", mac_address=NEW_MAC, hostname="x"
        )
    )
    await db_session.commit()
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=h, json={"mac_address": NEW_MAC}
    )
    assert r.status_code == 200, r.text
    assert "already reserved" in (r.json()["dhcp_static_warning"] or "")
    (again,) = [st for st in await _statics(db_session) if st.id == trashed.id]
    assert str(again.mac_address) == MAC
