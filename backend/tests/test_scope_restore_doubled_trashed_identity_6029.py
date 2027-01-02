"""#6029: a MAC doubled among a trashed scope's reservations broke its Restore (500).

An address kept through the scope's Trash stays editable, and the edit reaches the
reservation in the Trash (#5651). The clash check and the unique index count live rows
only, so it could take the MAC of another reservation of the same scope, and the
violation was swallowed by a best-effort push inside the Restore.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.admin import trash
from app.models.dhcp import DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.models.ot import OTDevice
from tests.test_dhcp_static_readdress_live_lease import (
    MAC,
    NEW,
    OLD,
    _group,
    _reservation,
    _row,
    _scope,
    _superadmin_token,
)

MAC2 = "aa:bb:cc:dd:ee:99"


async def _setup(client: AsyncClient, db: AsyncSession):
    """Two reservations in one scope, the first address kept, the scope in the Trash."""
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    grp, _ = await _group(db, servers=0)
    subnet, scope = await _scope(db, grp)
    await _reservation(db, scope)
    second = DHCPStaticAssignment(
        scope_id=scope.id, ip_address=NEW, mac_address=MAC2, hostname="printer-8"
    )
    db.add(second)
    await db.flush()
    row = await _row(db, subnet, OLD)
    assert row is not None
    db.add(OTDevice(ip_address_id=row.id, ot_protocol="profinet"))
    scope_id, row_id = scope.id, row.id
    await db.commit()
    assert (await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)).status_code == 204
    db.expire_all()
    return h, scope_id, row_id


async def _macs(db: AsyncSession) -> dict[str, str]:
    db.expire_all()
    res = await db.execute(select(DHCPStaticAssignment).execution_options(include_deleted=True))
    return {str(st.ip_address): str(st.mac_address) for st in res.scalars().all()}


@pytest.mark.asyncio
async def test_edit_to_a_trashed_siblings_mac_warns_and_restore_succeeds(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, scope_id, row_id = await _setup(client, db_session)

    r = await client.put(f"/api/v1/ipam/addresses/{row_id}", headers=h, json={"mac_address": MAC2})
    assert r.status_code == 200, r.text
    warning = r.json()["dhcp_static_warning"] or ""
    assert MAC2 in warning and NEW in warning
    assert await _macs(db_session) == {OLD: MAC, NEW: MAC2}

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["mac_address", "duid"])
async def test_restore_of_a_doubled_identity_is_a_409_naming_both(
    client: AsyncClient, db_session: AsyncSession, field: str
) -> None:
    """The state an install that already made the edit is in, and its way out."""
    h, scope_id, row_id = await _setup(client, db_session)
    value = MAC2 if field == "mac_address" else "00:01:00:01:2b:aa:bb:cc:dd:ee:ff:01"
    await db_session.execute(
        update(DHCPStaticAssignment)
        .values({field: value})
        .execution_options(include_deleted=True, synchronize_session=False)
    )
    await db_session.commit()
    url = f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore"

    r = await client.post(url, headers=h)
    assert r.status_code == 409, r.text
    reasons = " ".join(c["reason"] for c in r.json()["detail"]["conflicts"])
    assert OLD in reasons and NEW in reasons and value in reasons

    if field == "mac_address":
        r = await client.put(
            f"/api/v1/ipam/addresses/{row_id}", headers=h, json={"mac_address": MAC}
        )
        assert r.status_code == 200, r.text
        # The save names the trashed reservation it changed (#6120).
        note = r.json()["dhcp_static_warning"]
        assert "in the Trash" in note and MAC2 in note and MAC in note
        r = await client.post(url, headers=h)
        assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_restore_writes_the_rows_before_the_best_effort_push(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, scope_id, _row_id = await _setup(client, db_session)
    pending: list[Any] = []
    real = trash.push_scope_restore

    async def _spy(db: AsyncSession, scope: Any) -> None:
        pending.extend(o for o in db.dirty if db.is_modified(o))
        await real(db, scope)

    monkeypatch.setattr(trash, "push_scope_restore", _spy)
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    assert pending == []
    assert (await db_session.execute(select(IPAddress.id))).first() is not None


@pytest.mark.asyncio
async def test_restoring_the_subnet_of_a_doubled_scope_is_the_same_409(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The scope goes to the Trash with its subnet and comes back the same way."""
    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    grp, _ = await _group(db_session, servers=0)
    subnet, scope = await _scope(db_session, grp)
    await _reservation(db_session, scope)
    db_session.add(
        DHCPStaticAssignment(
            scope_id=scope.id, ip_address=NEW, mac_address=MAC2, hostname="printer-8"
        )
    )
    subnet_id = subnet.id
    await db_session.commit()
    r = await client.delete(f"/api/v1/ipam/subnets/{subnet_id}?force=true", headers=h)
    assert r.status_code == 204, r.text
    await db_session.execute(
        update(DHCPStaticAssignment)
        .values(mac_address=MAC2)
        .execution_options(include_deleted=True, synchronize_session=False)
    )
    await db_session.commit()
    db_session.expire_all()

    r = await client.post(f"/api/v1/admin/trash/subnet/{subnet_id}/restore", headers=h)

    assert r.status_code == 409, r.text
    reasons = " ".join(c["reason"] for c in r.json()["detail"]["conflicts"])
    assert OLD in reasons and NEW in reasons and MAC2 in reasons
