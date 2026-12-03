"""A class's address-family change counts pools sitting in the Trash (#5130).

A restore brings a trashed scope's pools back restricted to the class, and the
restore refuses when the class's family no longer reaches the scope's daemon.
The change must therefore refuse up front, as it does for a live scope's pool.
"""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPClientClass, DHCPPool
from tests.test_dhcp_phone_profiles import _make_group_server_scope
from tests.test_dhcp_pxe_vendor_match_validation import _headers


async def _setup(db: AsyncSession):
    h = await _headers(db)
    _grp, _srv, scope = await _make_group_server_scope(db)
    cc = DHCPClientClass(
        group_id=scope.group_id,
        name="dual",
        match_expression="option[60].text == 'x'",
        address_family="dual",
    )
    db.add(cc)
    db.add(
        DHCPPool(
            scope_id=scope.id,
            start_ip="10.0.9.10",
            end_ip="10.0.9.50",
            pool_type="dynamic",
            class_restriction="dual",
        )
    )
    await db.commit()
    return h, cc, scope


async def test_family_change_refused_while_trashed_scope_pool_names_class(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, cc, scope = await _setup(db_session)
    r = await client.delete(f"/api/v1/dhcp/scopes/{scope.id}", headers=h)
    assert r.status_code == 204, r.text
    r = await client.put(
        f"/api/v1/dhcp/client-classes/{cc.id}", json={"address_family": "ipv6"}, headers=h
    )
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert "10.0.9.10-10.0.9.50" in detail and "in Trash" in detail
    await db_session.refresh(cc)
    assert cc.address_family == "dual"


async def test_family_change_with_live_pool_still_refused_and_unreferenced_allowed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, cc, scope = await _setup(db_session)
    r = await client.put(
        f"/api/v1/dhcp/client-classes/{cc.id}", json={"address_family": "ipv6"}, headers=h
    )
    assert r.status_code == 409 and "in Trash" not in r.json()["detail"], r.text
    # Clear the restriction: the change then goes through.
    pool = (await client.get(f"/api/v1/dhcp/scopes/{scope.id}/pools", headers=h)).json()[0]
    r = await client.put(
        f"/api/v1/dhcp/pools/{pool['id']}", json={"class_restriction": None}, headers=h
    )
    assert r.status_code == 200, r.text
    r = await client.put(
        f"/api/v1/dhcp/client-classes/{cc.id}", json={"address_family": "ipv6"}, headers=h
    )
    assert r.status_code == 200, r.text
