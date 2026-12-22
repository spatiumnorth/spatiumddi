"""A tenant user may not turn a subnet's scheduled probing on, or up (#6027).

Discover now and Profile refuse them; the create and update of a subnet follow
the same rule. A stored "on" may be sent back, or turned off.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAMTemplate, Subnet
from tests._tenancy_helpers import Side, bearer, make_side, make_user, reset_scope, send

REFUSED = "This endpoint is not available to tenant users"


async def _side(db: AsyncSession) -> Side:
    side = await make_side(db, "Acme")
    reset_scope(db)
    return side


async def _discovery(db: AsyncSession, subnet_id: object) -> bool:
    reset_scope(db)
    return (
        await db.execute(select(Subnet.discovery_enabled).where(Subnet.id == subnet_id))
    ).scalar_one()


async def _set_on(db: AsyncSession, subnet_id: object) -> None:
    reset_scope(db)
    subnet = await db.get(Subnet, subnet_id)
    assert subnet is not None
    subnet.discovery_enabled = True
    await db.commit()


def _new(side: Side, network: str, **extra: object) -> dict:
    return {
        "space_id": str(side.space.id),
        "block_id": str(side.block.id),
        "network": network,
        "name": "n",
        **extra,
    }


async def test_update_refuses_turning_it_on(client: AsyncClient, db_session):
    a = await _side(db_session)
    path = f"/api/v1/ipam/subnets/{a.subnet.id}"
    r = await send(client, db_session, "PUT", path, a.headers, json={"discovery_enabled": True})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == REFUSED
    assert await _discovery(db_session, a.subnet.id) is False
    # The same text as Discover now.
    r = await send(client, db_session, "POST", f"{path}/discover", a.headers)
    assert r.status_code == 403 and r.json()["detail"] == REFUSED


async def test_update_keeps_a_stored_on_and_may_turn_it_off(client: AsyncClient, db_session):
    a = await _side(db_session)
    await _set_on(db_session, a.subnet.id)
    path = f"/api/v1/ipam/subnets/{a.subnet.id}"
    body = {"name": "renamed", "discovery_enabled": True}
    r = await send(client, db_session, "PUT", path, a.headers, json=body)
    assert r.status_code == 200, r.text
    assert await _discovery(db_session, a.subnet.id) is True
    r = await send(client, db_session, "PUT", path, a.headers, json={"discovery_enabled": False})
    assert r.status_code == 200, r.text
    assert await _discovery(db_session, a.subnet.id) is False


async def test_create_refuses_it(client: AsyncClient, db_session):
    a = await _side(db_session)
    url = "/api/v1/ipam/subnets"
    body = _new(a, "10.50.2.0/24", discovery_enabled=True)
    r = await send(client, db_session, "POST", url, a.headers, json=body)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == REFUSED
    r = await send(
        client,
        db_session,
        "POST",
        url,
        a.headers,
        json=_new(a, "10.50.3.0/24", discovery_enabled=False),
    )
    assert r.status_code == 201, r.text


async def test_next_available_refuses_it(client: AsyncClient, db_session):
    a = await _side(db_session)
    url = f"/api/v1/ipam/blocks/{a.block.id}/allocate-subnet"
    body = {"prefix_len": 24, "name": "n", "discovery_enabled": True}
    r = await send(client, db_session, "POST", url, a.headers, json=body)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == REFUSED


async def test_a_template_and_a_bulk_edit_cannot_turn_it_on(client: AsyncClient, db_session):
    a = await _side(db_session)
    template = IPAMTemplate(name="t", applies_to="subnet")
    db_session.add(template)
    await db_session.commit()
    body = _new(a, "10.50.4.0/24", template_id=str(template.id))
    r = await send(client, db_session, "POST", "/api/v1/ipam/subnets", a.headers, json=body)
    assert r.status_code == 201, r.text
    assert r.json()["discovery_enabled"] is False
    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/subnets/bulk-edit",
        a.headers,
        json={
            "subnet_ids": [str(a.subnet.id)],
            "changes": {"name": "bulk", "discovery_enabled": True},
        },
    )
    assert r.status_code == 200, r.text
    assert await _discovery(db_session, a.subnet.id) is False


async def _set(db: AsyncSession, subnet_id: object, **values: object) -> None:
    reset_scope(db)
    subnet = await db.get(Subnet, subnet_id)
    assert subnet is not None
    for key, value in values.items():
        setattr(subnet, key, value)
    await db.commit()


async def test_profiling_on_lease_cannot_be_turned_on(client: AsyncClient, db_session):
    """Profile is refused them, so the scan a new lease starts is too."""
    a = await _side(db_session)
    path = f"/api/v1/ipam/subnets/{a.subnet.id}"
    on = {"auto_profile_on_dhcp_lease": True}
    r = await send(client, db_session, "PUT", path, a.headers, json=on)
    assert r.status_code == 403 and r.json()["detail"] == REFUSED, r.text
    body = _new(a, "10.50.6.0/24", **on)
    r = await send(client, db_session, "POST", "/api/v1/ipam/subnets", a.headers, json=body)
    assert r.status_code == 403, r.text
    url = f"/api/v1/ipam/blocks/{a.block.id}/allocate-subnet"
    body = {"prefix_len": 24, "name": "n", **on}
    r = await send(client, db_session, "POST", url, a.headers, json=body)
    assert r.status_code == 403, r.text


@pytest.mark.parametrize(
    "change",
    [
        {"discovery_interval_minutes": 5},
        {"auto_profile_refresh_days": 1},
        {"auto_profile_preset": "aggressive"},
    ],
    ids=["interval", "refresh", "preset"],
)
async def test_a_probe_already_on_cannot_be_turned_up(client: AsyncClient, db_session, change):
    a = await _side(db_session)
    await _set(db_session, a.subnet.id, discovery_enabled=True, auto_profile_on_dhcp_lease=True)
    path = f"/api/v1/ipam/subnets/{a.subnet.id}"
    r = await send(client, db_session, "PUT", path, a.headers, json=change)
    assert r.status_code == 403, r.text
    assert "run more often" in r.json()["detail"]


async def test_a_probe_may_be_sent_back_slowed_or_turned_off(client: AsyncClient, db_session):
    a = await _side(db_session)
    await _set(db_session, a.subnet.id, discovery_enabled=True, auto_profile_on_dhcp_lease=True)
    path = f"/api/v1/ipam/subnets/{a.subnet.id}"
    for body in (
        {
            "discovery_interval_minutes": 360,
            "auto_profile_preset": "service_and_os",
            "auto_profile_refresh_days": 30,
        },
        {"discovery_interval_minutes": 720, "auto_profile_refresh_days": 60},
        {"discovery_enabled": False, "discovery_interval_minutes": 5},
        # Off now: the interval sends nothing.
        {"discovery_interval_minutes": 10},
        {"auto_profile_on_dhcp_lease": False, "auto_profile_preset": "quick"},
    ):
        r = await send(client, db_session, "PUT", path, a.headers, json=body)
        assert r.status_code == 200, (body, r.text)


async def test_a_user_outside_every_tenant_turns_it_on(client: AsyncClient, db_session):
    a = await _side(db_session)
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    headers = bearer(admin)
    path = f"/api/v1/ipam/subnets/{a.subnet.id}"
    on = {"discovery_enabled": True, "auto_profile_on_dhcp_lease": True}
    r = await send(client, db_session, "PUT", path, headers, json=on)
    assert r.status_code == 200, r.text
    r = await send(client, db_session, "PUT", path, headers, json={"discovery_interval_minutes": 5})
    assert r.status_code == 200, r.text
    body = _new(a, "10.50.5.0/24", discovery_enabled=True)
    r = await send(client, db_session, "POST", "/api/v1/ipam/subnets", headers, json=body)
    assert r.status_code == 201, r.text
    assert r.json()["discovery_enabled"] is True
