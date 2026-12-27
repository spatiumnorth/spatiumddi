"""The UniFi VLAN pass keeps E911 bindings (#6834) and follows renumbers and
renames (#6835)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.e911 import EmergencyResponseLocation, ERLBinding
from app.models.vlans import VLAN, Router
from tests.test_mirror_resized_network_6830 import Unifi
from tests.test_tailscale_token_expiry_2138 import _headers

IOT = {"iot": ("10.40.0.1/24", 30)}


async def _vlans(db: AsyncSession, controller_id: uuid.UUID) -> dict[int, VLAN]:
    db.expire_all()
    rows = await db.scalars(
        select(VLAN)
        .join(Router, Router.id == VLAN.router_id)
        .where(Router.unifi_controller_id == controller_id)
    )
    return {v.vlan_id: v for v in rows.unique()}


async def _bind(db: AsyncSession, vlan_id: uuid.UUID) -> uuid.UUID:
    erl = EmergencyResponseLocation(name=f"room-{uuid.uuid4().hex[:6]}")
    db.add(erl)
    await db.flush()
    binding = ERLBinding(erl_id=erl.id, rule_kind="vlan", vlan_ref_id=vlan_id)
    db.add(binding)
    await db.commit()
    return binding.id


async def _binding_vlan(db: AsyncSession, binding_id: uuid.UUID) -> uuid.UUID | None:
    return await db.scalar(select(ERLBinding.vlan_ref_id).where(ERLBinding.id == binding_id))


@pytest.mark.asyncio
async def test_sync_keeps_a_bound_vlan_while_its_network_is_away(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, {**IOT, "guest": ("10.41.0.1/24", 40)})
    vlan_pk = (await _vlans(db, m.id))[30].id
    binding = await _bind(db, vlan_pk)

    for _ in range(2):
        summary = await m.sync(db, {})
        # The unbound one goes, the bound one stays.
        assert list(await _vlans(db, m.id)) == [30]
        assert any("E911" in w for w in summary.warnings)
        assert await _binding_vlan(db, binding) == vlan_pk

    await m.sync(db, IOT)
    vlans = await _vlans(db, m.id)
    assert vlans[30].id == vlan_pk and vlans[30].name == "iot"
    assert await _binding_vlan(db, binding) == vlan_pk


@pytest.mark.asyncio
async def test_deleting_the_controller_is_refused_while_bound(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    db = db_session
    headers = await _headers(db)
    m = await Unifi.make(db)
    await m.sync(db, IOT)
    binding = await _bind(db, (await _vlans(db, m.id))[30].id)

    r = await client.delete(f"/api/v1/unifi/controllers/{m.id}", headers=headers)
    assert r.status_code == 409, r.text
    assert "VLAN 30 (iot)" in r.json()["detail"]
    assert await _binding_vlan(db, binding) is not None
    assert list(await _vlans(db, m.id)) == [30]

    erl_binding = await db.get(ERLBinding, binding)
    await db.delete(erl_binding)
    await db.commit()
    r = await client.delete(f"/api/v1/unifi/controllers/{m.id}", headers=headers)
    assert r.status_code == 204, r.text
