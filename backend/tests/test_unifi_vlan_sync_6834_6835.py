"""The UniFi VLAN pass keeps E911 bindings (#6834) and follows renumbers and
renames (#6835)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.e911 import EmergencyResponseLocation, ERLBinding
from app.models.ipam import Subnet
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


def _nets(*specs: tuple[str, int]) -> dict[str, tuple[str, int]]:
    """``(name, tag)`` per network; the range follows the position."""
    return {name: (f"10.42.{n}.1/24", tag) for n, (name, tag) in enumerate(specs)}


async def _named(db: AsyncSession, controller_id: uuid.UUID) -> dict[int, str]:
    return {tag: v.name for tag, v in (await _vlans(db, controller_id)).items()}


@pytest.mark.asyncio
async def test_changed_tag_keeps_the_row_and_its_binding(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, IOT)
    vlan_pk = (await _vlans(db, m.id))[30].id
    binding = await _bind(db, vlan_pk)

    summary = await m.sync(db, {"iot": ("10.40.0.1/24", 31), "new": ("10.43.0.1/24", 77)})

    vlans = await _vlans(db, m.id)
    assert {t: v.name for t, v in vlans.items()} == {31: "iot", 77: "new"}
    assert vlans[31].id == vlan_pk
    assert await _binding_vlan(db, binding) == vlan_pk
    subnets = (await db.scalars(select(Subnet).where(Subnet.space_id == m.space_id))).unique()
    assert {str(s.network): (s.vlan_id, s.vlan_ref_id) for s in subnets} == {
        "10.40.0.0/24": (31, vlan_pk),
        "10.43.0.0/24": (77, vlans[77].id),
    }
    assert summary.vlans_deleted == 0


@pytest.mark.asyncio
async def test_changed_tag_when_the_name_is_not_enough(db_session: AsyncSession) -> None:
    """Changed tag and name at once: a new row, the old one goes."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, _nets(("iot", 30)))
    await m.sync(db, _nets(("things", 31)))
    assert await _named(db, m.id) == {31: "things"}


@pytest.mark.asyncio
@pytest.mark.parametrize("lower_first", [True, False], ids=["low-id-first", "high-id-first"])
async def test_two_networks_trade_names(db_session: AsyncSession, lower_first: bool) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, _nets(("a", 10), ("b", 20)))
    # The UPDATEs go out in the order of the rows' ids: fix which id is which.
    vlans = await _vlans(db, m.id)
    low, high = sorted((uuid.uuid4(), uuid.uuid4()))
    ids = {10: low, 20: high} if lower_first else {10: high, 20: low}
    for tag, row in vlans.items():
        await db.execute(
            update(Subnet).where(Subnet.vlan_ref_id == row.id).values(vlan_ref_id=None)
        )
        await db.execute(update(VLAN).where(VLAN.id == row.id).values(id=ids[tag]))
    await db.commit()

    for _ in range(2):
        await m.sync(db, _nets(("b", 10), ("a", 20)))
        assert await _named(db, m.id) == {10: "b", 20: "a"}


@pytest.mark.asyncio
async def test_names_move_along(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, _nets(("a", 10), ("b", 20), ("c", 30)))
    await m.sync(db, _nets(("c", 10), ("a", 20), ("b", 30)))
    assert await _named(db, m.id) == {10: "c", 20: "a", 30: "b"}
    # A new network takes a name an old one gives up.
    await m.sync(db, _nets(("d", 10), ("a", 20), ("b", 30), ("c", 40)))
    assert await _named(db, m.id) == {10: "d", 20: "a", 30: "b", 40: "c"}


@pytest.mark.asyncio
async def test_first_of_two_networks_of_one_name_goes(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    two = {"guest": ("10.44.0.1/24", 41)}

    class _Two(dict):  # two networks of one name on the controller
        def items(self):  # type: ignore[no-untyped-def,override]
            return [("guest", ("10.44.0.1/24", 41)), ("guest", ("10.45.0.1/24", 42))]

    for _ in range(2):
        await m.sync(db, _Two(two))
        assert await _named(db, m.id) == {41: "guest", 42: "guest (vlan 42)"}

    await m.sync(db, {"guest": ("10.45.0.1/24", 42)})
    assert await _named(db, m.id) == {42: "guest"}


@pytest.mark.asyncio
async def test_a_network_takes_the_name_of_a_kept_vlan(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, _nets(("iot", 30), ("other", 50)))
    await _bind(db, (await _vlans(db, m.id))[30].id)

    await m.sync(db, _nets(("iot", 50)))

    assert await _named(db, m.id) == {30: "iot", 50: "iot (vlan 50)"}
