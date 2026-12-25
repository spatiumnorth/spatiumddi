"""Plan bindings: an id that names no row is a conflict (#6532), and a subnet
put on a VLAN carries its tag (#6533)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPServerGroup
from app.models.ipam import Subnet
from app.models.vlans import VLAN, Router
from tests._tenancy_helpers import make_side, reset_scope, send
from tests.test_ipam_alias_cname_exclusive_2080 import _headers
from tests.test_subnet_planner_rules_2984 import _plan, _sn, _space


def _root(*children: dict, **kw) -> dict:
    return {"id": "r", "network": "10.205.0.0/24", "kind": "block", "children": [*children], **kw}


async def _vlan(db: AsyncSession) -> VLAN:
    router = Router(name=f"r-{uuid.uuid4().hex[:8]}")
    db.add(router)
    await db.flush()
    vlan = VLAN(router_id=router.id, vlan_id=774, name="v774")
    db.add(vlan)
    await db.commit()
    return vlan


@pytest.mark.parametrize(
    ("field", "on_block"),
    [("vlan_ref_id", False), ("dhcp_server_group_id", False), ("dhcp_server_group_id", True)],
)
async def test_binding_to_no_row_is_a_conflict(
    field: str, on_block: bool, client: AsyncClient, db_session: AsyncSession
):
    h = await _headers(db_session)
    space, _ = await _space(db_session)
    missing = {field: str(uuid.uuid4())}
    subnet = _sn("s", "10.205.0.0/25", **({} if on_block else missing))
    plan = await _plan(client, h, space, _root(subnet, **(missing if on_block else {})))
    r = await client.post(f"/api/v1/ipam/plans/{plan}/validate", headers=h, json={})
    assert r.status_code == 200, r.text
    assert [(c["node_id"], c["kind"]) for c in r.json()["conflicts"]] == [
        ("r" if on_block else "s", "invalid_binding")
    ]
    assert field in r.json()["conflicts"][0]["message"]
    r = await client.post(f"/api/v1/ipam/plans/{plan}/apply", headers=h, json={})
    assert r.status_code == 409, r.text


async def test_apply_gives_the_subnet_its_vlans_tag(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    space, _ = await _space(db_session)
    vlan = await _vlan(db_session)
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="")
    db_session.add(group)
    await db_session.commit()
    node = _sn("s", "10.205.0.0/25", vlan_ref_id=str(vlan.id), dhcp_server_group_id=str(group.id))
    plan = await _plan(client, h, space, _root(node))
    r = await client.post(f"/api/v1/ipam/plans/{plan}/apply", headers=h, json={})
    assert r.status_code == 200, r.text
    made = await db_session.get(Subnet, uuid.UUID(r.json()["subnet_ids"][0]))
    assert (made.vlan_ref_id, made.vlan_id) == (vlan.id, 774)
    assert made.dhcp_server_group_id == group.id


@pytest.mark.parametrize("field", ["vlan_ref_id", "dhcp_server_group_id"])
async def test_tenant_user_is_told_the_same_for_a_real_and_a_missing_id(
    field: str, client: AsyncClient, db_session: AsyncSession
):
    side = await make_side(db_session, "Acme")
    reset_scope(db_session)
    vlan = await _vlan(db_session)
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="")
    db_session.add(group)
    await db_session.commit()
    real = str(vlan.id if field == "vlan_ref_id" else group.id)
    answers = []
    for ref in (real, str(uuid.uuid4())):
        tree = _root(_sn("s", "10.205.0.0/25", **{field: ref}))
        r = await send(
            client,
            db_session,
            "POST",
            "/api/v1/ipam/plans",
            side.headers,
            json={"name": f"p-{ref[:8]}", "space_id": str(side.space.id), "tree": tree},
        )
        assert r.status_code == 201, r.text
        url = f"/api/v1/ipam/plans/{r.json()['id']}"
        v = await send(client, db_session, "POST", f"{url}/validate", side.headers, json={})
        a = await send(client, db_session, "POST", f"{url}/apply", side.headers, json={})
        assert a.status_code == 409, a.text
        answers.append(v.text.replace(ref, "X"))
    assert answers[0] == answers[1]
    reset_scope(db_session)
    assert not (
        await db_session.execute(select(Subnet).where(Subnet.network == "10.205.0.0/25"))
    ).all()
