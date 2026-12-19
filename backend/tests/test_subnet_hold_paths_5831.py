"""#5831 -- the planner, the IPAM import and a template carve refuse a held CIDR."""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.auth import User
from app.models.ipam import IPAMTemplate, IPBlock, IPSpace, Subnet
from app.models.subnet_hold import SubnetHold
from app.services.ipam_io import commit_import, parse_payload, preview_import
from tests.test_ipam_template_fields_written_1634 import _headers


async def _space_block_hold(db: AsyncSession, block_net: str, hold_net: str):
    space = IPSpace(name=f"sp5831-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=block_net, name="b")
    db.add(block)
    await db.flush()
    db.add(SubnetHold(space_id=space.id, block_id=block.id, network=hold_net, reason="next site"))
    await db.commit()
    return space, block


async def _subnets(db: AsyncSession, space: IPSpace) -> list[str]:
    rows = await db.execute(select(Subnet.network).where(Subnet.space_id == space.id))
    return sorted(str(r[0]) for r in rows)


async def test_planner_validates_and_refuses_apply_inside_a_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space, block = await _space_block_hold(db_session, "10.50.0.0/20", "10.50.4.0/22")
    tree = {
        "id": "r",
        "network": "10.50.0.0/20",
        "name": "root",
        "kind": "block",
        "existing_block_id": str(block.id),
        "children": [
            {"id": "a", "network": "10.50.1.0/24", "name": "a", "kind": "subnet"},
            {"id": "b", "network": "10.50.5.0/24", "name": "b", "kind": "subnet"},
        ],
    }
    body = {"name": "p", "space_id": str(space.id), "tree": tree}
    v = await client.post("/api/v1/ipam/plans/validate-tree", headers=h, json=body)
    assert v.status_code == 200, v.text
    conflicts = v.json()["conflicts"]
    assert v.json()["ok"] is False
    assert [(c["node_id"], c["kind"]) for c in conflicts] == [("b", "subnet_hold")]
    assert "hold on 10.50.4.0/22" in conflicts[0]["message"]

    c = await client.post("/api/v1/ipam/plans", headers=h, json=body)
    assert c.status_code == 201, c.text
    ap = await client.post(f"/api/v1/ipam/plans/{c.json()['id']}/apply", headers=h)
    assert ap.status_code == 409, ap.text
    assert await _subnets(db_session, space) == []


async def test_import_marks_a_held_row_as_error_and_commit_leaves_it_out(
    db_session: AsyncSession,
) -> None:
    space, _ = await _space_block_hold(db_session, "10.51.0.0/20", "10.51.4.0/22")
    user = User(
        username=f"imp5831-{uuid.uuid4().hex[:6]}",
        email=f"imp5831-{uuid.uuid4().hex[:6]}@t.io",
        display_name="imp",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.flush()
    csv = b"network,name\n10.51.1.0/24,free\n10.51.5.0/24,held\n"
    parsed = parse_payload(csv, "s.csv", None)

    preview = await preview_import(db_session, parsed, space_id=space.id, strategy="fail")
    assert [r.network for r in preview.creates if r.kind == "subnet"] == ["10.51.1.0/24"]
    assert [r.network for r in preview.errors] == ["10.51.5.0/24"]
    assert "hold on 10.51.4.0/22" in preview.errors[0].reason

    result = await commit_import(
        db_session, parsed, current_user=user, space_id=space.id, strategy="fail"
    )
    assert result.created_subnets == 1
    assert any("10.51.5.0/24" in e and "hold" in e for e in result.errors)
    assert await _subnets(db_session, space) == ["10.51.1.0/24"]


async def test_template_carve_refuses_a_child_inside_a_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space, parent = await _space_block_hold(db_session, "10.52.0.0/16", "10.52.0.0/22")
    template = IPAMTemplate(
        name=f"t5831-{uuid.uuid4().hex[:6]}",
        applies_to="block",
        child_layout={"children": [{"prefix": 24, "name_template": "{name}"}]},
    )
    db_session.add(template)
    await db_session.commit()
    r = await client.post(
        "/api/v1/ipam/blocks",
        headers=h,
        json={
            "space_id": str(space.id),
            "network": "10.52.0.0/21",
            "name": "child",
            "parent_block_id": str(parent.id),
            "template_id": str(template.id),
        },
    )
    assert r.status_code in (409, 422), r.text
    assert "hold" in r.text
    assert await _subnets(db_session, space) == []
