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


async def test_reapply_all_skips_only_the_held_block_and_leaves_it_whole(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space, held_block = await _space_block_hold(db_session, "10.53.0.0/24", "10.53.0.0/25")
    free_block = IPBlock(space_id=space.id, network="10.53.1.0/24", name="free")
    db_session.add(free_block)
    template = IPAMTemplate(
        name=f"t5831r-{uuid.uuid4().hex[:6]}",
        applies_to="block",
        tags={"owner": "template"},
        child_layout={"children": [{"prefix": 25, "name_template": "{name}"}]},
    )
    db_session.add(template)
    await db_session.flush()
    held_block.applied_template_id = template.id
    free_block.applied_template_id = template.id
    await db_session.commit()

    r = await client.post(f"/api/v1/ipam/templates/{template.id}/reapply-all", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["instances_skipped"] == 1
    assert body["skipped"][0]["network"] == "10.53.0.0/24"
    assert "hold" in body["skipped"][0]["reason"]
    assert await _subnets(db_session, space) == ["10.53.1.0/25"]
    await db_session.refresh(held_block)
    assert not (held_block.tags or {}).get("owner")


async def test_planner_refuses_a_subnet_containing_a_hold_and_ipv6(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space, block = await _space_block_hold(db_session, "10.54.0.0/20", "10.54.4.0/24")
    v6 = IPBlock(space_id=space.id, network="fd00:5831::/48", name="v6")
    db_session.add(v6)
    await db_session.flush()
    db_session.add(SubnetHold(space_id=space.id, block_id=v6.id, network="fd00:5831:0:1::/64"))
    await db_session.commit()
    body = {
        "name": "p",
        "space_id": str(space.id),
        "tree": {
            "id": "r",
            "network": "10.54.0.0/20",
            "name": "r",
            "kind": "block",
            "existing_block_id": str(block.id),
            "children": [{"id": "big", "network": "10.54.4.0/22", "name": "big", "kind": "subnet"}],
        },
    }
    v = await client.post("/api/v1/ipam/plans/validate-tree", headers=h, json=body)
    assert [c["kind"] for c in v.json()["conflicts"]] == ["subnet_hold"]
    body["tree"] = {
        "id": "r6",
        "network": "fd00:5831::/48",
        "name": "r6",
        "kind": "block",
        "existing_block_id": str(v6.id),
        "children": [
            {"id": "x", "network": "fd00:5831:0:1::/80", "name": "x", "kind": "subnet"},
            {"id": "y", "network": "fd00:5831:0:2::/64", "name": "y", "kind": "subnet"},
        ],
    }
    v = await client.post("/api/v1/ipam/plans/validate-tree", headers=h, json=body)
    assert [(c["node_id"], c["kind"]) for c in v.json()["conflicts"]] == [("x", "subnet_hold")]


async def test_released_hold_does_not_block(
    db_session: AsyncSession,
) -> None:
    from app.services.ipam.holds import hold_overlap_detail

    space, block = await _space_block_hold(db_session, "10.55.0.0/20", "10.55.4.0/22")
    db_session.add(
        SubnetHold(space_id=space.id, block_id=block.id, network="10.55.8.0/22", status="released")
    )
    await db_session.commit()
    assert await hold_overlap_detail(db_session, space.id, "10.55.8.0/24") is None
    assert await hold_overlap_detail(db_session, space.id, "10.55.5.0/24") is not None


async def test_netbox_subnet_guard_refuses_a_held_cidr(db_session: AsyncSession) -> None:
    import pytest

    from app.services.netbox_import.commit import _assert_subnet_no_overlap

    space, _ = await _space_block_hold(db_session, "10.56.0.0/20", "10.56.4.0/22")
    await _assert_subnet_no_overlap(db_session, space_id=space.id, network="10.56.1.0/24")
    with pytest.raises(ValueError, match="hold on 10.56.4.0/22"):
        await _assert_subnet_no_overlap(db_session, space_id=space.id, network="10.56.5.0/24")


async def test_dhcp_import_does_not_autocreate_a_subnet_in_a_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from tests.test_dhcp_import import _kea_preview, _make_admin, _make_group

    _, token = await _make_admin(db_session)
    group = await _make_group(db_session, "grp-5831")
    space, block = await _space_block_hold(db_session, "192.0.2.0/24", "192.0.2.0/25")
    preview = (await _kea_preview(client, token, str(group.id), str(space.id))).json()
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": preview,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["total_subnets_created"] == 0
    assert await _subnets(db_session, space) == []
