"""Zone grants of a token are answered before a zone's existence, and a
template target is recorded as an instance only when the caller could do the
forced stamp a later reapply runs."""

from __future__ import annotations

import hashlib
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.auth import APIToken, Group, Role, User
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPAMTemplate, IPBlock, IPSpace, Subnet

pytestmark = pytest.mark.asyncio


async def _user(db: AsyncSession, *, superadmin: bool, perms: list[dict] | None = None) -> User:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    if perms is not None:
        role = Role(name=f"r-{uuid.uuid4().hex[:8]}", permissions=perms)
        group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
        group.roles = [role]
        user.groups = [group]
    db.add(user)
    await db.flush()
    return user


def _session(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _world(db: AsyncSession) -> dict:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    other_group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db.add_all([group, other_group])
    await db.flush()
    zones = []
    for g in (group, other_group):
        zone = DNSZone(
            group_id=g.id,
            name=f"z-{uuid.uuid4().hex[:6]}.example.com.",
            zone_type="primary",
            kind="forward",
        )
        db.add(zone)
        zones.append(zone)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.20.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.20.1.0/24",
        name="s",
        dns_group_ids=[str(group.id)],
        dns_zone_id=str(zones[0].id),
        dns_inherit_settings=False,
        total_ips=254,
    )
    db.add(subnet)
    await db.flush()
    return {
        "space": space,
        "block": block,
        "subnet": subnet,
        "z1": zones[0],
        "z2": zones[1],
        "g1": group,
        "g2": other_group,
    }


async def _template(db: AsyncSession, applies_to: str, w: dict, **kw) -> IPAMTemplate:
    t = IPAMTemplate(
        name=f"t-{uuid.uuid4().hex[:8]}",
        applies_to=applies_to,
        dns_group_id=w["g2"].id,
        dns_zone_id=str(w["z2"].id),
        **kw,
    )
    db.add(t)
    await db.flush()
    return t


async def _zone_token(db: AsyncSession, zone_id: uuid.UUID) -> dict[str, str]:
    owner = await _user(db, superadmin=True)
    raw, _, _ = generate_api_token()
    grants = [{"action": "write", "resource_type": t} for t in ("ip_block", "subnet")]
    grants.append({"action": "write", "resource_type": "manage_ipam_templates"})
    grants.append({"action": "write", "resource_type": "dns_zone", "resource_id": str(zone_id)})
    db.add(
        APIToken(
            name=f"tok-{uuid.uuid4().hex[:6]}",
            token_hash=hashlib.sha256(raw.encode()).hexdigest(),
            prefix=raw[:10],
            scope="user",
            user_id=owner.id,
            created_by_user_id=owner.id,
            scopes=[],
            resource_grants=grants,
        )
    )
    await db.flush()
    return {"Authorization": f"Bearer {raw}"}


def _plan_tree(w: dict, zone_id: str) -> dict:
    return {
        "space_id": str(w["space"].id),
        "name": "p",
        "tree": {
            "id": "root",
            "network": "10.30.0.0/16",
            "name": "root",
            "kind": "block",
            "dns_zone_id": zone_id,
            "children": [],
        },
    }


@pytest.mark.parametrize("route", ["subnet", "block", "plan", "template"])
async def test_a_zone_outside_the_token_answers_the_same_whether_it_exists(
    client: AsyncClient, db_session: AsyncSession, route: str
) -> None:
    w = await _world(db_session)
    h = await _zone_token(db_session, w["z1"].id)
    await db_session.commit()

    async def call(zone_id: str):
        base = {"space_id": str(w["space"].id), "name": "n", "dns_zone_id": zone_id}
        if route == "subnet":
            body = {**base, "block_id": str(w["block"].id), "network": "10.20.9.0/24"}
            return await client.post("/api/v1/ipam/subnets", headers=h, json=body)
        if route == "block":
            body = {**base, "network": "10.40.0.0/16"}
            return await client.post("/api/v1/ipam/blocks", headers=h, json=body)
        if route == "plan":
            return await client.post(
                "/api/v1/ipam/plans/validate-tree", headers=h, json=_plan_tree(w, zone_id)
            )
        body = {"name": "tn", "applies_to": "subnet", "dns_zone_id": zone_id}
        return await client.post("/api/v1/ipam/templates", headers=h, json=body)

    nobody = str(uuid.uuid4())
    for zone_id in (str(w["z2"].id), nobody):
        r = await call(zone_id)
        assert r.status_code == 403, (zone_id, r.text)
        assert r.json()["detail"] == f"API token is not scoped to DNS zone {zone_id}"
    # The zone the token holds is accepted.
    r = await call(str(w["z1"].id))
    assert r.status_code in (200, 201), r.text


def _writer(subnet_id: uuid.UUID) -> list[dict]:
    return [
        {"action": "admin", "resource_type": "manage_ipam_templates"},
        {"action": "write", "resource_type": "subnet", "resource_id": str(subnet_id)},
    ]


async def test_apply_that_may_not_write_the_dns_fields_records_no_instance(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = await _template(db_session, "subnet", w)
    limited = await _user(db_session, superadmin=False, perms=_writer(w["subnet"].id))
    admin = await _user(db_session, superadmin=True)
    await db_session.commit()
    sid = str(w["subnet"].id)

    r = await client.post(
        f"/api/v1/ipam/templates/{t.id}/apply", headers=_session(limited), json={"subnet_id": sid}
    )
    assert r.status_code == 200, r.text
    assert r.json()["instance_recorded"] is False
    r = await client.post(f"/api/v1/ipam/templates/{t.id}/reapply-all", headers=_session(admin))
    assert r.status_code == 200, r.text
    assert r.json()["instances_total"] == 0
    await db_session.refresh(w["subnet"])
    assert w["subnet"].applied_template_id is None
    assert w["subnet"].dns_zone_id == str(w["z1"].id)

    # A caller who may write them is recorded, without force too.
    r = await client.post(
        f"/api/v1/ipam/templates/{t.id}/apply", headers=_session(admin), json={"subnet_id": sid}
    )
    assert r.json()["instance_recorded"] is True
    # And a later limited Apply leaves an existing record as it is.
    r = await client.post(
        f"/api/v1/ipam/templates/{t.id}/apply", headers=_session(limited), json={"subnet_id": sid}
    )
    assert r.status_code == 200, r.text
    assert r.json()["instance_recorded"] is True


async def test_apply_by_a_limited_writer_still_records_when_nothing_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(
        name="same",
        applies_to="subnet",
        dns_group_id=w["g1"].id,
        dns_zone_id=str(w["z1"].id),
    )
    db_session.add(t)
    limited = await _user(db_session, superadmin=False, perms=_writer(w["subnet"].id))
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/templates/{t.id}/apply",
        headers=_session(limited),
        json={"subnet_id": str(w["subnet"].id)},
    )
    assert r.status_code == 200, r.text
    assert r.json()["instance_recorded"] is True


@pytest.mark.parametrize("applies_to", ["subnet", "block"])
async def test_create_over_a_template_zone_the_token_lacks_records_no_instance(
    client: AsyncClient, db_session: AsyncSession, applies_to: str
) -> None:
    w = await _world(db_session)
    t = await _template(db_session, applies_to, w)
    h = await _zone_token(db_session, w["z1"].id)
    admin = await _user(db_session, superadmin=True)
    await db_session.commit()

    async def create(headers: dict[str, str], network: str, zone_id: str):
        body = {
            "space_id": str(w["space"].id),
            "name": "n",
            "network": network,
            "template_id": str(t.id),
            "dns_zone_id": zone_id,
        }
        if applies_to == "subnet":
            body["block_id"] = str(w["block"].id)
        r = await client.post(f"/api/v1/ipam/{applies_to}s", headers=headers, json=body)
        assert r.status_code == 201, r.text
        model = Subnet if applies_to == "subnet" else IPBlock
        row = await db_session.get(model, uuid.UUID(r.json()["id"]))
        assert row is not None
        return row

    nets = (
        ("10.20.8.0/24", "10.20.9.0/24")
        if applies_to == "subnet"
        else (
            "10.41.0.0/16",
            "10.42.0.0/16",
        )
    )
    row = await create(h, nets[0], str(w["z1"].id))
    assert row.applied_template_id is None
    row = await create(_session(admin), nets[1], str(w["z1"].id))
    assert row.applied_template_id == t.id


async def test_block_apply_over_a_zone_the_token_lacks_records_no_instance(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    block = w["block"]
    block.dns_group_ids = [str(w["g1"].id)]
    block.dns_zone_id = str(w["z1"].id)
    t = await _template(db_session, "block", w)
    h = await _zone_token(db_session, w["z1"].id)
    admin = await _user(db_session, superadmin=True)
    await db_session.commit()
    body = {"block_id": str(block.id)}
    r = await client.post(f"/api/v1/ipam/templates/{t.id}/apply", headers=h, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["instance_recorded"] is False
    await db_session.refresh(block)
    assert block.applied_template_id is None
    r = await client.post(
        f"/api/v1/ipam/templates/{t.id}/apply", headers=_session(admin), json=body
    )
    assert r.status_code == 200, r.text
    assert r.json()["instance_recorded"] is True


@pytest.mark.parametrize("route", ["validate", "apply"])
async def test_a_saved_plan_is_checked_against_the_token_zones(
    client: AsyncClient, db_session: AsyncSession, route: str
) -> None:
    w = await _world(db_session)
    h = await _zone_token(db_session, w["z1"].id)
    await db_session.commit()
    for zone_id in (str(w["z2"].id), str(uuid.uuid4())):
        body = _plan_tree(w, zone_id)
        r = await client.post("/api/v1/ipam/plans", headers=h, json=body)
        assert r.status_code == 201, r.text
        r = await client.post(f"/api/v1/ipam/plans/{r.json()['id']}/{route}", headers=h)
        assert r.status_code == 403, (zone_id, r.text)
        assert r.json()["detail"] == f"API token is not scoped to DNS zone {zone_id}"
