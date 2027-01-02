"""A tenant user does not reach objects of the lists shared by the whole install.

The routes that list templates and VLANs refuse a tenant user, so the IPAM
routes that serve them take neither by id (#6529, #6531). The aggregation
suggestions of another tenant's blocks stay out of reach (#6530), and a token
with no tenant left is not asked to name one (#6536).
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.tenant_binding import TENANT_REFUSED_DETAIL
from app.core.security import generate_api_token
from app.models.auth import APIToken, Group, User
from app.models.ipam import IPAMTemplate, IPBlock, Subnet
from app.models.vlans import VLAN, Router
from tests._tenancy_helpers import (
    Side,
    bearer,
    get,
    make_side,
    make_user,
    reload_user,
    reset_scope,
    send,
)


@pytest.fixture
async def scene(db_session: AsyncSession) -> tuple[Side, Side, dict[str, str]]:
    a = await make_side(db_session, "Acme")
    b = await make_side(db_session, "Beta")
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    reset_scope(db_session)
    return a, b, bearer(admin)


async def _pinned(db: AsyncSession, owner: User, tenant_id: uuid.UUID) -> dict[str, str]:
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name="pin",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            tenant_id=tenant_id,
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db.commit()
    return {"Authorization": f"Bearer {raw}"}


async def _count(db: AsyncSession, model: type) -> int:
    reset_scope(db)
    return await db.scalar(select(func.count()).select_from(model)) or 0


# ── Templates (#6529) ────────────────────────────────────────────────────────


async def _template(db: AsyncSession, applies_to: str) -> uuid.UUID:
    row = IPAMTemplate(name=f"t-{applies_to}", applies_to=applies_to, tags={"stamp": "yes"})
    db.add(row)
    await db.commit()
    return row.id


def _template_creates(side: Side, block_tpl: uuid.UUID, subnet_tpl: uuid.UUID) -> list:
    return [
        (
            "/api/v1/ipam/blocks",
            {"space_id": str(side.space.id), "network": "10.60.0.0/16"},
            block_tpl,
        ),
        (
            "/api/v1/ipam/subnets",
            {
                "space_id": str(side.space.id),
                "block_id": str(side.block.id),
                "network": "10.50.2.0/24",
            },
            subnet_tpl,
        ),
        (f"/api/v1/ipam/blocks/{side.block.id}/allocate-subnet", {"prefix_len": 26}, subnet_tpl),
    ]


async def test_tenant_user_may_not_name_a_template(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, _, _ = scene
    block_tpl = await _template(db_session, "block")
    subnet_tpl = await _template(db_session, "subnet")
    token = await _pinned(db_session, await make_user(db_session, superadmin=True), a.tenant.id)
    before = (await _count(db_session, IPBlock), await _count(db_session, Subnet))
    for headers in (a.headers, token):
        for path, body, tpl in _template_creates(a, block_tpl, subnet_tpl):
            # An id of no template is answered the same way.
            for template_id in (tpl, uuid.uuid4()):
                r = await send(
                    client,
                    db_session,
                    "POST",
                    path,
                    headers,
                    json={**body, "template_id": str(template_id)},
                )
                assert r.status_code == 403, (path, r.text)
                assert r.json()["detail"] == TENANT_REFUSED_DETAIL
    assert (await _count(db_session, IPBlock), await _count(db_session, Subnet)) == before


async def test_operator_still_applies_a_template(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, _, admin = scene
    creates = _template_creates(
        a, await _template(db_session, "block"), await _template(db_session, "subnet")
    )
    for path, body, tpl in creates:
        r = await send(
            client, db_session, "POST", path, admin, json={**body, "template_id": str(tpl)}
        )
        assert r.status_code == 201, (path, r.text)
        assert r.json()["applied_template_id"] == str(tpl)


# ── VLAN, VRF, ASN, customer, site, owner (#6531) ────────────────────────────


async def _vlan(db: AsyncSession, tag: int = 772) -> uuid.UUID:
    router = Router(name=f"r-{tag}")
    db.add(router)
    await db.flush()
    vlan = VLAN(router_id=router.id, vlan_id=tag, name=f"vlan-{tag}")
    db.add(vlan)
    await db.commit()
    return vlan.id


def _new_subnet(side: Side, network: str, **extra: Any) -> dict[str, Any]:
    return {
        "space_id": str(side.space.id),
        "block_id": str(side.block.id),
        "network": network,
        **extra,
    }


async def test_tenant_user_may_not_put_a_subnet_on_a_vlan(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, _, _ = scene
    vlan_id = await _vlan(db_session)
    url = f"/api/v1/ipam/subnets/{a.subnet.id}"
    before = await _count(db_session, Subnet)
    answers = []
    for ref in (vlan_id, uuid.uuid4()):
        # ``vlan_id`` beside it used to answer with the VLAN's real tag.
        for body in ({"vlan_ref_id": str(ref)}, {"vlan_ref_id": str(ref), "vlan_id": 5}):
            create = await send(
                client,
                db_session,
                "POST",
                "/api/v1/ipam/subnets",
                a.headers,
                json=_new_subnet(a, "10.50.2.0/24", **body),
            )
            update = await send(client, db_session, "PUT", url, a.headers, json=body)
            answers += [create, update]
    assert {r.status_code for r in answers} == {403}, [r.text for r in answers]
    assert len({r.json()["detail"] for r in answers}) == 1
    assert "772" not in answers[0].text
    assert await _count(db_session, Subnet) == before


async def test_tenant_user_keeps_and_clears_the_vlan_an_operator_set(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, _, admin = scene
    vlan_id = await _vlan(db_session)
    url = f"/api/v1/ipam/subnets/{a.subnet.id}"
    r = await send(client, db_session, "PUT", url, admin, json={"vlan_ref_id": str(vlan_id)})
    assert r.status_code == 200, r.text
    # The edit dialog sends the whole row back.
    body = {"vlan_ref_id": str(vlan_id), "name": "renamed"}
    r = await send(client, db_session, "PUT", url, a.headers, json=body)
    assert r.status_code == 200 and r.json()["vlan_ref_id"] == str(vlan_id), r.text
    r = await send(client, db_session, "PUT", url, a.headers, json={"vlan_ref_id": None})
    assert r.status_code == 200 and r.json()["vlan_ref_id"] is None, r.text


@pytest.mark.parametrize("field", ["vrf_id", "asn_id", "customer_id"])
async def test_tenant_user_may_not_name_a_shared_object_on_a_space_or_block(
    client: AsyncClient, db_session: AsyncSession, scene, field: str
) -> None:
    a, _, _ = scene
    ref = {field: str(uuid.uuid4())}
    for method, path, body in [
        ("POST", "/api/v1/ipam/spaces", {"name": "s2"}),
        ("PUT", f"/api/v1/ipam/spaces/{a.space.id}", {}),
        ("POST", "/api/v1/ipam/blocks", {"space_id": str(a.space.id), "network": "10.61.0.0/16"}),
        ("PUT", f"/api/v1/ipam/blocks/{a.block.id}", {}),
    ]:
        r = await send(client, db_session, method, path, a.headers, json={**body, **ref})
        assert r.status_code == 403, (method, path, r.text)
        assert "shared across tenants" in r.json()["detail"]


@pytest.mark.parametrize("field", ["customer_id", "site_id"])
async def test_tenant_user_may_not_name_a_shared_object_on_a_subnet(
    client: AsyncClient, db_session: AsyncSession, scene, field: str
) -> None:
    a, _, _ = scene
    ref = {field: str(uuid.uuid4())}
    for method, path, body in [
        ("POST", "/api/v1/ipam/subnets", _new_subnet(a, "10.50.2.0/24")),
        ("PUT", f"/api/v1/ipam/subnets/{a.subnet.id}", {}),
    ]:
        r = await send(client, db_session, method, path, a.headers, json={**body, **ref})
        assert r.status_code == 403, (method, path, r.text)


async def test_tenant_user_may_not_name_an_owner(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _ = scene
    ref = {"owner_user_id": str(b.user.id)}
    for method, path, body in [
        (
            "POST",
            f"/api/v1/ipam/subnets/{a.subnet.id}/addresses",
            {"address": "10.50.1.40", "hostname": "h40"},
        ),
        ("PUT", f"/api/v1/ipam/addresses/{a.address.id}", {}),
    ]:
        r = await send(client, db_session, method, path, a.headers, json={**body, **ref})
        assert r.status_code == 403, (method, path, r.text)


async def test_tenant_user_plan_may_not_name_a_vlan(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, _, _ = scene
    vlan_id = await _vlan(db_session)
    before = await _count(db_session, Subnet)
    tree = {
        "id": "root",
        "network": "10.62.0.0/16",
        "children": [
            {"id": "c", "network": "10.62.1.0/24", "kind": "subnet", "vlan_ref_id": str(vlan_id)}
        ],
    }
    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/plans",
        a.headers,
        json={"name": "p", "space_id": str(a.space.id), "tree": tree},
    )
    assert r.status_code == 201, r.text
    r = await send(
        client, db_session, "POST", f"/api/v1/ipam/plans/{r.json()['id']}/apply", a.headers
    )
    assert r.status_code == 409, r.text
    assert await _count(db_session, Subnet) == before


# ── Aggregation suggestions (#6530) ──────────────────────────────────────────


async def _suggestion(
    client: AsyncClient, db: AsyncSession, side: Side, admin: dict[str, str]
) -> str:
    """Two sibling /24s that pack into a /23; returns the suggestion's key."""
    for network in ("10.50.4.0/24", "10.50.5.0/24"):
        db.add(Subnet(space_id=side.space.id, block_id=side.block.id, network=network, name="n"))
    await db.commit()
    rows = await _suggestions(client, db, side, admin)
    assert len(rows) == 1
    return rows[0]["candidate_key"]


async def _suggestions(
    client: AsyncClient, db: AsyncSession, side: Side, headers: dict[str, str]
) -> list[dict[str, Any]]:
    r = await get(
        client, db, f"/api/v1/ipam/blocks/{side.block.id}/aggregation-suggestions", headers
    )
    assert r.status_code == 200, r.text
    return r.json()


async def _snooze(client, db, headers, verb: str, key: str):
    return await send(
        client,
        db,
        "POST",
        f"/api/v1/ipam/aggregation-snoozes/{verb}",
        headers,
        json={"candidate_key": key},
    )


@pytest.mark.parametrize("verb", ["snooze", "dismiss", "clear"])
async def test_tenant_user_may_not_change_another_tenants_suggestion(
    client: AsyncClient, db_session: AsyncSession, scene, verb: str
) -> None:
    a, b, admin = scene
    key = await _suggestion(client, db_session, b, admin)
    if verb == "clear":
        assert (await _snooze(client, db_session, admin, "dismiss", key)).status_code == 204
    before = await _suggestions(client, db_session, b, admin)
    token = await _pinned(db_session, await make_user(db_session, superadmin=True), a.tenant.id)
    for headers in (a.headers, token):
        for candidate in (key, "0" * 32):
            r = await _snooze(client, db_session, headers, verb, candidate)
            assert r.status_code == 404, r.text
    assert await _suggestions(client, db_session, b, admin) == before


async def test_tenant_user_still_changes_their_own_suggestion(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, _, admin = scene
    key = await _suggestion(client, db_session, a, admin)
    for verb, left in (("dismiss", 0), ("clear", 1), ("snooze", 0)):
        r = await _snooze(client, db_session, a.headers, verb, key)
        assert r.status_code == 204, r.text
        assert len(await _suggestions(client, db_session, a, a.headers)) == left


async def test_user_of_two_tenants_changes_either_suggestion(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, admin = scene
    keys = [await _suggestion(client, db_session, side, admin) for side in (a, b)]
    user = await reload_user(db_session, a.user)
    group_b = await db_session.scalar(select(Group).where(Group.tenant_id == b.tenant.id))
    user.groups = [*user.groups, group_b]
    await db_session.commit()
    for key in keys:
        r = await _snooze(client, db_session, a.headers, "dismiss", key)
        assert r.status_code == 204, r.text


# ── A token with no tenant left (#6536) ──────────────────────────────────────


async def test_token_with_no_tenant_is_not_asked_to_name_one(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _ = scene
    token = await _pinned(db_session, a.user, b.tenant.id)
    for extra in ({}, {"tenant_id": str(a.tenant.id)}, {"tenant_id": str(b.tenant.id)}):
        r = await send(
            client,
            db_session,
            "POST",
            "/api/v1/ipam/spaces",
            token,
            json={"name": "new", **extra},
        )
        assert r.status_code == 403, r.text
        assert "pinned to a tenant its owner does not belong to" in r.json()["detail"]
