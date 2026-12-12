"""The public-facing warning names only the zone / server group the caller can read."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet

_IPAM = [
    {"action": "admin", "resource_type": "subnet"},
    {"action": "admin", "resource_type": "ip_address"},
]


async def _user(db: AsyncSession, perms: list[dict[str, Any]]) -> dict[str, str]:
    return (await _make_user(db, perms))[1]


async def _make_user(db: AsyncSession, perms: list[dict[str, Any]]) -> tuple[User, dict[str, str]]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="T",
        hashed_password=hash_password("x" * 12),
    )
    role = Role(name=f"r-{tag}", permissions=perms)
    group = Group(name=f"g-{tag}")
    group.roles = [role]
    user.groups = [group]
    db.add_all([role, group, user])
    await db.flush()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _seed(db: AsyncSession) -> tuple[Subnet, DNSZone, DNSServerGroup]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.44.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.44.0.0/24", name="s")
    grp = DNSServerGroup(name=f"edge-grp-{uuid.uuid4().hex[:6]}", is_public_facing=True)
    db.add_all([subnet, grp])
    await db.flush()
    zone = DNSZone(group_id=grp.id, name=f"pub{uuid.uuid4().hex[:6]}.example.", zone_type="primary")
    db.add(zone)
    await db.flush()
    await db.commit()
    return subnet, zone, grp


@pytest.mark.asyncio
async def test_writer_without_dns_read_gets_nameless_warning(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, zone, grp = await _seed(db_session)
    # The writer holds no DNS permission: the zone is the subnet's own.
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    await db_session.commit()
    hdr = await _user(db_session, _IPAM)
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.5", "hostname": "h1"},
    )
    assert resp.status_code == 409, resp.text
    warns = [
        w for w in resp.json()["detail"]["warnings"] if w["type"] == "public_facing_private_ip"
    ]
    assert len(warns) == 1
    assert warns[0]["field"] == "extra_zone_ids"
    # Left out, as the foreign-collision redaction leaves out what it hides.
    assert "zone" not in warns[0] and "group" not in warns[0]
    assert grp.name not in resp.text and zone.name not in resp.text
    # The confirmation path still goes through.
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.5", "hostname": "h1", "force": True},
    )
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
async def test_dns_reader_gets_full_names(client: AsyncClient, db_session: AsyncSession) -> None:
    subnet, zone, grp = await _seed(db_session)
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    await db_session.commit()
    hdr = await _user(
        db_session,
        _IPAM
        + [{"action": "read", "resource_type": "dns_zone"}]
        + [{"action": "read", "resource_type": "dns_group"}],
    )
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.6", "hostname": "h2"},
    )
    assert resp.status_code == 409, resp.text
    w = [w for w in resp.json()["detail"]["warnings"] if w["type"] == "public_facing_private_ip"][0]
    assert w["zone"] == zone.name and w["group"] == grp.name
    assert zone.name in w["message"] and grp.name in w["message"]
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.6", "hostname": "h2", "force": True},
    )
    assert resp.status_code == 201, resp.text


def _pf(resp: Any) -> dict[str, Any]:
    assert resp.status_code == 409, resp.text
    found = [
        w for w in resp.json()["detail"]["warnings"] if w.get("type") == "public_facing_private_ip"
    ]
    assert len(found) == 1, resp.text
    return found[0]


async def _bound(db: AsyncSession) -> tuple[Subnet, DNSZone, DNSServerGroup]:
    subnet, zone, grp = await _seed(db)
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    await db.commit()
    return subnet, zone, grp


@pytest.mark.asyncio
async def test_read_on_that_zone_names_the_zone_not_the_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, zone, grp = await _bound(db_session)
    hdr = await _user(
        db_session,
        _IPAM + [{"action": "read", "resource_type": "dns_zone", "resource_id": str(zone.id)}],
    )
    w = _pf(
        await client.post(
            f"/api/v1/ipam/subnets/{subnet.id}/addresses",
            headers=hdr,
            json={"address": "10.44.0.7", "hostname": "h3"},
        )
    )
    assert w["zone"] == zone.name and zone.name in w["message"]
    assert "group" not in w and grp.name not in w["message"]


@pytest.mark.asyncio
async def test_read_on_another_zone_or_group_names_neither(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, zone, grp = await _bound(db_session)
    _, other_zone, other_grp = await _seed(db_session)
    hdr = await _user(
        db_session,
        _IPAM
        + [
            {"action": "read", "resource_type": "dns_zone", "resource_id": str(other_zone.id)},
            {"action": "read", "resource_type": "dns_group", "resource_id": str(other_grp.id)},
        ],
    )
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.8", "hostname": "h4"},
    )
    w = _pf(resp)
    assert "zone" not in w and "group" not in w
    assert zone.name not in resp.text and grp.name not in resp.text


@pytest.mark.asyncio
async def test_update_and_next_ip_word_it_for_the_caller(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, zone, grp = await _bound(db_session)
    hdr = await _user(db_session, _IPAM)
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/next",
        headers=hdr,
        json={"hostname": "nx1"},
    )
    w = _pf(resp)
    assert "zone" not in w and "group" not in w
    assert zone.name not in resp.text and grp.name not in resp.text

    # An address with no forward zone, then bound to the public-facing one.
    made = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=hdr,
        json={"address": "10.44.0.9", "hostname": "up1", "dns_zone_id": ""},
    )
    assert made.status_code == 201, made.text
    resp = await client.put(
        f"/api/v1/ipam/addresses/{made.json()['id']}",
        headers=hdr,
        json={"extra_zone_ids": [str(zone.id)]},
    )
    w = _pf(resp)
    assert "zone" not in w and "group" not in w
    assert zone.name not in resp.text and grp.name not in resp.text


@pytest.mark.asyncio
async def test_token_bound_elsewhere_narrows_the_names(db_session: AsyncSession) -> None:
    """A resource-scoped API token (#374) names only what the token reaches."""
    from app.api.v1.ipam.router import _check_public_facing_warnings

    _, zone, grp = await _seed(db_session)
    user, _ = await _make_user(
        db_session,
        _IPAM
        + [
            {"action": "read", "resource_type": "dns_zone"},
            {"action": "read", "resource_type": "dns_group"},
        ],
    )
    await db_session.commit()
    await db_session.refresh(user, ["groups"])
    args = {"address": "10.44.0.10", "forward_zone_id": zone.id, "extra_zone_ids": None}

    full = await _check_public_facing_warnings(db_session, **args, user=user)
    assert full[0]["zone"] == zone.name and full[0]["group"] == grp.name

    user._api_token_resource_grants = [  # type: ignore[attr-defined]
        {"action": "read", "resource_type": "dns_zone", "resource_id": str(uuid.uuid4())},
        {"action": "read", "resource_type": "dns_group", "resource_id": str(uuid.uuid4())},
    ]
    narrowed = await _check_public_facing_warnings(db_session, **args, user=user)
    assert "zone" not in narrowed[0] and "group" not in narrowed[0]
    assert zone.name not in narrowed[0]["message"] and grp.name not in narrowed[0]["message"]


@pytest.mark.asyncio
async def test_internal_caller_gets_both_names(db_session: AsyncSession) -> None:
    """``user=None`` is the request portal, which words the refusal itself."""
    from app.api.v1.ipam.router import _check_public_facing_warnings

    _, zone, grp = await _seed(db_session)
    got = await _check_public_facing_warnings(
        db_session, address="10.44.0.11", forward_zone_id=zone.id, extra_zone_ids=None
    )
    assert got[0]["zone"] == zone.name and got[0]["group"] == grp.name
