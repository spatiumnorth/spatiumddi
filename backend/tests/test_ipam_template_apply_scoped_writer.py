"""Applying a subnet or block template follows the same rules as editing the row (#26, #2438).

A writer whose grant covers one block or subnet cannot stamp a binding or a DNS
zone that the matching edit would refuse, and a resource-scoped API token cannot
stamp a zone it was not given.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.auth import APIToken, Group, Role, User
from app.models.dhcp import DHCPServerGroup
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPAMTemplate, IPBlock, IPSpace, Subnet


@dataclass
class World:
    space: IPSpace
    block: IPBlock
    subnet: Subnet
    group: DNSServerGroup
    zone: DNSZone
    other_group: DNSServerGroup
    other_zone: DNSZone


async def _world(db: AsyncSession) -> World:
    tag = uuid.uuid4().hex[:6]
    group = DNSServerGroup(name=f"g1-{tag}", description="")
    other_group = DNSServerGroup(name=f"g2-{tag}", description="")
    db.add_all([group, other_group])
    await db.flush()
    zone = DNSZone(group_id=group.id, name=f"own-{tag}.test.", kind="forward")
    other_zone = DNSZone(group_id=other_group.id, name=f"other-{tag}.test.", kind="forward")
    space = IPSpace(name=f"sp-{tag}")
    db.add_all([zone, other_zone, space])
    await db.flush()
    block = IPBlock(
        space_id=space.id,
        network="10.0.0.0/16",
        name="b",
        dns_inherit_settings=False,
        dns_group_ids=[str(group.id)],
        dns_zone_id=str(zone.id),
    )
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.0.5.0/24",
        name="s",
        total_ips=254,
        dns_inherit_settings=False,
        dns_group_ids=[str(group.id)],
        dns_zone_id=str(zone.id),
    )
    db.add(subnet)
    await db.flush()
    return World(space, block, subnet, group, zone, other_group, other_zone)


async def _template(db: AsyncSession, applies_to: str = "subnet", **columns: Any) -> IPAMTemplate:
    template = IPAMTemplate(name=f"tpl-{uuid.uuid4().hex[:8]}", applies_to=applies_to, **columns)
    db.add(template)
    await db.flush()
    return template


async def _user(db: AsyncSession, permissions: list[dict]) -> User:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"tw-{tag}",
        email=f"{tag}@t.io",
        display_name="writer",
        hashed_password=hash_password("password123"),
    )
    role = Role(name=f"role-{tag}", permissions=permissions)
    group = Group(name=f"grp-{tag}")
    group.roles = [role]
    user.groups = [group]
    db.add_all([role, group, user])
    await db.flush()
    return user


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _grant(resource_type: str, resource_id: Any = None, action: str = "admin") -> dict:
    grant = {"action": action, "resource_type": resource_type}
    if resource_id is not None:
        grant["resource_id"] = str(resource_id)
    return grant


async def _apply(
    client: AsyncClient, headers: dict[str, str], template: IPAMTemplate, **body: Any
) -> Any:
    return await client.post(
        f"/api/v1/ipam/templates/{template.id}/apply", json=body, headers=headers
    )


async def _scoped_writer(db: AsyncSession, rtype: str, rid: uuid.UUID) -> dict[str, str]:
    user = await _user(
        db,
        [_grant(rtype, rid, "read"), _grant(rtype, rid, "write"), _grant("manage_ipam_templates")],
    )
    return _bearer(user)


async def test_subnet_scoped_writer_cannot_rebind_dns(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(
        db_session, dns_group_id=w.other_group.id, dns_zone_id=str(w.other_zone.id)
    )
    h = await _scoped_writer(db_session, "subnet", w.subnet.id)
    await db_session.commit()

    r = await _apply(client, h, template, subnet_id=str(w.subnet.id), force=True)

    assert r.status_code == 403, r.text
    assert "dns_group_ids" in r.json()["detail"]
    await db_session.refresh(w.subnet)
    assert w.subnet.dns_zone_id == str(w.zone.id)
    assert w.subnet.dns_group_ids == [str(w.group.id)]
    assert w.subnet.applied_template_id is None


async def test_subnet_scoped_writer_cannot_stamp_a_zone_it_holds_no_grant_on(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(
        db_session, dns_group_id=w.group.id, dns_zone_id=str(w.other_zone.id)
    )
    h = await _scoped_writer(db_session, "subnet", w.subnet.id)
    await db_session.commit()

    r = await _apply(client, h, template, subnet_id=str(w.subnet.id), force=True)

    assert r.status_code == 403, r.text
    assert str(w.other_zone.id) in r.json()["detail"]


async def test_subnet_scoped_writer_cannot_fill_an_empty_binding(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    dhcp = DHCPServerGroup(name=f"dhcp-{uuid.uuid4().hex[:6]}")
    db_session.add(dhcp)
    await db_session.flush()
    template = await _template(db_session, dhcp_group_id=dhcp.id)
    h = await _scoped_writer(db_session, "subnet", w.subnet.id)
    await db_session.commit()

    r = await _apply(client, h, template, subnet_id=str(w.subnet.id))

    assert r.status_code == 403, r.text
    assert "dhcp_server_group_id" in r.json()["detail"]
    await db_session.refresh(w.subnet)
    assert w.subnet.dhcp_server_group_id is None


async def test_subnet_scoped_writer_applies_what_it_could_edit(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(
        db_session,
        tags={"env": "lab"},
        dns_group_id=w.group.id,
        dns_zone_id=str(w.zone.id),
    )
    h = await _scoped_writer(db_session, "subnet", w.subnet.id)
    await db_session.commit()

    r = await _apply(client, h, template, subnet_id=str(w.subnet.id), force=True)

    assert r.status_code == 200, r.text
    assert r.json()["fields_written"] == ["tags"]


async def test_type_level_writer_is_unchanged(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(
        db_session, dns_group_id=w.other_group.id, dns_zone_id=str(w.other_zone.id)
    )
    user = await _user(db_session, [_grant("subnet"), _grant("manage_ipam_templates")])
    h = _bearer(user)
    await db_session.commit()

    r = await _apply(client, h, template, subnet_id=str(w.subnet.id), force=True)

    assert r.status_code == 200, r.text
    await db_session.refresh(w.subnet)
    assert w.subnet.dns_zone_id == str(w.other_zone.id)


@pytest.mark.parametrize(
    "columns",
    [
        {"dns_zone_id": "other"},
        # A forced apply clears the additional zones the template does not name.
        {"dns_additional_zone_ids": None},
    ],
)
async def test_block_scoped_writer_meets_the_block_edit_rules(
    db_session: AsyncSession, client: AsyncClient, columns: dict[str, Any]
) -> None:
    w = await _world(db_session)
    w.block.dns_additional_zone_ids = [str(w.zone.id)]
    if columns.get("dns_zone_id") == "other":
        columns = {"dns_zone_id": str(w.other_zone.id)}
    template = await _template(db_session, "block", dns_group_id=w.group.id, **columns)
    if "dns_zone_id" not in columns:
        template.dns_zone_id = str(w.zone.id)
    h = await _scoped_writer(db_session, "ip_block", w.block.id)
    await db_session.commit()

    r = await _apply(client, h, template, block_id=str(w.block.id), force=True)

    assert r.status_code == 403, r.text
    await db_session.refresh(w.block)
    assert w.block.dns_zone_id == str(w.zone.id)
    assert w.block.dns_additional_zone_ids == [str(w.zone.id)]


async def _zone_token(db: AsyncSession, w: World) -> dict[str, str]:
    """A token with type-level IPAM grants whose DNS zone grant is ``w.zone``."""
    grants = [
        _grant("ip_space"),
        _grant("ip_block"),
        _grant("subnet"),
        _grant("manage_ipam_templates"),
        _grant("dns_zone", w.zone.id, "write"),
    ]
    owner = await _user(db, grants + [_grant("dns_zone")])
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name=f"t-{uuid.uuid4().hex[:6]}",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=grants,
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db.flush()
    return {"Authorization": f"Bearer {raw}"}


async def test_zone_scoped_token_cannot_apply_another_zone(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(db_session, dns_zone_id=str(w.other_zone.id))
    h = await _zone_token(db_session, w)
    await db_session.commit()

    r = await _apply(client, h, template, subnet_id=str(w.subnet.id), force=True)

    assert r.status_code == 403, r.text
    assert str(w.other_zone.id) in r.json()["detail"]


async def test_reapply_all_reports_the_instances_a_token_may_not_stamp(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(db_session, dns_zone_id=str(w.other_zone.id))
    w.subnet.applied_template_id = template.id
    h = await _zone_token(db_session, w)
    await db_session.commit()

    r = await client.post(f"/api/v1/ipam/templates/{template.id}/reapply-all", headers=h)

    assert r.status_code == 200, r.text
    assert r.json()["instances_skipped"] == 1
    assert str(w.other_zone.id) in r.json()["skipped"][0]["reason"]
    await db_session.refresh(w.subnet)
    assert w.subnet.dns_zone_id == str(w.zone.id)


async def test_zone_scoped_token_cannot_create_from_a_template_naming_another_zone(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    w = await _world(db_session)
    template = await _template(db_session, dns_zone_id=str(w.other_zone.id))
    h = await _zone_token(db_session, w)
    await db_session.commit()

    r = await client.post(
        "/api/v1/ipam/subnets",
        json={
            "space_id": str(w.space.id),
            "block_id": str(w.block.id),
            "network": "10.0.9.0/24",
            "name": "new",
            "template_id": str(template.id),
        },
        headers=h,
    )

    assert r.status_code == 403, r.text
    assert str(w.other_zone.id) in r.json()["detail"]
