"""A template save holds the editor's rights on the zones and other resources it
names or changes, by the rules an apply follows. A value left as it was passes."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import scoped_grant_refusal
from app.models.dhcp import DHCPServerGroup
from app.models.ipam import IPAMTemplate
from tests.test_template_zone_scope_instances import (
    _session,
    _template,
    _user,
    _world,
    _zone_token,
)

pytestmark = pytest.mark.asyncio

URL = "/api/v1/ipam/templates"
_AUTHOR = {"action": "admin", "resource_type": "manage_ipam_templates"}


async def _author(db: AsyncSession, *extra: dict) -> dict[str, str]:
    return _session(await _user(db, superadmin=False, perms=[_AUTHOR, *extra]))


def _zone_write(zone_id: uuid.UUID) -> dict:
    return {"action": "write", "resource_type": "dns_zone", "resource_id": str(zone_id)}


def _zone_refusal(zone_id: object) -> str:
    return f"Permission denied: need 'write' on 'dns_zone' {zone_id}"


async def _dhcp_group(db: AsyncSession) -> DHCPServerGroup:
    group = DHCPServerGroup(name=f"d-{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    return group


def _new(applies_to: str = "subnet", **values: object) -> dict:
    return {"name": f"t-{uuid.uuid4().hex[:8]}", "applies_to": applies_to, **values}


@pytest.mark.parametrize("field", ["dns_zone_id", "dns_additional_zone_ids"])
async def test_create_refuses_a_zone_the_editor_may_not_write(
    client: AsyncClient, db_session: AsyncSession, field: str
) -> None:
    w = await _world(db_session)
    h = await _author(db_session, _zone_write(w["z1"].id))
    await db_session.commit()

    def value(zone_id: object) -> object:
        return [str(zone_id)] if field == "dns_additional_zone_ids" else str(zone_id)

    # The same answer whether or not the zone exists.
    for zone_id in (w["z2"].id, uuid.uuid4()):
        r = await client.post(URL, headers=h, json=_new(**{field: value(zone_id)}))
        assert r.status_code == 403, r.text
        assert r.json()["detail"] == _zone_refusal(zone_id)
    r = await client.post(URL, headers=h, json=_new(**{field: value(w["z1"].id)}))
    assert r.status_code == 201, r.text


@pytest.mark.parametrize("applies_to", ["subnet", "block"])
@pytest.mark.parametrize(
    ("field", "shown"),
    [
        ("dns_group_id", "dns_group_ids"),
        ("dhcp_group_id", "dhcp_server_group_id"),
        ("ddns_domain_override", "ddns_domain_override"),
    ],
)
async def test_create_refuses_a_server_group_or_domain_without_type_write(
    client: AsyncClient, db_session: AsyncSession, applies_to: str, field: str, shown: str
) -> None:
    w = await _world(db_session)
    dhcp = await _dhcp_group(db_session)
    rtype = "ip_block" if applies_to == "block" else "subnet"
    h = await _author(db_session)
    writer = await _author(db_session, {"action": "write", "resource_type": rtype})
    await db_session.commit()
    value = {
        "dns_group_id": str(w["g1"].id),
        "dhcp_group_id": str(dhcp.id),
        "ddns_domain_override": "corp.example.com",
    }[field]

    r = await client.post(URL, headers=h, json=_new(applies_to, **{field: value}))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == scoped_grant_refusal(shown, rtype)
    r = await client.post(URL, headers=writer, json=_new(applies_to, **{field: value}))
    assert r.status_code == 201, r.text


async def test_a_block_template_zone_needs_write_on_every_block(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    zone_only = await _author(db_session, _zone_write(w["z1"].id))
    writer = await _author(db_session, {"action": "write", "resource_type": "ip_block"})
    await db_session.commit()
    body = {"dns_zone_id": str(w["z1"].id)}
    r = await client.post(URL, headers=zone_only, json=_new("block", **body))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == scoped_grant_refusal("dns_zone_id", "ip_block")
    r = await client.post(URL, headers=writer, json=_new("block", **body))
    assert r.status_code == 201, r.text


async def test_a_linked_template_cannot_be_repointed_and_reapplied(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(name="linked", applies_to="subnet", dns_zone_id=str(w["z1"].id))
    db_session.add(t)
    await db_session.flush()
    w["subnet"].applied_template_id = t.id
    h = await _author(db_session)
    admin = _session(await _user(db_session, superadmin=True))
    await db_session.commit()

    r = await client.put(f"{URL}/{t.id}", headers=h, json={"dns_zone_id": str(w["z2"].id)})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == _zone_refusal(w["z2"].id)
    r = await client.post(f"{URL}/{t.id}/reapply-all", headers=admin)
    assert r.status_code == 200, r.text
    await db_session.refresh(w["subnet"])
    assert w["subnet"].dns_zone_id == str(w["z1"].id)


@pytest.mark.parametrize("applies_to", ["subnet", "block"])
async def test_values_left_as_they_were_do_not_stop_an_edit(
    client: AsyncClient, db_session: AsyncSession, applies_to: str
) -> None:
    w = await _world(db_session)
    dhcp = await _dhcp_group(db_session)
    t = await _template(
        db_session,
        applies_to,
        w,
        dhcp_group_id=dhcp.id,
        dns_additional_zone_ids=[str(w["z1"].id)],
        # As a row stored before the name was normalised.
        ddns_domain_override="Corp.example.com.",
    )
    h = await _author(db_session)
    await db_session.commit()

    r = await client.put(f"{URL}/{t.id}", headers=h, json={"description": "one"})
    assert r.status_code == 200, r.text
    # A form that sends every field back unchanged.
    same = {
        "description": "two",
        "dns_group_id": str(w["g2"].id),
        "dns_zone_id": str(w["z2"].id),
        "dns_additional_zone_ids": [str(w["z1"].id)],
        "dhcp_group_id": str(dhcp.id),
        "ddns_domain_override": "Corp.example.com.",
    }
    r = await client.put(f"{URL}/{t.id}", headers=h, json=same)
    assert r.status_code == 200, r.text
    assert r.json()["description"] == "two"


@pytest.mark.parametrize(
    ("clear", "shown"),
    [
        ({"clear_dns_group_id": True}, "dns_group_ids"),
        ({"dns_group_id": None}, "dns_group_ids"),
        ({"clear_dhcp_group_id": True}, "dhcp_server_group_id"),
        ({"clear_ddns_domain_override": True}, "ddns_domain_override"),
    ],
)
async def test_clearing_a_server_group_or_domain_is_a_change(
    client: AsyncClient, db_session: AsyncSession, clear: dict, shown: str
) -> None:
    w = await _world(db_session)
    dhcp = await _dhcp_group(db_session)
    t = await _template(
        db_session, "subnet", w, dhcp_group_id=dhcp.id, ddns_domain_override="example.com"
    )
    h = await _author(db_session)
    await db_session.commit()
    r = await client.put(f"{URL}/{t.id}", headers=h, json=clear)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == scoped_grant_refusal(shown, "subnet")


@pytest.mark.parametrize(("applies_to", "expected"), [("subnet", 200), ("block", 403)])
async def test_clearing_a_zone_follows_the_apply_rule(
    client: AsyncClient, db_session: AsyncSession, applies_to: str, expected: int
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(name="c", applies_to=applies_to, dns_zone_id=str(w["z2"].id))
    db_session.add(t)
    h = await _author(db_session)
    await db_session.commit()
    r = await client.put(f"{URL}/{t.id}", headers=h, json={"clear_dns_zone_id": True})
    assert r.status_code == expected, r.text


async def test_a_zone_limited_token_and_a_superadmin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(name="tk", applies_to="subnet", dns_zone_id=str(w["z1"].id))
    db_session.add(t)
    token = await _zone_token(db_session, w["z1"].id)
    admin = _session(await _user(db_session, superadmin=True))
    await db_session.commit()
    body = {"dns_zone_id": str(w["z2"].id)}
    r = await client.put(f"{URL}/{t.id}", headers=token, json=body)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == f"API token is not scoped to DNS zone {w['z2'].id}"
    r = await client.put(f"{URL}/{t.id}", headers=admin, json=body)
    assert r.status_code == 200, r.text
