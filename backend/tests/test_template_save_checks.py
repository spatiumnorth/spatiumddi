"""A template save holds the editor's rights on the zones and other resources it
names or changes, by the rules an apply follows. A value left as it was passes."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.tenant_binding import TENANT_REFUSED_DETAIL
from app.core.permissions import scoped_grant_refusal
from app.core.security import generate_api_token
from app.models.audit import AuditLog
from app.models.auth import APIToken
from app.models.dhcp import DHCPServerGroup
from app.models.ipam import IPAMTemplate
from app.models.tenant import Tenant
from app.models.time_bound_grant import TimeBoundGrant
from tests._tenancy_helpers import bearer, make_user, reset_scope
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


REMOVAL_REFUSAL = (
    "Permission denied: need 'write' on every DNS zone this change removes from the template"
)
MAIN_ZONE_REFUSAL = (
    "Permission denied: need 'write' on the DNS zone this change takes off the template "
    "as its main zone"
)


@pytest.mark.parametrize(
    "change",
    [
        {"clear_dns_zone_id": True},
        {"dns_zone_id": None},
        {"clear_dns_additional_zone_ids": True},
        {"dns_additional_zone_ids": None},
        {"dns_additional_zone_ids": []},
    ],
)
async def test_removing_a_zone_needs_write_on_it(
    client: AsyncClient, db_session: AsyncSession, change: dict
) -> None:
    w = await _world(db_session)
    extra = uuid.uuid4()  # a zone that is gone answers like one that is not
    t = IPAMTemplate(
        name="c",
        applies_to="subnet",
        dns_zone_id=str(w["z2"].id),
        dns_additional_zone_ids=[str(extra)],
    )
    db_session.add(t)
    stranger = await _author(db_session)
    holder = await _author(db_session, _zone_write(w["z2"].id), _zone_write(extra))
    await db_session.commit()

    r = await client.put(f"{URL}/{t.id}", headers=stranger, json=change)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == REMOVAL_REFUSAL
    r = await client.put(f"{URL}/{t.id}", headers=stranger, json={"description": "still editable"})
    assert r.status_code == 200, r.text
    r = await client.put(f"{URL}/{t.id}", headers=holder, json=change)
    assert r.status_code == 200, r.text


async def test_replacing_a_zone_needs_write_on_the_one_removed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(name="r", applies_to="subnet", dns_zone_id=str(w["z1"].id))
    db_session.add(t)
    new_only = await _author(db_session, _zone_write(w["z2"].id))
    both = await _author(db_session, _zone_write(w["z1"].id), _zone_write(w["z2"].id))
    await db_session.commit()
    body = {"dns_zone_id": str(w["z2"].id)}

    r = await client.put(f"{URL}/{t.id}", headers=new_only, json=body)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == REMOVAL_REFUSAL
    # Another spelling of the stored zone is not a change.
    r = await client.put(
        f"{URL}/{t.id}", headers=new_only, json={"dns_zone_id": str(w["z1"].id).upper()}
    )
    assert r.status_code == 200, r.text
    # Moving it from the main column to the additional one stops the subnets
    # publishing into it.
    moved = {"clear_dns_zone_id": True, "dns_additional_zone_ids": [str(w["z1"].id)] * 2}
    r = await client.put(f"{URL}/{t.id}", headers=new_only, json=moved)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == MAIN_ZONE_REFUSAL
    r = await client.put(
        f"{URL}/{t.id}", headers=both, json=body | moved | {"clear_dns_zone_id": False}
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("held", ["z1", "z2"])
async def test_swapping_main_and_additional_zones_needs_write_on_both(
    client: AsyncClient, db_session: AsyncSession, held: str
) -> None:
    w = await _world(db_session)
    z1, z2 = str(w["z1"].id), str(w["z2"].id)
    t = IPAMTemplate(name="s", applies_to="subnet", dns_zone_id=z1, dns_additional_zone_ids=[z2])
    db_session.add(t)
    one = await _author(db_session, _zone_write(w[held].id))
    both = await _author(db_session, _zone_write(w["z1"].id), _zone_write(w["z2"].id))
    writer = await _author(db_session, {"action": "write", "resource_type": "subnet"})
    await db_session.commit()
    swap = {"dns_zone_id": z2, "dns_additional_zone_ids": [z1]}

    r = await client.put(f"{URL}/{t.id}", headers=one, json=swap)
    assert r.status_code == 403, r.text
    assert (z2 in r.json()["detail"]) if held == "z1" else r.json()["detail"] == MAIN_ZONE_REFUSAL
    r = await client.put(f"{URL}/{t.id}", headers=both, json=swap)
    assert r.status_code == 200, r.text
    r = await client.put(
        f"{URL}/{t.id}",
        headers=writer,
        json={"dns_zone_id": z1, "dns_additional_zone_ids": [z2]},
    )
    assert r.status_code == 200, r.text


async def test_type_wide_write_removes_a_zone_without_a_zone_grant(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(name="w", applies_to="subnet", dns_zone_id=str(w["z2"].id))
    db_session.add(t)
    writer = await _author(db_session, {"action": "write", "resource_type": "subnet"})
    # A grant on one subnet is not a grant on every subnet.
    one = await _author(
        db_session,
        {"action": "write", "resource_type": "subnet", "resource_id": str(w["subnet"].id)},
    )
    await db_session.commit()
    body = {"clear_dns_zone_id": True}
    r = await client.put(f"{URL}/{t.id}", headers=one, json=body)
    assert r.status_code == 403, r.text
    r = await client.put(f"{URL}/{t.id}", headers=writer, json=body)
    assert r.status_code == 200, r.text


async def test_a_time_bound_zone_grant_counts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = IPAMTemplate(name="tb", applies_to="subnet", dns_zone_id=str(w["z2"].id))
    db_session.add(t)
    user = await _user(db_session, superadmin=False, perms=[_AUTHOR])
    db_session.add(
        TimeBoundGrant(
            group_id=user.groups[0].id,
            action="write",
            resource_type="dns_zone",
            resource_id=str(w["z2"].id),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await db_session.commit()
    r = await client.put(f"{URL}/{t.id}", headers=_session(user), json={"clear_dns_zone_id": True})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(
    ("field", "value"),
    [("ddns_enabled", True), ("ddns_hostname_policy", "always_generate"), ("ddns_ttl", 60)],
)
async def test_block_template_ddns_settings_need_write_on_every_block(
    client: AsyncClient, db_session: AsyncSession, field: str, value: object
) -> None:
    w = await _world(db_session)
    t = await _template(db_session, "block", w)
    h = await _author(db_session)
    writer = await _author(db_session, {"action": "write", "resource_type": "ip_block"})
    await db_session.commit()
    want = scoped_grant_refusal(field, "ip_block")

    r = await client.post(URL, headers=h, json=_new("block", **{field: value}))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == want
    r = await client.put(f"{URL}/{t.id}", headers=h, json={field: value})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == want
    r = await client.put(f"{URL}/{t.id}", headers=writer, json={field: value})
    assert r.status_code == 200, r.text
    # Sent back as stored, it is not a change.
    r = await client.put(f"{URL}/{t.id}", headers=h, json={field: value, "description": "d"})
    assert r.status_code == 200, r.text


async def test_a_subnet_template_cannot_start_setting_ddns_without_write_on_every_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Applying DDNS settings turns an inheriting subnet's DDNS inheritance
    off, which a grant short of every subnet may not do."""
    w = await _world(db_session)
    t = await _template(db_session, "subnet", w)
    h = await _author(db_session)
    writer = await _author(db_session, {"action": "write", "resource_type": "subnet"})
    await db_session.commit()

    r = await client.post(URL, headers=h, json=_new(ddns_enabled=True))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == scoped_grant_refusal("ddns_enabled", "subnet")
    r = await client.put(f"{URL}/{t.id}", headers=h, json={"ddns_ttl": 60})
    assert r.status_code == 403, r.text
    r = await client.put(f"{URL}/{t.id}", headers=writer, json={"ddns_ttl": 60})
    assert r.status_code == 200, r.text
    # A template that sets DDNS already: the values are ones such an editor
    # can set on a subnet that no longer inherits.
    r = await client.put(f"{URL}/{t.id}", headers=h, json={"ddns_ttl": 120})
    assert r.status_code == 200, r.text


async def test_a_carve_layout_needs_write_on_subnets(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    layout = {"children": [{"prefix": 24, "name_template": "n{n}"}]}
    blocks = {"action": "write", "resource_type": "ip_block"}
    h = await _author(db_session, blocks)
    both = await _author(db_session, blocks, {"action": "write", "resource_type": "subnet"})
    await db_session.commit()
    detail = "Permission denied: need 'write' on 'subnet'"

    r = await client.post(URL, headers=h, json=_new("block", child_layout=layout))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == detail
    r = await client.post(URL, headers=both, json=_new("block", child_layout=layout))
    assert r.status_code == 201, r.text
    url = f"{URL}/{r.json()['id']}"
    r = await client.put(url, headers=h, json={"child_layout": layout, "tags": {"a": "b"}})
    assert r.status_code == 200, r.text
    changed = {"children": [{"prefix": 25, "name_template": "n{n}"}]}
    r = await client.put(url, headers=h, json={"child_layout": changed})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == detail
    # Dropping the layout carves nothing.
    r = await client.put(url, headers=h, json={"clear_child_layout": True})
    assert r.status_code == 200, r.text


async def test_a_refusal_writes_nothing_and_is_audited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = await _template(db_session, "subnet", w)
    h = await _author(db_session)
    await db_session.commit()
    r = await client.put(
        f"{URL}/{t.id}", headers=h, json={"description": "new", "clear_dns_zone_id": True}
    )
    assert r.status_code == 403, r.text
    await db_session.refresh(t)
    assert (t.description, t.dns_zone_id) == ("", str(w["z2"].id))
    rows = (
        (await db_session.execute(select(AuditLog).where(AuditLog.result == "denied")))
        .scalars()
        .all()
    )
    assert len(rows) == 1


async def test_tenant_users_and_resource_bound_tokens_cannot_save_templates(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _world(db_session)
    t = await _template(db_session, "subnet", w)
    tenant = Tenant(name=f"tn-{uuid.uuid4().hex[:8]}")
    db_session.add(tenant)
    await db_session.flush()
    tenant_headers = bearer(await make_user(db_session, tenant=tenant, permissions=[_AUTHOR]))
    # The two kinds of resource grant a token can be issued with.
    owner = await _user(db_session, superadmin=True)
    tokens = []
    for rtype, rid in (("subnet", w["subnet"].id), ("dns_zone", w["z2"].id)):
        raw, _, _ = generate_api_token()
        db_session.add(
            APIToken(
                name=f"tok-{rtype}",
                token_hash=hashlib.sha256(raw.encode()).hexdigest(),
                prefix=raw[:10],
                scope="user",
                user_id=owner.id,
                created_by_user_id=owner.id,
                scopes=[],
                resource_grants=[{"action": "*", "resource_type": rtype, "resource_id": str(rid)}],
            )
        )
        tokens.append({"Authorization": f"Bearer {raw}"})
    await db_session.commit()

    url = f"{URL}/{t.id}"
    requests = (("POST", URL, _new()), ("PUT", url, {"description": "x"}))
    for h, detail in (
        (tenant_headers, TENANT_REFUSED_DETAIL),
        *((token, "can change only what is inside them") for token in tokens),
    ):
        for method, target, body in requests:
            r = await client.request(method, target, headers=h, json=body)
            assert r.status_code == 403, r.text
            assert detail in r.json()["detail"]
            reset_scope(db_session)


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
