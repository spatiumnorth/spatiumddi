"""Taking a server group's only server asks first (#7379).

Moving it, disabling it or dropping the appliance's role used to be accepted in
silence, and the group's zones or scopes stopped being served.
"""

from __future__ import annotations

import hashlib
import os
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet

CODE = "group_left_without_server"


async def _superadmin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.com",
        display_name="A",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _discard(db: AsyncSession, *rows: object) -> None:
    """Drop what the refused request wrote: the test client shares this session,
    where the real one closes, and rolls back."""
    await db.rollback()
    for row in rows:
        await db.refresh(row)


def _dns_server(group: DNSServerGroup, **kw: object) -> DNSServer:
    values: dict = {
        "group_id": group.id,
        "name": f"ns-{uuid.uuid4().hex[:6]}",
        "driver": "bind9",
        "host": "127.0.0.1",
        "port": 53,
        "agent_id": uuid.uuid4(),
    }
    return DNSServer(**{**values, **kw})


async def _dns(db: AsyncSession, *, zones: bool = True) -> tuple:
    old = DNSServerGroup(name=f"old-{uuid.uuid4().hex[:6]}", description="")
    new = DNSServerGroup(name=f"new-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([old, new])
    await db.flush()
    server = _dns_server(old)
    db.add(server)
    if zones:
        db.add(
            DNSZone(
                group_id=old.id,
                name="example.test.",
                zone_type="primary",
                kind="forward",
                primary_ns="ns1.example.test.",
                admin_email="admin.example.test.",
            )
        )
    await db.commit()
    return old, new, server


def _kea(group: DHCPServerGroup, **kw: object) -> DHCPServer:
    values: dict = {
        "name": f"kea-{uuid.uuid4().hex[:6]}",
        "driver": "kea",
        "host": "127.0.0.1",
        "port": 67,
        "server_group_id": group.id,
        "agent_id": uuid.uuid4(),
        "agent_approved": True,
    }
    return DHCPServer(**{**values, **kw})


async def _dhcp(db: AsyncSession, *, active: bool = True) -> tuple:
    old = DHCPServerGroup(name=f"old-{uuid.uuid4().hex[:6]}", description="")
    new = DHCPServerGroup(name=f"new-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([old, new, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.9.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.9.1.0/24", name="n")
    db.add(subnet)
    await db.flush()
    server = _kea(old)
    db.add_all([server, DHCPScope(group_id=old.id, subnet_id=subnet.id, is_active=active)])
    await db.commit()
    return old, new, server


async def _put_dns(client: AsyncClient, hdr: dict, group, server, body: dict):  # type: ignore[no-untyped-def]
    return await client.put(
        f"/api/v1/dns/groups/{group.id}/servers/{server.id}", headers=hdr, json=body
    )


@pytest.mark.asyncio
async def test_moving_the_only_dns_server_asks(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, hdr = await _superadmin(db_session)
    old, new, server = await _dns(db_session)
    old_id = old.id

    r = await _put_dns(client, hdr, old, server, {"group_id": str(new.id)})
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == CODE
    assert "1 zone " in r.json()["detail"]["message"]
    await _discard(db_session, old, new, server)
    assert server.group_id == old_id

    r = await _put_dns(
        client, hdr, old, server, {"group_id": str(new.id), "acknowledge_service_loss": True}
    )
    assert r.status_code == 200, r.text
    assert r.json()["group_id"] == str(new.id)


@pytest.mark.asyncio
async def test_disabling_the_only_dns_server_asks(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, hdr = await _superadmin(db_session)
    old, _new, server = await _dns(db_session)

    r = await _put_dns(client, hdr, old, server, {"is_enabled": False})
    assert r.status_code == 409, r.text
    assert "disabled" in r.json()["detail"]["message"]
    await _discard(db_session, old, server)
    assert server.is_enabled

    r = await _put_dns(
        client, hdr, old, server, {"is_enabled": False, "acknowledge_service_loss": True}
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(
    "case",
    ["no_zones", "another_server", "never_registered", "agentless"],
)
@pytest.mark.asyncio
async def test_dns_move_that_loses_nothing_is_not_asked(
    client: AsyncClient, db_session: AsyncSession, case: str
) -> None:
    _, hdr = await _superadmin(db_session)
    old, new, server = await _dns(db_session, zones=case != "no_zones")
    if case == "another_server":
        db_session.add(_dns_server(old))
    elif case == "never_registered":
        server.agent_id = None
    elif case == "agentless":
        server.driver = "windows_dns"
    await db_session.commit()

    r = await _put_dns(client, hdr, old, server, {"group_id": str(new.id)})
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_a_disabled_other_dns_server_does_not_count(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, hdr = await _superadmin(db_session)
    old, new, server = await _dns(db_session)
    db_session.add(_dns_server(old, is_enabled=False))
    await db_session.commit()

    r = await _put_dns(client, hdr, old, server, {"group_id": str(new.id)})
    assert r.status_code == 409, r.text


@pytest.mark.parametrize("target", ["other_group", "none"])
@pytest.mark.asyncio
async def test_taking_the_only_kea_server_out_asks(
    client: AsyncClient, db_session: AsyncSession, target: str
) -> None:
    _, hdr = await _superadmin(db_session)
    old, new, server = await _dhcp(db_session)
    body = {"server_group_id": str(new.id) if target == "other_group" else None}

    r = await client.put(f"/api/v1/dhcp/servers/{server.id}", headers=hdr, json=body)
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == CODE
    assert "1 active scope " in r.json()["detail"]["message"]
    old_id = old.id
    await _discard(db_session, old, new, server)
    assert server.server_group_id == old_id

    r = await client.put(
        f"/api/v1/dhcp/servers/{server.id}",
        headers=hdr,
        json={**body, "acknowledge_service_loss": True},
    )
    assert r.status_code == 200, r.text
    assert r.json()["server_group_id"] == body["server_group_id"]


@pytest.mark.parametrize("case", ["inactive_scope", "another_server"])
@pytest.mark.asyncio
async def test_dhcp_move_that_loses_nothing_is_not_asked(
    client: AsyncClient, db_session: AsyncSession, case: str
) -> None:
    _, hdr = await _superadmin(db_session)
    old, new, server = await _dhcp(db_session, active=case != "inactive_scope")
    if case == "another_server":
        db_session.add(_kea(old))
        await db_session.commit()

    r = await client.put(
        f"/api/v1/dhcp/servers/{server.id}",
        headers=hdr,
        json={"server_group_id": str(new.id)},
    )
    assert r.status_code == 200, r.text


# ── Fleet and Copilot ─────────────────────────────────────────────────


async def _appliance(db: AsyncSession) -> tuple:
    dns_old, dns_new, dns_server = await _dns(db)
    dhcp_old, dhcp_new, dhcp_server = await _dhcp(db)
    der = os.urandom(32)
    appliance = Appliance(
        id=uuid.uuid4(),
        hostname=f"n-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="application",
        assigned_roles=["dns-bind9", "dhcp"],
        capabilities={"can_run_dns_bind9": True, "can_run_dhcp": True},
        assigned_dns_group_id=dns_old.id,
        assigned_dhcp_group_id=dhcp_old.id,
    )
    db.add(appliance)
    await db.flush()
    dns_server.appliance_id = appliance.id
    dhcp_server.appliance_id = appliance.id
    await db.commit()
    return appliance, dns_old, dns_new, dns_server, dhcp_old, dhcp_new, dhcp_server


@pytest.mark.parametrize("change", ["dns_group", "dhcp_group", "dns_role", "dhcp_role"])
@pytest.mark.asyncio
async def test_fleet_change_that_takes_the_only_server_asks(
    client: AsyncClient, db_session: AsyncSession, change: str
) -> None:
    _, hdr = await _superadmin(db_session)
    a, dns_old, dns_new, dns_server, dhcp_old, dhcp_new, dhcp_server = await _appliance(db_session)
    body: dict = {
        "dns_group": {"dns_group_id": str(dns_new.id)},
        "dhcp_group": {"dhcp_group_id": str(dhcp_new.id)},
        "dns_role": {"roles": ["dhcp"]},
        "dhcp_role": {"roles": ["dns-bind9"]},
    }[change]
    url = f"/api/v1/appliance/appliances/{a.id}/roles"

    r = await client.put(url, headers=hdr, json=body)
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == CODE
    dns_old_id, dhcp_old_id = dns_old.id, dhcp_old.id
    await _discard(db_session, a, dns_new, dhcp_new, dns_server, dhcp_server)
    assert a.assigned_roles == ["dns-bind9", "dhcp"]
    assert dns_server.group_id == dns_old_id
    assert dhcp_server.server_group_id == dhcp_old_id

    r = await client.put(url, headers=hdr, json={**body, "acknowledge_service_loss": True})
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_fleet_save_of_the_same_assignment_is_not_asked(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, hdr = await _superadmin(db_session)
    a, dns_old, _, _, dhcp_old, _, _ = await _appliance(db_session)

    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles",
        headers=hdr,
        json={
            "roles": ["dns-bind9", "dhcp"],
            "dns_group_id": str(dns_old.id),
            "dhcp_group_id": str(dhcp_old.id),
        },
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_copilot_assignment_needs_the_acknowledgement(db_session: AsyncSession) -> None:
    from app.services.ai.operations import _OPERATIONS, AssignApplianceRoleArgs

    user, _ = await _superadmin(db_session)
    a, dns_old, dns_new, dns_server, *_ = await _appliance(db_session)
    op = _OPERATIONS["assign_appliance_role"]
    values = {
        "appliance_id": str(a.id),
        "roles": ["dns-bind9", "dhcp"],
        "dns_group_id": str(dns_new.id),
    }

    preview = await op.preview(db_session, user, AssignApplianceRoleArgs.model_validate(values))
    assert not preview.ok
    assert "acknowledge_service_loss" in preview.detail
    dns_old_id = dns_old.id
    with pytest.raises(ValueError, match="left with no server"):
        await op.apply(db_session, user, AssignApplianceRoleArgs.model_validate(values))
    await _discard(db_session, user, dns_server)
    assert dns_server.group_id == dns_old_id
    values["acknowledge_service_loss"] = True
    preview = await op.preview(db_session, user, AssignApplianceRoleArgs.model_validate(values))
    assert preview.ok, preview.detail
    assert "left with no server" in preview.preview_text
