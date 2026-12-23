"""#6052 — moving a server that applies no blocklists into a group with lists
is said, before the save and in its answer. A warning, never a refusal."""

from __future__ import annotations

import os
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import Appliance
from app.models.auth import Group, Role, User
from app.models.dns import DNSBlockList, DNSServer, DNSServerGroup, DNSView


async def _user(db: AsyncSession, permissions: list[dict] | None = None) -> tuple[User, dict]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=permissions is None,
    )
    if permissions is not None:
        group = Group(name=f"g-{tag}", description="")
        group.roles = [Role(name=f"r-{tag}", description="", permissions=permissions)]
        group.users = [user]
        db.add(group)
    db.add(user)
    await db.flush()
    await db.refresh(user, ["groups"])
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession, name: str) -> DNSServerGroup:
    group = DNSServerGroup(name=name, description="")
    db.add(group)
    await db.flush()
    return group


async def _server(db: AsyncSession, group: DNSServerGroup, driver: str) -> DNSServer:
    server = DNSServer(
        group_id=group.id,
        name=f"ns-{uuid.uuid4().hex[:6]}",
        driver=driver,
        host="192.0.2.10",
        port=53,
        roles=["authoritative"],
        status="active",
    )
    db.add(server)
    await db.flush()
    return server


async def _blocklist(
    db: AsyncSession,
    name: str,
    *,
    group: DNSServerGroup | None = None,
    view_of: DNSServerGroup | None = None,
    enabled: bool = True,
) -> None:
    bl = DNSBlockList(name=name, enabled=enabled)
    bl.server_groups = [group] if group else []
    views = []
    if view_of is not None:
        view = DNSView(group_id=view_of.id, name=f"v-{uuid.uuid4().hex[:6]}")
        db.add(view)
        views = [view]
    bl.views = views
    db.add(bl)
    await db.flush()


def _coverage(group: DNSServerGroup, driver: str) -> str:
    return f"/api/v1/dns/groups/{group.id}/blocklist-coverage?driver={driver}"


@pytest.mark.asyncio
@pytest.mark.parametrize("on_view", [False, True])
async def test_coverage_names_the_lists_a_powerdns_server_would_not_apply(
    client: AsyncClient, db_session: AsyncSession, on_view: bool
) -> None:
    _, h = await _user(db_session)
    group = await _group(db_session, "lists")
    await _blocklist(db_session, "ads", **({"view_of": group} if on_view else {"group": group}))
    await db_session.commit()

    warned = await client.get(_coverage(group, "powerdns"), headers=h)
    capable = await client.get(_coverage(group, "bind9"), headers=h)

    assert warned.status_code == 200, warned.text
    assert "ads" in warned.json()["warning"] and "powerdns" in warned.json()["warning"]
    assert capable.json() == {"warning": None}


@pytest.mark.asyncio
async def test_coverage_is_silent_without_an_enabled_list(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session)
    group = await _group(db_session, "quiet")
    await _blocklist(db_session, "off", group=group, enabled=False)
    await db_session.commit()

    resp = await client.get(_coverage(group, "powerdns"), headers=h)

    assert resp.json() == {"warning": None}


@pytest.mark.asyncio
async def test_coverage_says_nothing_to_a_user_who_may_not_read_blocklists(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session, [{"action": "read", "resource_type": "dns_group"}])
    group = await _group(db_session, "hidden")
    await _blocklist(db_session, "secret-list", group=group)
    await db_session.commit()

    resp = await client.get(_coverage(group, "powerdns"), headers=h)

    assert resp.status_code == 200, resp.text
    assert resp.json() == {"warning": None}


@pytest.mark.asyncio
async def test_move_answers_with_the_warning_and_is_not_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session)
    source = await _group(db_session, "src")
    target = await _group(db_session, "dst")
    server = await _server(db_session, source, "powerdns")
    await _blocklist(db_session, "ads", group=target)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{source.id}/servers/{server.id}"

    moved = await client.put(url, json={"group_id": str(target.id)}, headers=h)

    assert moved.status_code == 200, moved.text
    assert moved.json()["applies_blocklists"] is False
    (warning,) = moved.json()["move_warnings"]
    assert "ads" in warning
    listed = await client.get(f"/api/v1/dns/groups/{target.id}/servers", headers=h)
    assert [s["applies_blocklists"] for s in listed.json()] == [False]
    renamed = await client.put(
        f"/api/v1/dns/groups/{target.id}/servers/{server.id}", json={"notes": "n"}, headers=h
    )
    assert renamed.json()["move_warnings"] == []


@pytest.mark.asyncio
async def test_copilot_role_assignment_preview_warns(db_session: AsyncSession) -> None:
    from app.services.ai.operations import (
        AssignApplianceRoleArgs,
        _preview_assign_appliance_role,
    )

    user, _ = await _user(db_session)
    group = await _group(db_session, "appliance-lists")
    await _blocklist(db_session, "ads", group=group)
    key = os.urandom(32)
    appliance = Appliance(
        hostname=f"a-{uuid.uuid4().hex[:6]}",
        public_key_der=key,
        public_key_fingerprint=key.hex(),
        state="approved",
        capabilities={"can_run_dns_powerdns": True, "can_run_dns_bind9": True},
    )
    db_session.add(appliance)
    await db_session.commit()

    async def _preview(role: str) -> str:
        result = await _preview_assign_appliance_role(
            db_session,
            user,
            AssignApplianceRoleArgs(
                appliance_id=str(appliance.id), roles=[role], dns_group_id=str(group.id)
            ),
        )
        assert result.ok, result.detail
        return result.preview_text

    assert "does not apply blocklists" in await _preview("dns-powerdns")
    assert "does not apply blocklists" not in await _preview("dns-bind9")
