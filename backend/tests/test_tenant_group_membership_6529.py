"""Who may end a tenant user's confinement.

Membership of a tenant-bound group confines a user, so taking it away widens
what they reach: a superadmin's act, not a group editor's or a sign-in's.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.auth.user_sync import ExternalAuthResult, sync_external_user
from app.models.auth import Group, User
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from app.models.tenant import Tenant
from app.services.tenancy import tenant_scope_for
from tests._tenancy_helpers import bearer, make_user, reset_scope, send

GROUP_ADMIN = [{"action": "admin", "resource_type": "group"}]


@pytest.fixture
async def scene(db_session: AsyncSession) -> tuple[Group, User, dict[str, str], dict[str, str]]:
    """A tenant-bound group with one member; a group editor and a superadmin."""
    tenant = Tenant(name="Acme")
    db_session.add(tenant)
    await db_session.flush()
    member = await make_user(db_session, superadmin=True)
    member.is_superadmin = False
    group = Group(name="bound", tenant_id=tenant.id, users=[member], roles=[])
    db_session.add(group)
    editor = await make_user(db_session, permissions=GROUP_ADMIN)
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    reset_scope(db_session)
    return group, member, bearer(editor), bearer(admin)


async def _members(db: AsyncSession, group_id: uuid.UUID) -> set[uuid.UUID] | None:
    reset_scope(db)
    group = await db.scalar(
        select(Group).where(Group.id == group_id).options(selectinload(Group.users))
    )
    return None if group is None else {u.id for u in group.users}


async def test_group_editor_may_not_remove_a_member_or_delete(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    group, member, editor, _ = scene
    url = f"/api/v1/groups/{group.id}"
    other = (await make_user(db_session, superadmin=True)).id
    await db_session.commit()
    for body in ({"user_ids": []}, {"user_ids": [str(other)]}):
        r = await send(client, db_session, "PUT", url, editor, json=body)
        assert r.status_code == 403, r.text
    r = await send(client, db_session, "DELETE", url, editor)
    assert r.status_code == 403, r.text
    assert await _members(db_session, group.id) == {member.id}


async def test_group_editor_still_adds_and_resends(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    group, member, editor, _ = scene
    url = f"/api/v1/groups/{group.id}"
    other = (await make_user(db_session, superadmin=True)).id
    await db_session.commit()
    for body in (
        {"user_ids": [str(member.id)], "description": "d"},
        {"user_ids": [str(member.id), str(other)]},
    ):
        r = await send(client, db_session, "PUT", url, editor, json=body)
        assert r.status_code == 200, r.text


async def test_superadmin_removes_and_deletes(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    group, _, _, admin = scene
    url = f"/api/v1/groups/{group.id}"
    r = await send(client, db_session, "PUT", url, admin, json={"user_ids": []})
    assert r.status_code == 200, r.text
    r = await send(client, db_session, "DELETE", url, admin)
    assert r.status_code == 204, r.text


async def test_group_editor_still_manages_an_unbound_group(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    _, member, editor, _ = scene
    group = Group(name="plain", users=[await db_session.get(User, member.id)], roles=[])
    db_session.add(group)
    await db_session.commit()
    url = f"/api/v1/groups/{group.id}"
    r = await send(client, db_session, "PUT", url, editor, json={"user_ids": []})
    assert r.status_code == 200, r.text
    r = await send(client, db_session, "DELETE", url, editor)
    assert r.status_code == 204, r.text


# ── Sign-in sync ─────────────────────────────────────────────────────────────


async def test_sign_in_keeps_hand_added_tenant_groups(db_session: AsyncSession) -> None:
    tenants = [Tenant(name=n) for n in ("Acme", "Beta")]
    db_session.add_all(tenants)
    await db_session.flush()
    staff = Group(name="staff")
    by_hand = Group(name="by-hand", tenant_id=tenants[0].id)
    by_mapping = Group(name="by-mapping", tenant_id=tenants[1].id)
    plain_by_hand = Group(name="plain-by-hand")
    provider = AuthProvider(
        name="p", type="ldap", is_enabled=True, config={}, auto_create_users=True
    )
    db_session.add_all([staff, by_hand, by_mapping, plain_by_hand, provider])
    await db_session.flush()
    db_session.add_all(
        AuthGroupMapping(provider_id=provider.id, external_group=ext, internal_group_id=g.id)
        for ext, g in (("staff", staff), ("beta", by_mapping))
    )
    await db_session.flush()

    def _subject(*groups: str) -> ExternalAuthResult:
        return ExternalAuthResult(external_id="uid=j", username="j", groups=list(groups))

    user = await sync_external_user(db_session, provider, _subject("staff", "beta"))
    await db_session.commit()
    assert {g.name for g in user.groups} == {"staff", "by-mapping"}
    user.groups = [*user.groups, by_hand, plain_by_hand]
    await db_session.commit()

    # The directory drops "beta": the mapped tenant group goes with it. The
    # hand-added tenant group stays; the hand-added ordinary group does not.
    for _ in range(2):
        user = await sync_external_user(db_session, provider, _subject("staff"))
        await db_session.commit()
        assert {g.name for g in user.groups} == {"staff", "by-hand"}
        assert tenant_scope_for(user) == frozenset({tenants[0].id})
