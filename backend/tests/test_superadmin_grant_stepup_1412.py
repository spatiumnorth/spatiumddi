"""Granting effective superadmin through a group's role needs the step-up (#1412).

#1355 put the operator step-up on the ``is_superadmin`` flag. A user is also
a superadmin through a group holding a ``*`` / ``*`` role, or a live
``*`` / ``*`` time-bound grant, so those paths need it too. The check is on
the effect: only a change that makes someone a superadmin who was not one.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import is_effective_superadmin
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from app.models.time_bound_grant import TimeBoundGrant
from app.services.superadmin_grant import (
    SuperadminModel,
    holds_superadmin,
    load_model,
    permissions_grant_superadmin,
)
from tests.conftest import _TestSessionLocal

_PW = "Admin-pw-1412!"
_STAR = [{"action": "*", "resource_type": "*"}]


@pytest.fixture(autouse=True)
def _budget(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    import app.api.stepup as stepup

    state: dict[str, object] = {"failures": []}

    async def _blocked(_user_id: object) -> bool:
        return False

    async def _claim(user_id: object) -> str | None:
        state["failures"].append(user_id)  # type: ignore[union-attr]
        return "claim"

    async def _settle(user_id: object, _claim_id: str, *, wrong: bool) -> None:
        if not wrong:
            state["failures"].remove(user_id)  # type: ignore[union-attr]

    monkeypatch.setattr(stepup, "stepup_password_blocked", _blocked)
    monkeypatch.setattr(stepup, "claim_stepup_attempt", _claim)
    monkeypatch.setattr(stepup, "settle_stepup_attempt", _settle)
    return state


def _name(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:6]}"


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=_name("a"),
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="admin",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _plain_user(db: AsyncSession, *, active: bool = True) -> User:
    user = User(
        username=_name("u"),
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="plain",
        hashed_password=hash_password("Plain-pw-1412!"),
        auth_source="local",
        is_superadmin=False,
        is_active=active,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user


async def _role(db: AsyncSession, permissions: list[dict[str, str]]) -> Role:
    role = Role(name=_name("r"), description="", is_builtin=False, permissions=permissions)
    db.add(role)
    await db.commit()
    return role


async def _group(db: AsyncSession, *, roles: list[Role], users: list[User]) -> Group:
    group = Group(name=_name("g"), description="", auth_source="local")
    group.roles = roles
    group.users = users
    db.add(group)
    await db.commit()
    return group


async def _member_ids(db: AsyncSession, group_id: uuid.UUID) -> set[uuid.UUID]:
    group = await db.get(Group, group_id)
    assert group is not None
    await db.refresh(group, ["users"])
    return {u.id for u in group.users}


# ── The model ───────────────────────────────────────────────────────────────


def test_only_an_unscoped_star_star_grants_superadmin() -> None:
    assert permissions_grant_superadmin(_STAR)
    assert not permissions_grant_superadmin([{"action": "*", "resource_type": "subnet"}])
    assert not permissions_grant_superadmin(
        [{"action": "*", "resource_type": "*", "resource_id": "abc"}]
    )
    assert not permissions_grant_superadmin(None)


def test_the_model_counts_every_path() -> None:
    u1, u2, u3, u4 = (uuid.uuid4() for _ in range(4))
    g_role, g_grant, g_plain, star, other = (uuid.uuid4() for _ in range(5))
    model = SuperadminModel(flagged={u1})
    model.group_members.update({g_role: {u2}, g_grant: {u3}, g_plain: {u4}})
    model.group_roles.update({g_role: {star}, g_plain: {other}})
    model.role_wildcard.update({star: True, other: False})
    model.granted_groups.add(g_grant)
    assert model.superadmins() == {u1, u2, u3}


# ── Groups ──────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_adding_a_user_to_a_superadmin_group_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    group = await _group(db_session, roles=[await _role(db_session, _STAR)], users=[])
    url = f"/api/v1/groups/{group.id}"

    r = await client.put(url, headers=headers, json={"user_ids": [str(target.id)]})

    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"
    assert await _member_ids(db_session, group.id) == set()
    assert not await holds_superadmin(db_session, target.id)

    r = await client.put(
        url, headers=headers, json={"user_ids": [str(target.id)], "stepup_password": _PW}
    )
    assert r.status_code == 200, r.text
    assert await holds_superadmin(db_session, target.id)
    row = (
        (
            await db_session.execute(
                select(AuditLog)
                .where(AuditLog.resource_type == "group", AuditLog.result == "success")
                .order_by(AuditLog.timestamp.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    assert row.new_value == {"granted_superadmin": 1, "stepup_method": "password"}


@pytest.mark.asyncio
async def test_a_wrong_step_up_changes_nothing(
    client: AsyncClient, db_session: AsyncSession, _budget: dict[str, object]
) -> None:
    admin, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    group = await _group(db_session, roles=[await _role(db_session, _STAR)], users=[])

    r = await client.put(
        f"/api/v1/groups/{group.id}",
        headers=headers,
        json={"name": "renamed", "user_ids": [str(target.id)], "stepup_password": "wrong"},
    )

    assert r.status_code == 403, r.text
    assert _budget["failures"] == [admin.id]
    refreshed = await db_session.get(Group, group.id)
    assert refreshed is not None
    await db_session.refresh(refreshed)
    assert refreshed.name == group.name  # the rename did not ride along
    assert await _member_ids(db_session, group.id) == set()


@pytest.mark.asyncio
async def test_giving_a_star_role_to_a_group_with_members_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    star = await _role(db_session, _STAR)
    group = await _group(db_session, roles=[], users=[target])

    r = await client.put(
        f"/api/v1/groups/{group.id}", headers=headers, json={"role_ids": [str(star.id)]}
    )

    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"


@pytest.mark.asyncio
async def test_creating_a_superadmin_group_with_members_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    star = await _role(db_session, _STAR)
    body = {"name": _name("g"), "role_ids": [str(star.id)], "user_ids": [str(target.id)]}

    r = await client.post("/api/v1/groups", headers=headers, json=body)
    assert r.status_code == 403, r.text
    assert (
        await db_session.execute(select(Group).where(Group.name == body["name"]))
    ).first() is None

    r = await client.post("/api/v1/groups", headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_edits_that_make_nobody_a_superadmin_need_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    star = await _role(db_session, _STAR)
    super_group = await _group(db_session, roles=[star], users=[target])

    # Renaming a superadmin group, and removing a member from it.
    r = await client.put(
        f"/api/v1/groups/{super_group.id}", headers=headers, json={"name": _name("g")}
    )
    assert r.status_code == 200, r.text
    r = await client.put(f"/api/v1/groups/{super_group.id}", headers=headers, json={"user_ids": []})
    assert r.status_code == 200, r.text

    # Adding someone who is already a superadmin through the flag.
    r = await client.put(
        f"/api/v1/groups/{super_group.id}",
        headers=headers,
        json={"user_ids": [str(admin.id)]},
    )
    assert r.status_code == 200, r.text

    # A group without a star role.
    plain_group = await _group(db_session, roles=[], users=[])
    r = await client.put(
        f"/api/v1/groups/{plain_group.id}",
        headers=headers,
        json={"user_ids": [str(target.id)]},
    )
    assert r.status_code == 200, r.text


# ── Roles ───────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_adding_star_star_to_a_held_role_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    role = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])
    await _group(db_session, roles=[role], users=[target])
    url = f"/api/v1/roles/{role.id}"

    r = await client.put(url, headers=headers, json={"permissions": _STAR})
    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"
    assert not await holds_superadmin(db_session, target.id)

    r = await client.put(url, headers=headers, json={"permissions": _STAR, "stepup_password": _PW})
    assert r.status_code == 200, r.text
    assert await holds_superadmin(db_session, target.id)


@pytest.mark.asyncio
async def test_a_star_role_nobody_holds_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    role = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])

    r = await client.put(f"/api/v1/roles/{role.id}", headers=headers, json={"permissions": _STAR})

    assert r.status_code == 200, r.text


# ── Time-bound grants ───────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_star_star_grant_to_a_group_with_members_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    target = await _plain_user(db_session)
    group = await _group(db_session, roles=[], users=[target])
    body = {
        "group_id": str(group.id),
        "action": "*",
        "resource_type": "*",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }

    r = await client.post("/api/v1/groups/time-bound-grants", headers=headers, json=body)
    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"

    r = await client.post(
        "/api/v1/groups/time-bound-grants",
        headers=headers,
        json={**body, "stepup_password": _PW},
    )
    assert r.status_code == 201, r.text
    assert await holds_superadmin(db_session, target.id)


# ── Password reset of a disabled role-only superadmin ───────────────────────


@pytest.mark.asyncio
async def test_resetting_a_disabled_role_only_superadmin_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Disable, reset with no step-up, re-enable: the path the #1412 comment
    found, because ``is_effective_superadmin`` requires an active user."""
    _, headers = await _admin(db_session)
    target = await _plain_user(db_session, active=False)
    await _group(db_session, roles=[await _role(db_session, _STAR)], users=[target])

    r = await client.post(
        f"/api/v1/users/{target.id}/reset-password",
        headers=headers,
        json={"new_password": "Brand-new-pw-1412-Xyz!"},
    )

    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"


# ── The Copilot's grant cannot ask for a step-up, so it refuses ──────────────


@pytest.mark.asyncio
async def test_the_copilot_grant_refuses_one_that_makes_superadmins(
    db_session: AsyncSession,
) -> None:
    from app.services.ai.operations import (
        GrantTemporaryAccessArgs,
        _apply_grant_temporary_access,
        _preview_grant_temporary_access,
    )

    admin, _ = await _admin(db_session)
    target = await _plain_user(db_session)
    group = await _group(db_session, roles=[], users=[target])
    star = GrantTemporaryAccessArgs(group_id=str(group.id), action="*", resource_type="*")

    preview = await _preview_grant_temporary_access(db_session, admin, star)
    assert preview.ok is False
    assert "superadmin" in preview.detail
    with pytest.raises(ValueError, match="superadmin"):
        await _apply_grant_temporary_access(db_session, admin, star)
    assert not await holds_superadmin(db_session, target.id)

    # An ordinary grant still goes through.
    read = GrantTemporaryAccessArgs(group_id=str(group.id), action="read", resource_type="subnet")
    assert (await _preview_grant_temporary_access(db_session, admin, read)).ok is True


# ── Auth-provider group mappings (#1476) ─────────────────────────────────────


async def _provider(db: AsyncSession) -> AuthProvider:
    prov = AuthProvider(
        name=_name("ldap"),
        type="ldap",
        is_enabled=True,
        priority=100,
        config={},
        auto_create_users=True,
        auto_update_users=True,
    )
    db.add(prov)
    await db.commit()
    return prov


async def _mappings(db: AsyncSession, provider_id: uuid.UUID) -> list[AuthGroupMapping]:
    rows = await db.execute(
        select(AuthGroupMapping).where(AuthGroupMapping.provider_id == provider_id)
    )
    return list(rows.scalars())


@pytest.mark.asyncio
async def test_mapping_an_idp_group_into_a_superadmin_group_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Nobody is a superadmin yet, and nobody needs to be: the next sign-in
    from the external group would be one."""
    _, headers = await _admin(db_session)
    prov = await _provider(db_session)
    group = await _group(db_session, roles=[await _role(db_session, _STAR)], users=[])
    url = f"/api/v1/auth-providers/{prov.id}/mappings"
    body = {"external_group": "CN=Admins,DC=example,DC=com", "internal_group_id": str(group.id)}

    r = await client.post(url, headers=headers, json=body)
    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"
    assert await _mappings(db_session, prov.id) == []

    r = await client.post(url, headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 201, r.text
    row = (
        (
            await db_session.execute(
                select(AuditLog)
                .where(
                    AuditLog.resource_type == "auth_group_mapping",
                    AuditLog.result == "success",
                )
                .order_by(AuditLog.timestamp.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    assert row.new_value["grants_superadmin"] is True
    assert row.new_value["stepup_method"] == "password"


@pytest.mark.asyncio
async def test_mapping_into_an_ordinary_group_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    prov = await _provider(db_session)
    viewers = await _group(
        db_session,
        roles=[await _role(db_session, [{"action": "read", "resource_type": "*"}])],
        users=[],
    )
    r = await client.post(
        f"/api/v1/auth-providers/{prov.id}/mappings",
        headers=headers,
        json={"external_group": "CN=Viewers", "internal_group_id": str(viewers.id)},
    )
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_repointing_a_mapping_at_a_superadmin_group_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    prov = await _provider(db_session)
    plain = await _group(db_session, roles=[], users=[])
    star = await _group(db_session, roles=[await _role(db_session, _STAR)], users=[])
    mapping = AuthGroupMapping(
        provider_id=prov.id, external_group="CN=Ops", internal_group_id=plain.id
    )
    db_session.add(mapping)
    await db_session.commit()
    url = f"/api/v1/auth-providers/{prov.id}/mappings/{mapping.id}"

    r = await client.put(url, headers=headers, json={"internal_group_id": str(star.id)})
    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"
    await db_session.refresh(mapping)
    assert mapping.internal_group_id == plain.id

    r = await client.put(
        url, headers=headers, json={"internal_group_id": str(star.id), "stepup_password": _PW}
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_renaming_the_external_group_of_a_superadmin_mapping_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A new external group is a new set of IdP accounts becoming superadmins."""
    _, headers = await _admin(db_session)
    prov = await _provider(db_session)
    star = await _group(db_session, roles=[await _role(db_session, _STAR)], users=[])
    mapping = AuthGroupMapping(
        provider_id=prov.id, external_group="CN=Admins", internal_group_id=star.id
    )
    db_session.add(mapping)
    await db_session.commit()
    url = f"/api/v1/auth-providers/{prov.id}/mappings/{mapping.id}"

    r = await client.put(url, headers=headers, json={"external_group": "CN=Everyone"})
    assert r.status_code == 403, r.text
    await db_session.refresh(mapping)
    assert mapping.external_group == "CN=Admins"


@pytest.mark.asyncio
async def test_a_priority_or_unchanged_edit_of_a_superadmin_mapping_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Every matching mapping applies on sign-in, so the priority changes who
    is a superadmin not at all; nor does resubmitting the same values."""
    _, headers = await _admin(db_session)
    prov = await _provider(db_session)
    star = await _group(db_session, roles=[await _role(db_session, _STAR)], users=[])
    mapping = AuthGroupMapping(
        provider_id=prov.id, external_group="CN=Admins", internal_group_id=star.id
    )
    db_session.add(mapping)
    await db_session.commit()
    url = f"/api/v1/auth-providers/{prov.id}/mappings/{mapping.id}"

    r = await client.put(url, headers=headers, json={"priority": 5})
    assert r.status_code == 200, r.text
    r = await client.put(
        url,
        headers=headers,
        json={"external_group": "CN=Admins", "internal_group_id": str(star.id)},
    )
    assert r.status_code == 200, r.text


# ── A group a directory group is mapped into counts as populated ─────────────


async def _mapped_group(
    db: AsyncSession, *, roles: list[Role], enabled: bool = True
) -> tuple[Group, AuthGroupMapping]:
    """A group with no member yet, that a provider maps external accounts into."""
    prov = await _provider(db)
    prov.is_enabled = enabled
    group = await _group(db, roles=roles, users=[])
    mapping = AuthGroupMapping(
        provider_id=prov.id, external_group=_name("CN"), internal_group_id=group.id
    )
    db.add(mapping)
    await db.commit()
    return group, mapping


async def _success_value(db: AsyncSession, resource_type: str) -> object:
    row = (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.resource_type == resource_type, AuditLog.result == "success")
                .order_by(AuditLog.timestamp.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    return row.new_value


def _asks(r: object) -> None:
    assert r.status_code == 403, r.text  # type: ignore[attr-defined]
    assert r.headers.get("X-Stepup-Required") == "true"  # type: ignore[attr-defined]


def _grant_body(group: Group, **over: str) -> dict[str, str]:
    return {
        "group_id": str(group.id),
        "action": "*",
        "resource_type": "*",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        **over,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_giving_a_mapped_group_a_star_role_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, enabled: bool
) -> None:
    _, headers = await _admin(db_session)
    star = await _role(db_session, _STAR)
    group, _m = await _mapped_group(db_session, roles=[], enabled=enabled)
    url = f"/api/v1/groups/{group.id}"
    body = {"role_ids": [str(star.id)]}

    _asks(await client.put(url, headers=headers, json=body))
    await db_session.refresh(group, ["roles"])
    assert group.roles == []

    r = await client.put(url, headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 200, r.text
    assert await _success_value(db_session, "group") == {
        "granted_superadmin": 0,
        "stepup_method": "password",
    }


@pytest.mark.asyncio
async def test_adding_star_star_to_a_role_a_mapped_group_holds_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    role = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])
    await _mapped_group(db_session, roles=[role])
    url = f"/api/v1/roles/{role.id}"

    _asks(await client.put(url, headers=headers, json={"permissions": _STAR}))
    await db_session.refresh(role)
    assert not permissions_grant_superadmin(role.permissions)

    r = await client.put(url, headers=headers, json={"permissions": _STAR, "stepup_password": _PW})
    assert r.status_code == 200, r.text
    assert await _success_value(db_session, "role") == {
        "granted_superadmin": 0,
        "stepup_method": "password",
    }


@pytest.mark.asyncio
async def test_a_star_star_grant_to_a_mapped_group_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    group, _m = await _mapped_group(db_session, roles=[])
    url = "/api/v1/groups/time-bound-grants"

    _asks(await client.post(url, headers=headers, json=_grant_body(group)))
    r = await client.post(url, headers=headers, json={**_grant_body(group), "stepup_password": _PW})
    assert r.status_code == 201, r.text
    value = await _success_value(db_session, "time_bound_grant")
    assert isinstance(value, dict)
    assert (value["granted_superadmin"], value["stepup_method"]) == (0, "password")


@pytest.mark.asyncio
async def test_the_copilot_grant_refuses_one_to_a_mapped_group(db_session: AsyncSession) -> None:
    from app.services.ai.operations import (
        GrantTemporaryAccessArgs,
        _apply_grant_temporary_access,
        _preview_grant_temporary_access,
    )

    admin, _ = await _admin(db_session)
    group, _m = await _mapped_group(db_session, roles=[])
    star = GrantTemporaryAccessArgs(group_id=str(group.id), action="*", resource_type="*")

    preview = await _preview_grant_temporary_access(db_session, admin, star)
    assert preview.ok is False
    assert "directory maps into the group" in preview.detail
    with pytest.raises(ValueError, match="directory maps into the group"):
        await _apply_grant_temporary_access(db_session, admin, star)


@pytest.mark.asyncio
async def test_a_mapped_group_edit_that_grants_nothing_new_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    star = await _role(db_session, _STAR)
    plain = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])

    # Already full rights: rename, resend the roles, a second star source.
    full, _m = await _mapped_group(db_session, roles=[star])
    r = await client.put(f"/api/v1/groups/{full.id}", headers=headers, json={"name": _name("g")})
    assert r.status_code == 200, r.text
    r = await client.put(
        f"/api/v1/groups/{full.id}",
        headers=headers,
        json={"role_ids": [str(star.id), str(plain.id)]},
    )
    assert r.status_code == 200, r.text
    r = await client.post(
        "/api/v1/groups/time-bound-grants", headers=headers, json=_grant_body(full)
    )
    assert r.status_code == 201, r.text

    # Short of full rights.
    group, _m = await _mapped_group(db_session, roles=[])
    r = await client.put(
        f"/api/v1/groups/{group.id}", headers=headers, json={"role_ids": [str(plain.id)]}
    )
    assert r.status_code == 200, r.text
    r = await client.put(
        f"/api/v1/roles/{plain.id}",
        headers=headers,
        json={"permissions": [{"action": "*", "resource_type": "subnet"}]},
    )
    assert r.status_code == 200, r.text
    r = await client.post(
        "/api/v1/groups/time-bound-grants",
        headers=headers,
        json=_grant_body(group, action="read"),
    )
    assert r.status_code == 201, r.text

    # A role clone is attached to nothing.
    r = await client.post(
        f"/api/v1/roles/{star.id}/clone", headers=headers, json={"name": _name("r")}
    )
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_writing_a_mapping_waits_for_a_change_to_who_is_a_superadmin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Otherwise a mapping and a grant sent together each see the state before
    the other, and neither asks."""
    from app.services.superadmin_grant import lock_superadmin_changes

    _, headers = await _admin(db_session)
    prov = await _provider(db_session)
    group = await _group(db_session, roles=[], users=[])
    body = {"external_group": "CN=Ops", "internal_group_id": str(group.id)}

    async with _TestSessionLocal() as other:
        await lock_superadmin_changes(other)
        task = asyncio.ensure_future(
            client.post(f"/api/v1/auth-providers/{prov.id}/mappings", headers=headers, json=body)
        )
        done, _pending = await asyncio.wait({task}, timeout=1.0)
        assert not done
        await other.rollback()
    r = await task
    assert r.status_code == 201, r.text


# ── A resource_id of "*" is any instance, as the gate reads it ────────────────

_SPELLED = [
    (action, resource_type, resource_id)
    for action in ("*", " *", "* ", "admin", "read", "", "**")
    for resource_type in ("*", " *", "subnet", "")
    for resource_id in (None, "", "*", " ", " *", "abc")
]
_ANY_STAR = [{"action": "*", "resource_type": "*", "resource_id": "*"}]


def _holder(permissions: list[dict[str, object]]) -> User:
    user = User(username="x", is_superadmin=False, is_active=True)
    group = Group(name="g")
    group.roles = [Role(name="r", permissions=permissions)]
    user.groups = [group]
    return user


def test_the_model_reads_a_role_as_the_permission_gate_does() -> None:
    spelled = [
        {"action": a, "resource_type": t, **({} if i is None else {"resource_id": i})}
        for a, t, i in _SPELLED
    ]
    for entry in [*spelled, {"action": None, "resource_type": "*"}, {"resource_type": "*"}]:
        assert permissions_grant_superadmin([entry]) == is_effective_superadmin(
            _holder([entry])
        ), entry
    assert permissions_grant_superadmin(_ANY_STAR)


@pytest.mark.asyncio
async def test_the_model_reads_a_time_bound_grant_as_the_permission_gate_does(
    db_session: AsyncSession,
) -> None:
    rows = []
    for action, resource_type, resource_id in _SPELLED:
        group = await _group(db_session, roles=[], users=[])
        grant = TimeBoundGrant(
            group_id=group.id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            reason="",
        )
        db_session.add(grant)
        rows.append((group.id, grant))
    await db_session.commit()

    model = await load_model(db_session)

    for group_id, grant in rows:
        user = _holder([])
        user._active_time_bound_grants = [grant]
        spelled = (grant.action, grant.resource_type, grant.resource_id)
        assert model.group_grants_superadmin(group_id) == is_effective_superadmin(user), spelled


@pytest.mark.asyncio
async def test_a_starred_id_needs_the_step_up_and_is_stored_without_one(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    member = await _plain_user(db_session)

    # A role that carries it, given to a new group with a member.
    r = await client.post(
        "/api/v1/roles", headers=headers, json={"name": _name("r"), "permissions": _ANY_STAR}
    )
    assert r.status_code == 201, r.text
    assert r.json()["permissions"][0].get("resource_id") is None
    body = {"name": _name("g"), "role_ids": [r.json()["id"]], "user_ids": [str(member.id)]}
    _asks(await client.post("/api/v1/groups", headers=headers, json=body))

    # A role edit on a group with a member.
    role = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])
    group = await _group(db_session, roles=[role], users=[member])
    _asks(
        await client.put(
            f"/api/v1/roles/{role.id}", headers=headers, json={"permissions": _ANY_STAR}
        )
    )

    # A time-bound grant.
    url = "/api/v1/groups/time-bound-grants"
    _asks(await client.post(url, headers=headers, json=_grant_body(group, resource_id="*")))
    r = await client.post(
        url,
        headers=headers,
        json={**_grant_body(group, resource_id="*"), "stepup_password": _PW},
    )
    assert r.status_code == 201, r.text
    assert r.json()["resource_id"] is None


@pytest.mark.asyncio
async def test_a_role_stored_with_a_starred_id_counts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    member = await _plain_user(db_session)
    star = await _role(db_session, _ANY_STAR)
    group = await _group(db_session, roles=[star], users=[])

    _asks(
        await client.put(
            f"/api/v1/groups/{group.id}", headers=headers, json={"user_ids": [str(member.id)]}
        )
    )


@pytest.mark.asyncio
async def test_the_last_holder_of_a_starred_role_cannot_be_removed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Its holder is a superadmin, so taking the role away from the only one
    would leave none."""
    star = await _role(db_session, _ANY_STAR)
    holder = await _plain_user(db_session)
    group = await _group(db_session, roles=[star], users=[holder])
    headers = {"Authorization": f"Bearer {create_access_token(str(holder.id))}"}

    r = await client.put(f"/api/v1/groups/{group.id}", headers=headers, json={"role_ids": []})

    assert r.status_code == 409, r.text


# ── A grant that outlasts the full rights a group has for now ────────────────


async def _temporary_full_rights(db: AsyncSession, group: Group, *, hours: int) -> None:
    db.add(
        TimeBoundGrant(
            group_id=group.id,
            action="*",
            resource_type="*",
            expires_at=datetime.now(UTC) + timedelta(hours=hours),
            reason="",
        )
    )
    await db.commit()


def _until(**delta: int) -> str:
    return (datetime.now(UTC) + timedelta(**delta)).isoformat()


@pytest.mark.asyncio
@pytest.mark.parametrize("populated", ["member", "mapping"])
async def test_a_grant_that_outlasts_temporary_full_rights_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, populated: str
) -> None:
    _, headers = await _admin(db_session)
    if populated == "member":
        group = await _group(db_session, roles=[], users=[await _plain_user(db_session)])
    else:
        group, _m = await _mapped_group(db_session, roles=[])
    await _temporary_full_rights(db_session, group, hours=2)
    url = "/api/v1/groups/time-bound-grants"

    # Ending inside the confirmed time gives nothing new.
    r = await client.post(
        url, headers=headers, json=_grant_body(group, expires_at=_until(minutes=30))
    )
    assert r.status_code == 201, r.text

    body = _grant_body(group, expires_at=_until(days=365))
    _asks(await client.post(url, headers=headers, json=body))
    r = await client.post(url, headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_a_longer_grant_to_a_group_with_a_full_rights_role_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    group = await _group(
        db_session,
        roles=[await _role(db_session, _STAR)],
        users=[await _plain_user(db_session)],
    )
    await _temporary_full_rights(db_session, group, hours=2)

    r = await client.post(
        "/api/v1/groups/time-bound-grants",
        headers=headers,
        json=_grant_body(group, expires_at=_until(days=365)),
    )

    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_the_copilot_grant_refuses_one_that_outlasts_temporary_full_rights(
    db_session: AsyncSession,
) -> None:
    from app.services.ai.operations import (
        GrantTemporaryAccessArgs,
        _apply_grant_temporary_access,
    )

    admin, _ = await _admin(db_session)
    group = await _group(db_session, roles=[], users=[await _plain_user(db_session)])
    await _temporary_full_rights(db_session, group, hours=2)
    longer = GrantTemporaryAccessArgs(
        group_id=str(group.id), action="*", resource_type="*", expires_in_hours=200
    )

    with pytest.raises(ValueError, match="superadmin"):
        await _apply_grant_temporary_access(db_session, admin, longer)


@pytest.mark.asyncio
async def test_a_copilot_preview_holds_no_lock(db_session: AsyncSession) -> None:
    """The chat keeps its transaction open while its other tools run, so a
    preview must not hold up every change to who is a superadmin."""
    from app.services.ai.operations import (
        GrantTemporaryAccessArgs,
        _preview_grant_temporary_access,
    )
    from app.services.superadmin_grant import _LAST_SUPERADMIN_LOCK_KEY

    admin, _ = await _admin(db_session)
    group = await _group(db_session, roles=[], users=[await _plain_user(db_session)])
    star = GrantTemporaryAccessArgs(group_id=str(group.id), action="*", resource_type="*")
    assert (await _preview_grant_temporary_access(db_session, admin, star)).ok is False

    async with _TestSessionLocal() as other:
        free = await other.scalar(
            text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _LAST_SUPERADMIN_LOCK_KEY}
        )
        await other.rollback()
    assert free is True


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["group edit", "role edit"])
async def test_a_role_that_makes_temporary_full_rights_permanent_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    _, headers = await _admin(db_session)
    member = await _plain_user(db_session)
    read = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])
    group = await _group(db_session, roles=[read], users=[member])
    await _temporary_full_rights(db_session, group, hours=1)
    if how == "group edit":
        url = f"/api/v1/groups/{group.id}"
        body: dict[str, object] = {"role_ids": [str((await _role(db_session, _STAR)).id)]}
    else:
        url, body = f"/api/v1/roles/{read.id}", {"permissions": _STAR}

    _asks(await client.put(url, headers=headers, json=body))
    r = await client.put(url, headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_an_edit_of_a_group_with_temporary_full_rights_that_adds_none_is_free(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    member = await _plain_user(db_session)
    group = await _group(db_session, roles=[], users=[member])
    await _temporary_full_rights(db_session, group, hours=1)
    read = await _role(db_session, [{"action": "read", "resource_type": "subnet"}])

    r = await client.put(
        f"/api/v1/groups/{group.id}",
        headers=headers,
        json={"name": _name("g"), "role_ids": [str(read.id)], "user_ids": [str(member.id)]},
    )

    assert r.status_code == 200, r.text
