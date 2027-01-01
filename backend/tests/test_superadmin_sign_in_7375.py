"""No change may leave no superadmin who can sign in (#7375).

The last-superadmin checks counted any active account holding the right,
whether or not it could still sign in: turning off or deleting the provider it
signs in through, or removing the group mapping that gives it the right, was
accepted.
"""

from __future__ import annotations

import importlib
import uuid

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from app.services.factory_reset.runner import (
    FactoryResetBlockedError,
    apply_factory_reset,
    preview_factory_reset,
)

_STAR = [{"action": "*", "resource_type": "*"}]
_CANNOT_SIGN_IN = "no superadmin who can sign in"


@pytest.fixture(autouse=True)
def _stepup(monkeypatch: pytest.MonkeyPatch) -> None:
    """The step-up is not what is under test here."""

    async def _passes(*_args: object, **_kwargs: object) -> str:
        return "password"

    for module in ("app.api.v1.auth_providers.router", "app.api.v1.users.router"):
        monkeypatch.setattr(importlib.import_module(module), "require_operator_stepup", _passes)


def _name(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:6]}"


async def _group(db: AsyncSession, *, superadmin: bool) -> Group:
    group = Group(name=_name("g"), description="")
    group.users = []
    group.roles = [Role(name=_name("r"), permissions=_STAR)] if superadmin else []
    db.add(group)
    await db.commit()
    return group


async def _provider(
    db: AsyncSession, group: Group | None, *, enabled: bool = True
) -> tuple[AuthProvider, AuthGroupMapping | None]:
    provider = AuthProvider(
        name=_name("p"),
        type="ldap",
        is_enabled=enabled,
        config={"host": "ldap.example.test"},
    )
    db.add(provider)
    await db.flush()
    mapping = None
    if group is not None:
        mapping = AuthGroupMapping(
            provider_id=provider.id, external_group="cn=admins", internal_group_id=group.id
        )
        db.add(mapping)
    await db.commit()
    return provider, mapping


async def _user(
    db: AsyncSession,
    *,
    provider: AuthProvider | None = None,
    group: Group | None = None,
    flagged: bool = False,
) -> User:
    user = User(
        username=_name("u"),
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="u",
        hashed_password=None if provider else hash_password("Sign-in-pw-7375!"),
        auth_source=provider.type if provider else "local",
        auth_provider_id=provider.id if provider else None,
        is_superadmin=flagged,
    )
    user.groups = [group] if group else []
    db.add(user)
    await db.commit()
    return user


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _directory_only(
    db: AsyncSession,
) -> tuple[User, AuthProvider, AuthGroupMapping, Group]:
    """One superadmin, who signs in through a directory."""
    group = await _group(db, superadmin=True)
    provider, mapping = await _provider(db, group)
    assert mapping is not None
    actor = await _user(db, provider=provider, group=group)
    return actor, provider, mapping, group


def _refused(response: Response) -> None:
    assert response.status_code == 409, response.text
    assert _CANNOT_SIGN_IN in response.json()["detail"]


def _base(provider: AuthProvider) -> str:
    return f"/api/v1/auth-providers/{provider.id}"


async def test_the_only_way_in_cannot_be_turned_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    actor, provider, _, _ = await _directory_only(db_session)

    _refused(await client.put(_base(provider), json={"is_enabled": False}, headers=_auth(actor)))

    await db_session.refresh(provider)
    assert provider.is_enabled
    denied = await db_session.scalars(select(AuditLog).where(AuditLog.result == "denied"))
    assert [row.resource_type for row in denied] == ["auth_provider"]


async def test_a_local_superadmin_leaves_the_provider_free_to_turn_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    actor, provider, _, _ = await _directory_only(db_session)
    await _user(db_session, flagged=True)

    response = await client.put(_base(provider), json={"is_enabled": False}, headers=_auth(actor))

    assert response.status_code == 200, response.text


async def test_the_only_way_in_cannot_be_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, provider, _, group = await _directory_only(db_session)
    # A session left over from a provider that maps nothing any more.
    other, _ = await _provider(db_session, None)
    actor = await _user(db_session, provider=other, group=group)

    _refused(await client.delete(_base(provider), headers=_auth(actor)))


@pytest.mark.parametrize("action", ["delete", "repoint"])
async def test_the_mapping_that_gives_superadmin_stays(
    client: AsyncClient, db_session: AsyncSession, action: str
) -> None:
    actor, provider, mapping, _ = await _directory_only(db_session)
    url = f"{_base(provider)}/mappings/{mapping.id}"

    if action == "delete":
        response = await client.delete(url, headers=_auth(actor))
    else:
        plain = await _group(db_session, superadmin=False)
        response = await client.put(
            url, json={"internal_group_id": str(plain.id)}, headers=_auth(actor)
        )

    _refused(response)


@pytest.mark.parametrize("other_mapping", [False, True], ids=["only-mapping", "another-mapping"])
async def test_deleting_the_only_mapped_group_is_refused(
    client: AsyncClient, db_session: AsyncSession, other_mapping: bool
) -> None:
    """The provider's mappings to a group go with the group, and an account
    with no mapped group cannot sign in, its own superadmin flag or not."""
    group = await _group(db_session, superadmin=False)
    provider, _ = await _provider(db_session, group)
    if other_mapping:
        spare = await _group(db_session, superadmin=False)
        db_session.add(
            AuthGroupMapping(
                provider_id=provider.id, external_group="cn=all", internal_group_id=spare.id
            )
        )
        await db_session.commit()
    actor = await _user(db_session, provider=provider, group=group, flagged=True)

    response = await client.delete(f"/api/v1/groups/{group.id}", headers=_auth(actor))

    if other_mapping:
        assert response.status_code == 204, response.text
    else:
        _refused(response)


async def test_an_uncertain_edit_asks_first(client: AsyncClient, db_session: AsyncSession) -> None:
    actor, provider, mapping, _ = await _directory_only(db_session)
    headers = _auth(actor)
    edits = [
        (_base(provider), {"config": {"host": "ldap2.example.test"}}),
        (f"{_base(provider)}/mappings/{mapping.id}", {"external_group": "cn=adnins"}),
    ]

    for url, body in edits:
        response = await client.put(url, json=body, headers=headers)
        assert response.status_code == 409, response.text
        assert response.json()["detail"]["code"] == "sign_in_risk"

        response = await client.put(
            url, json={**body, "acknowledge_sign_in_risk": True}, headers=headers
        )
        assert response.status_code == 200, response.text


async def test_an_edit_that_cannot_break_sign_in_asks_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    actor, provider, _, _ = await _directory_only(db_session)

    response = await client.put(
        _base(provider),
        json={"priority": 5, "config": {"host": "ldap.example.test", "timeout": 9}},
        headers=_auth(actor),
    )

    assert response.status_code == 200, response.text


@pytest.mark.parametrize(
    "body", [None, {"is_active": False}, {"is_superadmin": False}], ids=["del", "off", "demote"]
)
async def test_the_last_account_that_can_sign_in_stays(
    client: AsyncClient, db_session: AsyncSession, body: dict[str, bool] | None
) -> None:
    group = await _group(db_session, superadmin=True)
    off, _ = await _provider(db_session, group, enabled=False)
    actor = await _user(db_session, provider=off, group=group)
    target = await _user(db_session, flagged=True)
    url = f"/api/v1/users/{target.id}"

    if body is None:
        response = await client.delete(url, headers=_auth(actor))
    else:
        response = await client.put(url, json=body, headers=_auth(actor))

    _refused(response)


@pytest.mark.parametrize("path", ["group-delete", "group-members", "role-delete", "role-edit"])
async def test_group_and_role_changes_ask_the_same_question(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    group = await _group(db_session, superadmin=True)
    await _user(db_session, group=group)
    other = await _group(db_session, superadmin=True)
    off, _ = await _provider(db_session, other, enabled=False)
    actor = await _user(db_session, provider=off, group=other)
    role_id = group.roles[0].id
    headers = _auth(actor)

    if path == "group-delete":
        response = await client.delete(f"/api/v1/groups/{group.id}", headers=headers)
    elif path == "group-members":
        response = await client.put(
            f"/api/v1/groups/{group.id}", json={"user_ids": []}, headers=headers
        )
    elif path == "role-delete":
        response = await client.delete(f"/api/v1/roles/{role_id}", headers=headers)
    else:
        response = await client.put(
            f"/api/v1/roles/{role_id}", json={"permissions": []}, headers=headers
        )

    _refused(response)


async def test_an_account_cannot_be_moved_to_a_provider_that_is_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    actor, _, _, group = await _directory_only(db_session)
    off, _ = await _provider(db_session, group, enabled=False)

    response = await client.post(
        f"/api/v1/users/{actor.id}/link-provider",
        json={"auth_provider_id": str(off.id)},
        headers=_auth(actor),
    )

    _refused(response)


async def test_an_install_already_locked_out_can_still_be_changed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group = await _group(db_session, superadmin=True)
    off, _ = await _provider(db_session, group, enabled=False)
    actor = await _user(db_session, provider=off, group=group)
    provider, mapping = await _provider(db_session, await _group(db_session, superadmin=False))
    assert mapping is not None

    response = await client.put(_base(provider), json={"is_enabled": False}, headers=_auth(actor))
    assert response.status_code == 200, response.text
    response = await client.delete(f"{_base(provider)}/mappings/{mapping.id}", headers=_auth(actor))
    assert response.status_code == 204, response.text


async def test_factory_reset_of_auth_keeps_a_way_in(db_session: AsyncSession) -> None:
    actor, _, _, _ = await _directory_only(db_session)

    previews = await preview_factory_reset(
        db_session, section_keys=["auth_rbac"], calling_user_id=actor.id
    )
    assert any(_CANNOT_SIGN_IN in note for note in previews[0].notes)
    with pytest.raises(FactoryResetBlockedError, match=_CANNOT_SIGN_IN):
        await apply_factory_reset(
            db_session,
            section_keys=["auth_rbac"],
            calling_user_id=actor.id,
            calling_user_display="u",
            calling_user_source="local",
            db_url="unused",
        )
