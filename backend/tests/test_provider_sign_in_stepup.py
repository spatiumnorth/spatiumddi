"""Changes that decide who becomes a superadmin need the step-up: editing a
provider that reaches superadmin, and linking a superadmin account to one.
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.auth_provider import PROVIDER_TYPES, AuthGroupMapping, AuthProvider
from tests.test_superadmin_grant_stepup_1412 import (  # noqa: F401 — _budget is a fixture
    _PW,
    _STAR,
    _admin,
    _budget,
    _group,
    _name,
    _plain_user,
    _role,
)

_CONFIG = {"server": "10.0.0.1", "port": 1812, "timeout": 3, "retries": 1}
_SECRET = {"secret": "the-shared-secret"}


async def _radius(
    db: AsyncSession, *, enabled: bool = True, auto_create: bool = True
) -> AuthProvider:
    prov = AuthProvider(
        name=_name("radius"),
        type="radius",
        is_enabled=enabled,
        priority=100,
        config=dict(_CONFIG),
        secrets_encrypted=encrypt_dict(_SECRET),
        auto_create_users=auto_create,
        auto_update_users=True,
    )
    db.add(prov)
    await db.commit()
    return prov


async def _map(db: AsyncSession, prov: AuthProvider, *, superadmin: bool) -> None:
    permissions = _STAR if superadmin else [{"action": "read", "resource_type": "subnet"}]
    group = await _group(db, roles=[await _role(db, permissions)], users=[])
    db.add(
        AuthGroupMapping(
            provider_id=prov.id, external_group=_name("CN"), internal_group_id=group.id
        )
    )
    await db.commit()


async def _external(db: AsyncSession, prov: AuthProvider, *, superadmin: bool) -> User:
    user = await _plain_user(db)
    user.auth_source = prov.type
    user.auth_provider_id = prov.id
    user.external_id = _name("ext")
    user.hashed_password = None
    user.is_superadmin = superadmin
    await db.commit()
    return user


# ── Editing a provider ──────────────────────────────────────────────────────


_ASKS = {
    "server": {"config": {**_CONFIG, "server": "10.9.9.9"}, "secrets": _SECRET},
    "port": {"config": {**_CONFIG, "port": 11812}, "secrets": _SECRET},
    "backup": {"config": {**_CONFIG, "backup_servers": "10.9.9.9"}, "secrets": _SECRET},
    "groups attribute": {"config": {**_CONFIG, "attr_groups": "Class"}},
    "unknown key": {"config": {**_CONFIG, "something_new": "x"}},
    "secret only": {"secrets": {"secret": "another"}},
    "secret cleared": {"secrets": {}},
}

_FREE = {
    "name": {"name": "renamed-provider"},
    "priority": {"priority": 5},
    "timeout and retries": {"config": {**_CONFIG, "timeout": 9, "retries": 4}},
    "defaults spelled out": {
        "config": {
            **_CONFIG,
            "backup_servers": "",
            "nas_identifier": "spatiumddi",
            "attr_groups": "Filter-Id",
            "dictionary_path": "",
        }
    },
    "same secret": {"secrets": _SECRET},
    "turned off": {"is_enabled": False},
    "no new accounts": {"auto_create_users": False},
    "profile refresh": {"auto_update_users": False},
    "type is not editable": {"type": "ldap"},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("reach", ["mapping", "linked account"])
@pytest.mark.parametrize("edit", _ASKS)
async def test_an_edit_of_who_signs_in_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, edit: str, reach: str
) -> None:
    _, headers = await _admin(db_session)
    prov = await _radius(db_session)
    if reach == "mapping":
        await _map(db_session, prov, superadmin=True)
    else:
        await _external(db_session, prov, superadmin=True)
    url = f"/api/v1/auth-providers/{prov.id}"
    before = (dict(prov.config), prov.secrets_encrypted)

    r = await client.put(url, headers=headers, json=_ASKS[edit])
    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"
    await db_session.refresh(prov)
    assert (prov.config, prov.secrets_encrypted) == before

    r = await client.put(url, headers=headers, json={**_ASKS[edit], "stepup_password": _PW})
    assert r.status_code == 200, r.text
    row = await db_session.scalar(
        select(AuditLog).where(
            AuditLog.resource_type == "auth_provider",
            AuditLog.action == "update",
            AuditLog.result == "success",
        )
    )
    assert row is not None
    assert row.new_value["stepup_method"] == "password"
    assert _PW not in str(row.new_value)


@pytest.mark.asyncio
@pytest.mark.parametrize("edit", [{"is_enabled": True}, {"auto_create_users": True}])
async def test_opening_a_provider_up_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, edit: dict[str, bool]
) -> None:
    _, headers = await _admin(db_session)
    prov = await _radius(db_session, enabled=False, auto_create=False)
    await _map(db_session, prov, superadmin=True)

    r = await client.put(f"/api/v1/auth-providers/{prov.id}", headers=headers, json=edit)

    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"


@pytest.mark.asyncio
@pytest.mark.parametrize("edit", _FREE)
async def test_an_edit_that_leaves_who_signs_in_alone_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession, edit: str
) -> None:
    _, headers = await _admin(db_session)
    prov = await _radius(db_session)
    await _map(db_session, prov, superadmin=True)

    r = await client.put(f"/api/v1/auth-providers/{prov.id}", headers=headers, json=_FREE[edit])

    assert r.status_code == 200, r.text
    assert r.json()["type"] == "radius"


@pytest.mark.asyncio
async def test_a_provider_that_reaches_no_superadmin_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    prov = await _radius(db_session)
    await _map(db_session, prov, superadmin=False)
    await _external(db_session, prov, superadmin=False)

    r = await client.put(f"/api/v1/auth-providers/{prov.id}", headers=headers, json=_ASKS["server"])

    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_a_connection_test_stores_nothing(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The package exports its APIRouter as ``router``, so import the module by name.
    providers = importlib.import_module("app.api.v1.auth_providers.router")

    async def _probe(*_args: object) -> dict[str, object]:
        return {"ok": True, "message": "ok", "details": {}}

    monkeypatch.setattr(providers, "_run_probe", _probe)
    _, headers = await _admin(db_session)
    prov = await _radius(db_session)
    before = await db_session.scalar(select(func.count()).select_from(AuthProvider))

    r = await client.post(
        "/api/v1/auth-providers/test",
        headers=headers,
        json={"type": "radius", "config": {"server": "10.9.9.9"}, "secrets": {"secret": "x"}},
    )
    assert r.status_code == 200, r.text
    r = await client.post(
        f"/api/v1/auth-providers/{prov.id}/test",
        headers=headers,
        json={"config": {"server": "10.9.9.9"}},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(prov)
    assert prov.config == _CONFIG
    assert await db_session.scalar(select(func.count()).select_from(AuthProvider)) == before


# ── Linking an account ──────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["flag", "group"])
async def test_linking_a_superadmin_account_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    _, headers = await _admin(db_session)
    old, new = await _radius(db_session), await _radius(db_session)
    target = await _external(db_session, old, superadmin=how == "flag")
    if how == "group":
        await _group(db_session, roles=[await _role(db_session, _STAR)], users=[target])
    url = f"/api/v1/users/{target.id}/link-provider"
    body = {"auth_provider_id": str(new.id)}

    r = await client.post(url, headers=headers, json=body)
    assert r.status_code == 403, r.text
    assert r.headers.get("X-Stepup-Required") == "true"
    await db_session.refresh(target)
    assert target.auth_provider_id == old.id
    assert target.external_id is not None

    r = await client.post(url, headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 200, r.text
    row = await db_session.scalar(
        select(AuditLog).where(
            AuditLog.action == "user.provider_linked", AuditLog.result == "success"
        )
    )
    assert row is not None
    assert row.new_value["stepup_method"] == "password"


@pytest.mark.asyncio
async def test_linking_an_ordinary_account_needs_no_step_up(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    old, new = await _radius(db_session), await _radius(db_session)
    target = await _external(db_session, old, superadmin=False)

    r = await client.post(
        f"/api/v1/users/{target.id}/link-provider",
        headers=headers,
        json={"auth_provider_id": str(new.id)},
    )

    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_an_administrator_with_no_password_and_no_totp_is_told_to_enrol(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    from app.core.security import create_access_token

    prov = await _radius(db_session)
    admin = await _external(db_session, prov, superadmin=True)
    headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}

    r = await client.put(
        f"/api/v1/auth-providers/{prov.id}",
        headers=headers,
        json={**_ASKS["server"], "stepup_password": "anything"},
    )

    assert r.status_code == 403, r.text
    assert "enrol two-factor" in r.json()["detail"]
    # Turning a broken provider off stays open to them.
    r = await client.put(
        f"/api/v1/auth-providers/{prov.id}", headers=headers, json={"is_enabled": False}
    )
    assert r.status_code == 200, r.text


# ── Every config field sign-in reads is classified ──────────────────────────


@pytest.mark.parametrize("provider_type", PROVIDER_TYPES)
def test_every_config_field_is_classified(provider_type: str) -> None:
    """A new field must be put in ``SIGN_IN_FIELDS`` (it decides who signs in
    or which groups they get) or in ``OTHER_FIELDS``."""
    import app.core.auth
    from app.services.provider_sign_in import OTHER_FIELDS, SIGN_IN_FIELDS

    source = (Path(app.core.auth.__file__).parent / f"{provider_type}.py").read_text()
    read = set(re.findall(r'\bcfg(?:_src)?\.get\(\s*"(\w+)"', source))
    assert read, "the reader pattern no longer matches"
    assert not re.findall(r"\bcfg(?:_src)?\[", source), "read config with cfg.get"
    listed = set(SIGN_IN_FIELDS[provider_type])
    assert not listed & OTHER_FIELDS
    assert not read - listed - OTHER_FIELDS
