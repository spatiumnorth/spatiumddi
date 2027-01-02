"""Changes that decide who becomes a superadmin need the step-up: editing a
provider that reaches superadmin, linking a superadmin account to one, and
changing which password-type providers are handed a password at sign-in while
the directory reaches superadmin.
"""

from __future__ import annotations

import asyncio
import importlib
import re
import uuid
from pathlib import Path

import pytest
from fastapi import HTTPException, Request
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.auth_provider import PROVIDER_TYPES, AuthGroupMapping, AuthProvider
from tests.conftest import _TestSessionLocal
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


# ── Which providers are handed a password, and in what order ────────────────


async def _named(
    db: AsyncSession, name: str, *, priority: int = 100, enabled: bool = True, kind: str = "radius"
) -> AuthProvider:
    prov = await _radius(db, enabled=enabled)
    prov.name, prov.priority, prov.type = name, priority, kind
    await db.commit()
    return prov


async def _order(client: AsyncClient, headers: dict[str, str]) -> list[str]:
    r = await client.get("/api/v1/auth-providers", headers=headers)
    return [p["id"] for p in r.json()]


async def _put(
    client: AsyncClient, headers: dict[str, str], prov: AuthProvider, body: dict[str, object]
) -> tuple[int, str | None]:
    r = await client.put(f"/api/v1/auth-providers/{prov.id}", headers=headers, json=body)
    return r.status_code, r.headers.get("X-Stepup-Required")


_REFUSED = (403, "true")
_SAVED = (200, None)


async def _corp_is_superadmin(db: AsyncSession, how: str) -> AuthProvider:
    """A provider at priority 10 behind which the directory reaches superadmin."""
    corp = await _named(db, _name("m-corp"), priority=10)
    if how == "mapping":
        await _map(db, corp, superadmin=True)
    else:
        user = await _external(db, corp, superadmin=how == "linked account")
        if how == "group member":
            await _group(db, roles=[await _role(db, _STAR)], users=[user])
        if how == "unlinked account":
            user.auth_provider_id, user.is_superadmin = None, True
            await db.commit()
    return corp


_REACH = ["mapping", "linked account", "group member", "unlinked account"]


@pytest.mark.asyncio
@pytest.mark.parametrize("reach", _REACH)
@pytest.mark.parametrize("kind", ["ldap", "radius", "tacacs"])
async def test_adding_an_enabled_password_provider_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, kind: str, reach: str
) -> None:
    _, headers = await _admin(db_session)
    await _corp_is_superadmin(db_session, reach)
    name = _name("new")
    # Behind the others on purpose: it is still tried when they say no.
    body = {"name": name, "type": kind, "is_enabled": True, "priority": 900}
    url = "/api/v1/auth-providers"
    count = select(func.count()).select_from(AuthProvider).where(AuthProvider.name == name)

    r = await client.post(url, headers=headers, json=body)
    assert (r.status_code, r.headers.get("X-Stepup-Required")) == _REFUSED, r.text
    assert await db_session.scalar(count) == 0

    r = await client.post(url, headers=headers, json={**body, "stepup_password": "wrong"})
    assert r.status_code == 403, r.text
    assert await db_session.scalar(count) == 0

    r = await client.post(url, headers=headers, json={**body, "stepup_password": _PW})
    assert r.status_code == 201, r.text
    row = await db_session.scalar(
        select(AuditLog).where(
            AuditLog.resource_type == "auth_provider",
            AuditLog.action == "create",
            AuditLog.result == "success",
        )
    )
    assert row is not None
    assert row.new_value["stepup_method"] == "password"
    assert _PW not in str(row.new_value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body", [{"type": "radius", "is_enabled": False}, {"type": "oidc"}, {"type": "saml"}]
)
async def test_adding_a_provider_that_is_handed_no_password_is_free(
    client: AsyncClient, db_session: AsyncSession, body: dict[str, object]
) -> None:
    _, headers = await _admin(db_session)
    await _corp_is_superadmin(db_session, "mapping")

    r = await client.post(
        "/api/v1/auth-providers",
        headers=headers,
        json={"name": _name("new"), "is_enabled": True, **body},
    )

    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_nothing_asks_while_the_directory_reaches_no_superadmin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    corp = await _named(db_session, _name("m-corp"), priority=10)
    await _map(db_session, corp, superadmin=False)
    await _external(db_session, corp, superadmin=False)
    # A redirect provider's superadmin types no password here.
    sso = await _named(db_session, _name("sso"), kind="oidc")
    await _map(db_session, sso, superadmin=True)
    await _external(db_session, sso, superadmin=True)
    other = await _named(db_session, _name("z-other"), priority=20, enabled=False)

    r = await client.post(
        "/api/v1/auth-providers",
        headers=headers,
        json={"name": _name("new"), "type": "ldap", "is_enabled": True, "priority": 1},
    )
    assert r.status_code == 201, r.text
    for edit in ({"is_enabled": True}, {"priority": 1}, {"name": _name("a")}, _ASKS["server"]):
        assert await _put(client, headers, other, edit) == _SAVED


@pytest.mark.asyncio
@pytest.mark.parametrize("edit", ["enable", "server", "groups attribute", "secret only"])
async def test_opening_or_redirecting_another_provider_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, edit: str
) -> None:
    _, headers = await _admin(db_session)
    await _corp_is_superadmin(db_session, "mapping")
    other = await _named(db_session, _name("z-other"), priority=900, enabled=edit != "enable")
    body = {"is_enabled": True} if edit == "enable" else _ASKS[edit]

    assert await _put(client, headers, other, body) == _REFUSED
    assert await _put(client, headers, other, {**body, "stepup_password": _PW}) == _SAVED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("who", "priority"),
    [("other", 5), ("other", 10), ("corp", 30), ("corp", 20)],
)
async def test_changing_places_needs_the_step_up(
    client: AsyncClient, db_session: AsyncSession, who: str, priority: int
) -> None:
    """Whichever of the two is edited: moving one behind moves the other ahead.
    At an equal priority the name decides ("a-other" sorts before "m-corp")."""
    _, headers = await _admin(db_session)
    corp = await _corp_is_superadmin(db_session, "mapping")
    other = await _named(db_session, _name("a-other"), priority=20)
    target = other if who == "other" else corp
    before = await _order(client, headers)

    assert await _put(client, headers, target, {"priority": priority}) == _REFUSED
    assert await _order(client, headers) == before
    body = {"priority": priority, "stepup_password": _PW}
    assert await _put(client, headers, target, body) == _SAVED
    assert await _order(client, headers) == before[::-1]


@pytest.mark.asyncio
@pytest.mark.parametrize("new_name", ["a-moved", "A-moved", "M-CORP", "m-Corp0", "Z-moved", "n"])
async def test_a_rename_asks_exactly_when_it_changes_the_order(
    client: AsyncClient, db_session: AsyncSession, new_name: str
) -> None:
    """The names tie-break under the database's collation, so the expected
    answer is read from the order the API lists, not from Python's sort."""
    _, headers = await _admin(db_session)
    corp = await _named(db_session, "m-corp", priority=10)
    await _map(db_session, corp, superadmin=True)
    other = await _named(db_session, "x-other", priority=10)
    before = await _order(client, headers)

    status, asked = await _put(client, headers, other, {"name": new_name})
    if status == 403:
        assert asked == "true"
        assert await _order(client, headers) == before
        body = {"name": new_name, "stepup_password": _PW}
        assert await _put(client, headers, other, body) == _SAVED
        assert await _order(client, headers) != before
    else:
        assert status == 200
        assert await _order(client, headers) == before
    if new_name == "a-moved":
        assert status == 403
    if new_name == "n":
        assert status == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        "same places",
        "disable the first",
        "disable and move",
        "move a disabled one",
        "past a disabled one",
        "past a redirect provider",
        "a redirect provider moves",
        "timeout",
        "no new accounts",
    ],
)
async def test_an_edit_that_hands_nobody_new_a_password_is_free(
    client: AsyncClient, db_session: AsyncSession, case: str
) -> None:
    _, headers = await _admin(db_session)
    corp = await _corp_is_superadmin(db_session, "mapping")
    other = await _named(db_session, _name("z-other"), priority=20)
    off = await _named(db_session, _name("off"), priority=30, enabled=False)
    sso = await _named(db_session, _name("sso"), priority=40, kind="oidc")
    target, body = {
        "same places": (other, {"priority": 500}),
        "disable the first": (corp, {"is_enabled": False}),
        "disable and move": (other, {"is_enabled": False, "priority": 1}),
        "move a disabled one": (off, {"priority": 1}),
        "past a disabled one": (other, {"priority": 35}),
        "past a redirect provider": (other, {"priority": 50}),
        "a redirect provider moves": (sso, {"priority": 1}),
        "timeout": (other, {"config": {**_CONFIG, "timeout": 9}}),
        "no new accounts": (other, {"auto_create_users": False}),
    }[case]

    assert await _put(client, headers, target, body) == _SAVED


@pytest.mark.asyncio
async def test_deleting_the_first_provider_is_free(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    corp = await _corp_is_superadmin(db_session, "mapping")
    await _named(db_session, _name("z-other"), priority=20)

    r = await client.delete(f"/api/v1/auth-providers/{corp.id}", headers=headers)

    assert r.status_code == 204, r.text


@pytest.mark.asyncio
async def test_two_moves_cannot_change_the_order_between_them(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A at 10, B at 30. A to 20 alone changes nothing, and so does B to 15
    alone; both without the step-up would put B ahead."""
    providers = importlib.import_module("app.api.v1.auth_providers.router")
    admin, _ = await _admin(db_session)
    a = await _named(db_session, _name("a"), priority=10)
    await _map(db_session, a, superadmin=True)
    b = await _named(db_session, _name("b"), priority=30)

    read = providers._get_provider_or_404

    async def _slow_read(db: AsyncSession, provider_id: uuid.UUID) -> AuthProvider:
        row = await read(db, provider_id)
        await asyncio.sleep(0.3)  # both have read before either writes
        return row

    monkeypatch.setattr(providers, "_get_provider_or_404", _slow_read)

    async def _move(prov: AuthProvider, priority: int) -> int:
        async with _TestSessionLocal() as db:
            caller = await db.get(User, admin.id)
            assert caller is not None
            try:
                body = providers.ProviderUpdate(priority=priority)
                request = Request({"type": "http", "headers": []})
                await providers.update_provider(prov.id, body, request, db, caller)
            except HTTPException as exc:
                return exc.status_code
            return 200

    codes = await asyncio.gather(_move(a, 20), _move(b, 15))

    assert sorted(codes) == [200, 403]


def test_every_provider_column_is_classified() -> None:
    """A new column must say whether it decides who signs in, the order the
    providers are tried in, or neither."""
    from app.services.provider_sign_in import ORDER_COLUMNS, OTHER_COLUMNS, SIGN_IN_COLUMNS

    listed = [*SIGN_IN_COLUMNS, *ORDER_COLUMNS, *OTHER_COLUMNS]
    assert sorted(listed) == sorted(AuthProvider.__table__.columns.keys())
    # The sign-in walk sorts by the same columns the step-up compares.
    auth = Path(importlib.import_module("app.api.v1.auth.router").__file__).read_text()
    walk = auth.split("async def _try_external_password_login", 1)[1].split("\nasync def ", 1)[0]
    assert ".order_by(*SIGN_IN_ORDER)" in walk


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
