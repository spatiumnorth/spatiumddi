"""#6302: the number settings of a sign-in provider.

A value sign-in cannot read is refused when the provider is saved, and one that
is stored already makes sign-in skip that provider instead of answering 500.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from ldap3.core.exceptions import LDAPNoSuchObjectResult
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.auth import router as auth_router
from app.core.auth import ldap, radius, tacacs
from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.auth_provider import AuthProvider

pytestmark = pytest.mark.asyncio

_SECRET = "s3cret-value-6302"
_SECRETS = {
    "ldap": {"bind_password": _SECRET},
    "radius": {"secret": _SECRET},
    "tacacs": {"secret": _SECRET},
}
# Enough to get past the other required settings.
_CONFIG: dict[str, dict[str, Any]] = {
    "ldap": {
        "host": "127.0.0.1",
        "bind_dn": "cn=svc,dc=example,dc=com",
        "user_base_dn": "dc=example,dc=com",
        "user_filter": "(uid={username})",
    },
    "radius": {"server": "127.0.0.1"},
    "tacacs": {"server": "127.0.0.1"},
}
_FIELDS = {
    "ldap": ("port",),
    "radius": ("port", "timeout", "retries"),
    "tacacs": ("port", "timeout"),
}
_EVERY_FIELD = [(kind, field) for kind, fields in _FIELDS.items() for field in fields]


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _stored(
    db: AsyncSession, kind: str, config: dict[str, Any], priority: int = 100
) -> AuthProvider:
    """A provider row as an earlier release could have saved it."""
    p = AuthProvider(
        name=f"{kind}-{uuid.uuid4().hex[:8]}",
        type=kind,
        is_enabled=True,
        priority=priority,
        config={**_CONFIG[kind], **config},
        secrets_encrypted=encrypt_dict(_SECRETS[kind]),
    )
    db.add(p)
    await db.commit()
    return p


async def _audit_rows(db: AsyncSession) -> int:
    return await db.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.resource_type == "auth_provider")
    )


@pytest.mark.parametrize(("kind", "field"), _EVERY_FIELD)
@pytest.mark.parametrize("value", ["abc", "", "5s", "1.5", 0, -1, True, False, [], {}, 10**9])
async def test_a_bad_number_is_refused_on_create_and_update(
    client: AsyncClient, db_session: AsyncSession, kind: str, field: str, value: Any
) -> None:
    h = await _admin(db_session)
    body = {
        "name": f"p-{uuid.uuid4().hex}",
        "type": kind,
        "config": {**_CONFIG[kind], field: value},
        "secrets": _SECRETS[kind],
    }
    r = await client.post("/api/v1/auth-providers", headers=h, json=body)
    assert r.status_code == 422, r.text
    assert f"config.{field}" in r.json()["detail"]
    assert _SECRET not in r.text
    assert await db_session.scalar(select(func.count()).select_from(AuthProvider)) == 0
    assert await _audit_rows(db_session) == 0

    r = await client.post(
        "/api/v1/auth-providers", headers=h, json={**body, "config": _CONFIG[kind]}
    )
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    r = await client.put(
        f"/api/v1/auth-providers/{pid}",
        headers=h,
        json={"config": body["config"], "secrets": _SECRETS[kind]},
    )
    assert r.status_code == 422, r.text
    assert f"config.{field}" in r.json()["detail"]
    assert _SECRET not in r.text
    r = await client.get(f"/api/v1/auth-providers/{pid}", headers=h)
    assert r.json()["config"] == _CONFIG[kind]
    # Only the create's row.
    assert await _audit_rows(db_session) == 1


@pytest.mark.parametrize(("kind", "field"), _EVERY_FIELD)
async def test_a_port_of_70000_and_the_values_sign_in_reads(
    client: AsyncClient, db_session: AsyncSession, kind: str, field: str
) -> None:
    h = await _admin(db_session)
    top = {"port": 65535, "timeout": 3600, "retries": 100}[field]

    async def create(value: Any) -> int:
        r = await client.post(
            "/api/v1/auth-providers",
            headers=h,
            json={
                "name": f"p-{uuid.uuid4().hex}",
                "type": kind,
                "config": {**_CONFIG[kind], field: value},
                "secrets": _SECRETS[kind],
            },
        )
        return r.status_code

    for value in (1, top, str(top), " 7 ", 7.0, None):
        assert await create(value) == 201, value
    for value in (top + 1, 70000 if field == "port" else 10**6):
        assert await create(value) == 422, value


async def test_a_stored_bad_value_does_not_block_other_edits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    p = await _stored(db_session, "radius", {"timeout": "5s"})
    url = f"/api/v1/auth-providers/{p.id}"

    r = await client.put(url, headers=h, json={"is_enabled": False, "priority": 7})
    assert r.status_code == 200, r.text
    # Saving the config again names the field to correct.
    r = await client.put(url, headers=h, json={"config": p.config})
    assert r.status_code == 422 and "config.timeout" in r.json()["detail"], r.text
    r = await client.put(url, headers=h, json={"config": {**p.config, "timeout": 5}})
    assert r.status_code == 200, r.text


# (type, stored setting, what the audit line and the Test name)
_UNREADABLE = [
    ("ldap", {"port": "abc"}, "config.port"),
    ("ldap", {"port": ""}, "config.port"),
    ("radius", {"port": "abc"}, "config.port"),
    ("radius", {"timeout": "5s"}, "config.timeout"),
    ("radius", {"retries": "x"}, "config.retries"),
    ("tacacs", {"port": "abc"}, "config.port"),
    ("tacacs", {"timeout": "5s"}, "config.timeout"),
    ("tacacs", {"timeout": [5]}, "config.timeout"),
]


@pytest.mark.parametrize(("kind", "bad", "names"), _UNREADABLE)
async def test_sign_in_skips_a_provider_it_cannot_read(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    bad: dict[str, Any],
    names: str,
) -> None:
    broken = await _stored(db_session, kind, bad, priority=1)
    other = "tacacs" if kind != "tacacs" else "radius"
    second = await _stored(db_session, other, {}, priority=2)
    asked: list[str] = []

    def answer(provider: AuthProvider, username: str, password: str) -> None:
        asked.append(provider.name)

    monkeypatch.setitem(
        auth_router._PASSWORD_AUTH_DISPATCH,
        other,
        (answer, auth_router._PASSWORD_AUTH_DISPATCH[other][1]),
    )
    r = await client.post("/api/v1/auth/login", json={"username": "somebody", "password": "pw"})
    assert r.status_code == 401, r.text
    assert asked == [second.name]
    row = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.resource_id == str(broken.id), AuditLog.result == "error"
            )
        )
    ).scalar_one()
    assert row.action == "login"
    assert row.new_value["reason"] == "service_error"
    assert names in row.new_value["detail"]
    assert _SECRET not in str(row.new_value)

    h = await _admin(db_session)
    r = await client.post(f"/api/v1/auth-providers/{broken.id}/test", headers=h, json={})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is False and names in r.json()["message"]
    r = await client.post(
        "/api/v1/auth-providers/test",
        headers=h,
        json={"type": kind, "config": broken.config, "secrets": _SECRETS[kind]},
    )
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is False and names in r.json()["message"]


class _Directory:
    """A bound connection whose search fails the way a stored setting makes it."""

    def search(self, **_: Any) -> None:
        raise LDAPNoSuchObjectResult()

    def unbind(self) -> None:
        pass


@pytest.mark.parametrize(
    ("stored", "names"),
    [
        ({"user_base_dn": "dc=missing"}, "user search"),
        ({"user_filter": "(&(uid={username})(x={y}))"}, "config.user_filter"),
        ({"user_filter": "(uid={username}){"}, "config.user_filter"),
    ],
)
async def test_an_ldap_search_that_cannot_run_is_a_service_error(
    monkeypatch: pytest.MonkeyPatch, stored: dict[str, Any], names: str
) -> None:
    monkeypatch.setattr(ldap, "_open", lambda *_: _Directory())
    provider = AuthProvider(
        name="p",
        type="ldap",
        config={**_CONFIG["ldap"], **stored},
        secrets_encrypted=encrypt_dict(_SECRETS["ldap"]),
    )
    with pytest.raises(ldap.LDAPServiceError, match=names):
        ldap.authenticate_ldap(provider, "somebody", "pw")
    report = ldap.test_connection(provider, "somebody")
    assert report["ok"] is False and names in report["message"]


async def test_a_radius_dictionary_that_is_not_there_is_a_service_error() -> None:
    provider = AuthProvider(
        name="p",
        type="radius",
        config={**_CONFIG["radius"], "dictionary_path": "/nonexistent/dictionary"},
        secrets_encrypted=encrypt_dict(_SECRETS["radius"]),
    )
    with pytest.raises(radius.RADIUSServiceError, match="config.dictionary_path"):
        radius.authenticate_radius(provider, "somebody", "pw")
    assert radius.test_connection(provider)["ok"] is False


@pytest.mark.parametrize("kind", _FIELDS)
async def test_secrets_that_no_longer_decrypt_are_a_service_error(kind: str) -> None:
    provider = AuthProvider(
        name="p", type=kind, config=_CONFIG[kind], secrets_encrypted=b"not-a-token"
    )
    module = {"ldap": ldap, "radius": radius, "tacacs": tacacs}[kind]
    report = module.test_connection(provider)
    assert report["ok"] is False and "stored secrets" in report["message"]
