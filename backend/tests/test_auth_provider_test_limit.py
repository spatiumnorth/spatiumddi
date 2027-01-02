"""The provider "Test" with a user name and password: limited and audited.

The answer says whether that password is right, so only five wrong ones per 15
minutes are tried, and every test is in the audit log with the tested name and
never the password or a secret from the form. The real probe runs; only the
LDAP connection and search underneath it are stood in for.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from ldap3.core.exceptions import LDAPInvalidCredentialsResult, LDAPSocketOpenError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.auth import ldap
from app.core.auth_throttle import _stepup_key
from app.core.crypto import encrypt_dict
from app.core.redis_client import make_async_redis
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.auth_provider import AuthProvider

pytestmark = pytest.mark.asyncio

UNSAVED = "/api/v1/auth-providers/test"
BIND_SECRET = "bind-secret-9f3"
RIGHT = "right-user-pw"
WRONG = "wrong-user-pw"
CONFIG = {
    "host": "ldap.example.test",
    "port": 389,
    "use_ssl": False,
    "bind_dn": "cn=svc,dc=example,dc=test",
    "user_base_dn": "ou=people,dc=example,dc=test",
    "user_filter": "(uid={username})",
}


class _Conn:
    def unbind(self) -> None:
        pass


@pytest.fixture
def directory(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A directory holding one user. ``state["down"]`` makes the user bind fail
    to reach the server; ``state["binds"]`` counts the password checks."""
    state: dict[str, Any] = {"down": False, "binds": 0}

    def _open(cfg, user, password):
        if user == cfg.bind_dn:
            return _Conn()
        state["binds"] += 1
        if state["down"]:
            raise LDAPSocketOpenError("unable to open socket")
        if password != RIGHT:
            raise LDAPInvalidCredentialsResult()
        return _Conn()

    def _search(conn, cfg, username):
        return {"dn": f"uid={username},ou=people,dc=example,dc=test", "attributes": {}}

    monkeypatch.setattr(ldap, "_open", _open)
    monkeypatch.setattr(ldap, "_search_user", _search)
    return state


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        auth_source="local",
        hashed_password=hash_password("Admin-pw-1!"),
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _provider(db: AsyncSession, **config: Any) -> AuthProvider:
    provider = AuthProvider(
        name=f"ldap-{uuid.uuid4().hex[:6]}",
        type="ldap",
        is_enabled=True,
        config={**CONFIG, **config},
        secrets_encrypted=encrypt_dict({"bind_password": BIND_SECRET}),
    )
    db.add(provider)
    await db.commit()
    return provider


def _saved(provider: AuthProvider) -> str:
    return f"/api/v1/auth-providers/{provider.id}/test"


def _unsaved(**extra: Any) -> dict[str, Any]:
    return {
        "type": "ldap",
        "config": CONFIG,
        "secrets": {"bind_password": BIND_SECRET},
        **extra,
    }


async def _count(user: User) -> int:
    r = make_async_redis(settings.redis_url, socket_connect_timeout=2)
    try:
        return int(await r.get(_stepup_key(user.id)) or 0)
    finally:
        await r.aclose()


async def _rows(db: AsyncSession, user: User) -> list[AuditLog]:
    rows = await db.execute(
        select(AuditLog)
        .where(AuditLog.user_id == user.id, AuditLog.action == "test")
        .order_by(AuditLog.seq)
    )
    return list(rows.scalars().all())


async def test_five_wrong_answers_then_no_more_saved_and_unsaved_together(
    client: AsyncClient, db_session: AsyncSession, directory: dict[str, Any]
):
    admin, headers = await _admin(db_session)
    provider = await _provider(db_session)
    wrong = {"username": "carol", "password": WRONG}

    for i in range(5):
        url, body = (_saved(provider), wrong) if i % 2 else (UNSAVED, _unsaved(**wrong))
        r = await client.post(url, headers=headers, json=body)
        assert r.status_code == 200 and r.json()["message"] == "user password rejected", r.text

    right = {"username": "carol", "password": RIGHT}
    for url, body in ((_saved(provider), right), (UNSAVED, _unsaved(**right))):
        r = await client.post(url, headers=headers, json=body)
        assert r.status_code == 429, r.text
        assert "Too many incorrect attempts" in r.json()["detail"]
    assert directory["binds"] == 5

    # The same count as every other password check in the session.
    r = await client.post(
        f"/api/v1/auth-providers/{provider.id}/secrets",
        headers=headers,
        json={"password": "Admin-pw-1!"},
    )
    assert r.status_code == 429, r.text

    # A test that sends no user password is not limited.
    for body in ({}, {"username": "carol"}):
        r = await client.post(_saved(provider), headers=headers, json=body)
        assert r.status_code == 200 and r.json()["ok"], r.text

    # Another administrator has their own count.
    other, other_headers = await _admin(db_session)
    r = await client.post(_saved(provider), headers=other_headers, json=right)
    assert r.status_code == 200 and r.json()["ok"], r.text

    rows = await _rows(db_session, admin)
    assert [x.result for x in rows] == ["failure"] * 5 + ["denied"] * 2 + ["success"] * 2
    assert {x.new_value["tested_username"] for x in rows[:7]} == {"carol"}
    assert [x.error_detail for x in rows[5:7]] == ["stepup_blocked"] * 2


async def test_right_answers_and_an_unreachable_server_are_not_counted(
    client: AsyncClient, db_session: AsyncSession, directory: dict[str, Any]
):
    admin, headers = await _admin(db_session)
    provider = await _provider(db_session)
    body = {"username": "carol", "password": RIGHT}
    for _ in range(6):
        assert (await client.post(_saved(provider), headers=headers, json=body)).json()["ok"]

    directory["down"] = True
    for _ in range(6):
        r = await client.post(
            _saved(provider), headers=headers, json={"username": "carol", "password": WRONG}
        )
        assert r.status_code == 200, r.text
        assert "could not be checked" in r.json()["message"]
    assert await _count(admin) == 0
    assert len(await _rows(db_session, admin)) == 12


async def test_a_filter_the_probe_chokes_on_is_an_answer_not_an_error(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(ldap, "_open", lambda cfg, user, password: _Conn())
    admin, headers = await _admin(db_session)
    provider = await _provider(db_session, user_filter="(uid={username})({other})")
    r = await client.post(
        _saved(provider), headers=headers, json={"username": "carol", "password": WRONG}
    )
    assert r.status_code == 200 and not r.json()["ok"], r.text
    assert await _count(admin) == 0


async def test_the_audit_row_says_who_where_and_whom_and_holds_no_secret(
    client: AsyncClient, db_session: AsyncSession, directory: dict[str, Any]
):
    admin, headers = await _admin(db_session)
    config = {
        **CONFIG,
        "discovery_url": "https://joe:url-secret@idp.example.test/x?token=query-secret",
        "client_secret": "misplaced-secret",
    }
    body = {
        "type": "ldap",
        "config": config,
        "secrets": {"bind_password": BIND_SECRET},
        "username": "car\x00ol",
        "password": WRONG,
    }
    r = await client.post(UNSAVED, headers=headers, json=body)
    assert r.status_code == 200, r.text

    [row] = await _rows(db_session, admin)
    assert row.user_display_name == "a"
    assert (row.resource_type, row.resource_id) == ("auth_provider", "unsaved")
    assert (row.result, row.error_detail) == ("failure", "bad_credential")
    assert row.new_value["tested_username"] == "car\\0ol"
    assert row.new_value["tested_dn"].startswith("uid=car")
    assert row.new_value["address"]["host"] == "ldap.example.test"
    assert row.new_value["address"]["discovery_url"] == "https://idp.example.test/x"
    stored = json.dumps(row.new_value) + str(row.resource_display)
    for secret in (WRONG, BIND_SECRET, "url-secret", "query-secret", "misplaced-secret"):
        assert secret not in stored
