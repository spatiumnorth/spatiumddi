"""Values from an identity provider that an account cannot hold.

A groups claim that is a number answered 500, and an over-long subject or name
answered 422, both with no audit row. Each now ends on the sign-in page with a
reason and leaves a row. Nothing that identifies a person is ever cut to fit:
two people could become one account.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.auth import router as auth_router
from app.core.auth.oidc import OIDCConfig, invalidate_caches
from app.core.auth.user_sync import ExternalAuthResult, ExternalSyncRejected, sync_external_user
from app.models.audit import AuditLog
from app.models.auth import Group, User
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from tests.test_oidc import CLIENT_ID, ISSUER, NONCE, _make_transport, _mint, _patched_client


async def _provider(db: AsyncSession, kind: str = "oidc", **kwargs: Any) -> AuthProvider:
    group = Group(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    provider = AuthProvider(
        name=f"p-{uuid.uuid4().hex[:6]}",
        type=kind,
        is_enabled=True,
        priority=1,
        config={},
        auto_create_users=True,
        auto_update_users=kwargs.get("auto_update_users", True),
    )
    db.add_all([group, provider])
    await db.flush()
    db.add(
        AuthGroupMapping(
            provider_id=provider.id, external_group="admins", internal_group_id=group.id
        )
    )
    await db.commit()
    return provider


async def _callback(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, provider: AuthProvider, **claims: Any
) -> Any:
    cfg = OIDCConfig(
        discovery_url=f"{ISSUER}/.well-known/openid-configuration",
        client_id=CLIENT_ID,
        client_secret="secret",
        scopes=["openid"],
        claim_username="preferred_username",
        claim_email="email",
        claim_display_name="name",
        claim_groups="groups",
    )
    monkeypatch.setattr(OIDCConfig, "from_provider", classmethod(lambda cls, _p: cfg))
    flow = auth_router._sign_flow_token(
        {"provider_id": str(provider.id), "state": "st", "nonce": NONCE}
    )
    client.cookies.set(auth_router._OIDC_FLOW_COOKIE, flow)
    invalidate_caches(str(provider.id))
    transport = _make_transport(_mint(**claims))
    with patch("app.core.auth.oidc.httpx.AsyncClient", _patched_client(transport)):
        return await client.get(f"/api/v1/auth/{provider.id}/callback?code=c&state=st")


async def _login_rows(db: AsyncSession) -> list[AuditLog]:
    db.expire_all()
    stmt = select(AuditLog).where(AuditLog.action == "login")
    return list((await db.execute(stmt)).scalars().all())


async def _users(db: AsyncSession) -> int:
    return int((await db.execute(select(func.count()).select_from(User))).scalar_one())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        {"groups": 7},
        {"groups": True},
        {"preferred_username": ["a", "b"]},
        {"name": {"first": "a"}},
    ],
    ids=["groups-number", "groups-bool", "name-list", "display-name-object"],
)
async def test_a_claim_of_the_wrong_shape_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    claims: dict[str, Any],
) -> None:
    provider = await _provider(db_session)

    r = await _callback(client, monkeypatch, provider, **claims)

    assert r.status_code == 302, r.text
    assert r.headers["location"] == "/login?error=oidc_exchange_failed"
    (row,) = await _login_rows(db_session)
    assert row.result == "error"
    assert await _users(db_session) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "s" * 256},
        {"preferred_username": "u" * 151},
        {"name": "d" * 300},
        {"sub": "a\x00b"},
        {"preferred_username": "a\x00b"},
    ],
    ids=["subject", "user-name", "display-name", "subject-nul", "user-name-nul"],
)
async def test_a_value_an_account_cannot_hold_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    claims: dict[str, Any],
) -> None:
    provider = await _provider(db_session)

    r = await _callback(client, monkeypatch, provider, **claims)

    assert r.status_code == 302, r.text
    assert r.headers["location"] == "/login?error=oidc_rejected"
    (row,) = await _login_rows(db_session)
    assert (row.result, (row.new_value or {}).get("reason")) == ("failure", "unusable_value")
    assert await _users(db_session) == 0


@pytest.mark.asyncio
async def test_values_at_the_limit_and_a_numeric_user_name_sign_in(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = await _provider(db_session)

    r = await _callback(
        client,
        monkeypatch,
        provider,
        sub="s" * 255,
        preferred_username=int("7" * 20),
        name="d" * 255,
        email="e" * 300,
    )

    assert r.status_code == 302, r.text
    assert r.headers["location"].startswith("/login/callback#"), r.headers["location"]
    user = (await db_session.execute(select(User))).scalar_one()
    assert (user.username, user.email) == ("7" * 20, "")
    assert (len(user.external_id or ""), len(user.display_name)) == (255, 255)


@pytest.mark.asyncio
async def test_a_refused_display_name_update_changes_nothing(db_session: AsyncSession) -> None:
    """SAML, LDAP and OIDC all sync here."""
    provider = await _provider(db_session, kind="saml")
    result = ExternalAuthResult(
        external_id="nameid-1", username="sam", email="sam@example.test", groups=["admins"]
    )
    await sync_external_user(db_session, provider, result)
    await db_session.commit()

    result.display_name = "d" * 256
    result.email = "new@example.test"
    with pytest.raises(ExternalSyncRejected) as refused:
        await sync_external_user(db_session, provider, result)

    assert refused.value.reason == "unusable_value"
    assert refused.value.user is not None
    assert refused.value.user.email == "sam@example.test"


@pytest.mark.asyncio
async def test_a_name_grown_too_long_upstream_keeps_the_existing_account(
    db_session: AsyncSession,
) -> None:
    provider = await _provider(db_session, kind="saml", auto_update_users=False)
    result = ExternalAuthResult(external_id="nameid-2", username="pat", groups=["admins"])
    first = await sync_external_user(db_session, provider, result)
    await db_session.commit()

    result.username = "p" * 200
    result.display_name = "d" * 300
    again = await sync_external_user(db_session, provider, result)

    assert again.id == first.id
    assert again.username == "pat"
