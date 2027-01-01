"""No authenticator can be set up while the account's sign-in provider is off.

A session opened before the provider was turned off stays open. It used to be
able to set up an authenticator on a recent sign-in alone, and that
authenticator then counted as proof of who the user is.
"""

from __future__ import annotations

import pyotp
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from tests import test_mfa_enrol_reauth_1354 as base

pytestmark = pytest.mark.asyncio

VERIFY = "/api/v1/auth/mfa/enroll/verify"


async def _turn(db: AsyncSession, provider, *, on: bool) -> None:
    provider.is_enabled = on
    await db.commit()


async def _rows(db: AsyncSession, user, action: str) -> list[tuple[str, str | None]]:
    rows = await db.execute(
        select(AuditLog.result, AuditLog.error_detail).where(
            AuditLog.user_id == user.id, AuditLog.action == action
        )
    )
    return [tuple(r) for r in rows.all()]


@pytest.mark.parametrize("type_", ["ldap", "radius", "tacacs", "oidc", "saml"])
async def test_every_provider_type_refuses_to_start_while_off(
    client: AsyncClient, db_session: AsyncSession, type_: str
):
    provider = await base._provider(db_session, type_)
    # A sign-in one minute old: enough before this change.
    user, headers = await base._account(db_session, provider)
    await _turn(db_session, provider, on=False)

    status = (await client.get(base.STATUS, headers=headers)).json()
    assert status["enrol_requires"] == "provider_disabled"
    assert status["enrol_provider_name"] == provider.name

    for url in (base.BEGIN, base.REAUTH):
        r = await client.post(url, headers=headers, json={"password": "anything"})
        assert r.status_code == 403, r.text
        assert "is turned off" in r.json()["detail"]
        assert provider.name in r.json()["detail"]
    assert await base._failures(user) == 0
    await db_session.refresh(user)
    assert user.totp_secret_encrypted is None
    assert await _rows(db_session, user, "mfa.enrol_begin") == [("denied", "provider_disabled")]


async def test_a_half_finished_enrolment_waits_for_the_provider(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    base._fake_directory(monkeypatch, password="right")
    provider = await base._provider(db_session, "ldap")
    user, headers = await base._account(db_session, provider)
    r = await client.post(base.BEGIN, headers=headers, json={"password": "right"})
    assert r.status_code == 200, r.text
    code = pyotp.TOTP(r.json()["secret"]).now()

    await _turn(db_session, provider, on=False)
    r = await client.post(VERIFY, headers=headers, json={"code": code})
    assert r.status_code == 403, r.text
    assert "is turned off" in r.json()["detail"]
    await db_session.refresh(user)
    assert user.totp_enabled is False
    assert await _rows(db_session, user, "mfa.enrol_verify") == [("denied", "provider_disabled")]

    await _turn(db_session, provider, on=True)
    r = await client.post(VERIFY, headers=headers, json={"code": code})
    assert r.status_code == 204, r.text
    await db_session.refresh(user)
    assert user.totp_enabled is True


async def test_an_authenticator_set_up_earlier_stays(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    base._fake_directory(monkeypatch, password="right")
    provider = await base._provider(db_session, "ldap")
    user, headers = await base._account(db_session, provider)
    r = await client.post(base.BEGIN, headers=headers, json={"password": "right"})
    code = pyotp.TOTP(r.json()["secret"]).now()
    assert (await client.post(VERIFY, headers=headers, json={"code": code})).status_code == 204

    await _turn(db_session, provider, on=False)

    status = (await client.get(base.STATUS, headers=headers)).json()
    assert status["enabled"] is True
    await db_session.refresh(user)
    assert user.totp_enabled is True
    assert user.totp_secret_encrypted is not None


async def test_a_re_sign_in_that_returns_after_the_provider_is_off_proves_nothing(
    client: AsyncClient, db_session: AsyncSession
):
    provider = await base._oidc_provider(db_session)
    user, headers = await base._account(db_session, provider, external_id="sub-1")
    _, cookie, state = await base._start_oidc(client, headers)

    await _turn(db_session, provider, on=False)
    cb = await base._oidc_callback(client, provider, cookie, state, subject="sub-1")
    assert cb.headers["location"] == "/account?mfa_reauth=failed"
    assert await _rows(db_session, user, "mfa.enrol_reauth") == [("denied", "provider_disabled")]

    # Turned on again: the round trip has to be made again.
    await _turn(db_session, provider, on=True)
    assert (await client.post(base.BEGIN, headers=headers)).status_code == 403
