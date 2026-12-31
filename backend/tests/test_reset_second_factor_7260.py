"""#7260 — a lost second factor can be reset by a superadmin.

The reset is for another account, behind the caller's step-up, ends that
account's sessions and is audited without secrets. A stored factor the current
key cannot decrypt answers 409 with the ways out, not 500.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from cryptography.fernet import Fernet
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    create_access_token,
    create_mfa_challenge_token,
    generate_api_token,
    hash_password,
)
from app.models.audit import AuditLog
from app.models.auth import APIToken, Group, Role, User, UserSession
from app.models.tenant import Tenant
from app.services.mfa import (
    encrypt_recovery_codes,
    encrypt_secret,
    generate_recovery_codes,
    generate_secret,
)

_PW = "Admin-pw-7260!"
_USER_PW = "User-pw-7260-Abc!"


async def _user(
    db: AsyncSession,
    *,
    superadmin: bool = False,
    mfa: bool = False,
    auth_source: str = "local",
    groups: list[Group] | None = None,
    **extra: object,
) -> User:
    local = auth_source == "local"
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="u",
        auth_source=auth_source,
        hashed_password=hash_password(_PW if superadmin else _USER_PW) if local else None,
        is_superadmin=superadmin,
        **extra,
    )
    if mfa:
        user.totp_enabled = True
        user.totp_secret_encrypted = encrypt_secret(generate_secret())
        user.recovery_codes_encrypted = encrypt_recovery_codes(generate_recovery_codes())
    user.groups = groups or []
    db.add(user)
    await db.commit()
    return user


def _headers(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _url(user: User) -> str:
    return f"/api/v1/users/{user.id}/reset-mfa"


async def _session(db: AsyncSession, user: User) -> UserSession:
    row = UserSession(
        user_id=user.id,
        refresh_token_hash=uuid.uuid4().hex,
        created_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    db.add(row)
    await db.commit()
    return row


async def _rows(db: AsyncSession) -> list[AuditLog]:
    return list(
        (await db.execute(select(AuditLog).where(AuditLog.action == "user.mfa_reset")))
        .scalars()
        .all()
    )


async def _state(db: AsyncSession, user: User) -> tuple[bool, bool, bool]:
    await db.refresh(user)
    return (
        user.totp_enabled,
        user.totp_secret_encrypted is not None,
        user.recovery_codes_encrypted is not None,
    )


_UNTOUCHED = (True, True, True)
_CLEARED = (False, False, False)


@pytest.mark.asyncio
async def test_superadmin_resets_ends_sessions_and_audits(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    admin = await _user(db_session, superadmin=True)
    target = await _user(
        db_session, mfa=True, mfa_failed_count=4, mfa_last_failed_at=datetime.now(UTC)
    )
    theirs = await _session(db_session, target)
    mine = await _session(db_session, admin)

    listed = await client.get(f"/api/v1/users/{target.id}", headers=_headers(admin))
    assert listed.json()["totp_enabled"] is True

    r = await client.post(_url(target), headers=_headers(admin), json={"stepup_password": _PW})
    assert r.status_code == 204, r.text
    assert await _state(db_session, target) == _CLEARED
    assert target.mfa_failed_count == 0 and target.mfa_last_failed_at is None
    await db_session.refresh(theirs)
    await db_session.refresh(mine)
    assert theirs.revoked is True and mine.revoked is False
    assert stepup_budget == []

    [row] = await _rows(db_session)
    assert row.result == "success" and row.user_id == admin.id
    assert row.resource_id == str(target.id)
    assert row.new_value == {
        "stepup_method": "password",
        "sessions_revoked": 1,
        "was_enabled": True,
    }
    assert row.old_value is None

    # The password alone now signs in, and enrolment starts again.
    r = await client.post(
        "/api/v1/auth/login", json={"username": target.username, "password": _USER_PW}
    )
    assert r.status_code == 200, r.text
    assert r.json()["mfa_required"] is False
    enrol = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert (
        await client.post("/api/v1/auth/mfa/enroll/begin", headers=enrol, json={})
    ).status_code == 403
    r = await client.post(
        "/api/v1/auth/mfa/enroll/begin", headers=enrol, json={"password": _USER_PW}
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "counted"),
    [({}, 0), ({"stepup_password": "wrong"}, 1), ({"stepup_totp_code": "000000"}, 1)],
)
async def test_the_step_up_is_required(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    answer: dict[str, str],
    counted: int,
) -> None:
    admin = await _user(db_session, superadmin=True)
    target = await _user(db_session, mfa=True)
    r = await client.post(_url(target), headers=_headers(admin), json=answer)
    assert r.status_code == 403, r.text
    assert await _state(db_session, target) == _UNTOUCHED
    assert len(stepup_budget) == counted
    [row] = await _rows(db_session)
    assert row.result == "denied"


@pytest.mark.asyncio
async def test_an_external_superadmin_confirms_with_a_code(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    secret = generate_secret()
    admin = await _user(db_session, superadmin=True, auth_source="oidc")
    admin.totp_enabled = True
    admin.totp_secret_encrypted = encrypt_secret(secret)
    await db_session.commit()
    target = await _user(db_session, mfa=True, auth_source="ldap")
    r = await client.post(
        _url(target),
        headers=_headers(admin),
        json={"stepup_totp_code": pyotp.TOTP(secret).now()},
    )
    assert r.status_code == 204, r.text
    assert await _state(db_session, target) == _CLEARED


@pytest.mark.asyncio
async def test_a_disabled_account_and_an_unfinished_enrolment(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    admin = await _user(db_session, superadmin=True)
    disabled = await _user(db_session, mfa=True, is_active=False)
    pending = await _user(db_session)
    pending.totp_secret_encrypted = encrypt_secret(generate_secret())
    await db_session.commit()
    for target in (disabled, pending):
        r = await client.post(_url(target), headers=_headers(admin), json={"stepup_password": _PW})
        assert r.status_code == 204, r.text
        assert await _state(db_session, target) == _CLEARED
    await db_session.refresh(disabled)
    assert disabled.is_active is False


@pytest.mark.asyncio
async def test_nothing_to_reset_self_and_unknown(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    admin = await _user(db_session, superadmin=True, mfa=True)
    plain = await _user(db_session)
    body = {"stepup_password": _PW}

    r = await client.post(_url(plain), headers=_headers(admin), json=body)
    assert r.status_code == 409 and "no second factor" in r.json()["detail"]
    r = await client.post(_url(admin), headers=_headers(admin), json=body)
    assert r.status_code == 400 and "your own" in r.json()["detail"]
    r = await client.post(
        f"/api/v1/users/{uuid.uuid4()}/reset-mfa", headers=_headers(admin), json=body
    )
    assert r.status_code == 404
    assert await _state(db_session, admin) == _UNTOUCHED
    assert await _rows(db_session) == []
    assert stepup_budget == []


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", ["plain", "user-admin", "tenant"])
async def test_only_a_superadmin(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    caller: str,
) -> None:
    groups: list[Group] = []
    if caller == "user-admin":
        role = Role(
            name=f"r-{uuid.uuid4().hex[:6]}",
            permissions=[{"action": "admin", "resource_type": "user"}],
        )
        group = Group(name=f"g-{uuid.uuid4().hex[:6]}")
        group.roles = [role]
        db_session.add(group)
        groups = [group]
    if caller == "tenant":
        tenant = Tenant(name=f"t-{uuid.uuid4().hex[:6]}")
        db_session.add(tenant)
        await db_session.flush()
        group = Group(name=f"g-{uuid.uuid4().hex[:6]}", tenant_id=tenant.id)
        group.roles = []
        db_session.add(group)
        groups = [group]
    actor = await _user(db_session, groups=groups)
    target = await _user(db_session, mfa=True)
    r = await client.post(_url(target), headers=_headers(actor), json={"stepup_password": _USER_PW})
    assert r.status_code == 403, r.text
    assert await _state(db_session, target) == _UNTOUCHED


@pytest.mark.asyncio
@pytest.mark.parametrize("scopes", [["read"], []])
async def test_api_tokens(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    scopes: list[str],
) -> None:
    """A read token is refused; an unrestricted one of a superadmin still
    needs the owner's step-up."""
    admin = await _user(db_session, superadmin=True)
    raw, prefix, digest = generate_api_token()
    db_session.add(
        APIToken(
            name="t",
            token_hash=digest,
            prefix=prefix,
            user_id=admin.id,
            created_by_user_id=admin.id,
            scopes=scopes,
        )
    )
    await db_session.commit()
    headers = {"Authorization": f"Bearer {raw}"}
    target = await _user(db_session, mfa=True)
    body = {"stepup_password": _PW} if scopes else {}
    r = await client.post(_url(target), headers=headers, json=body)
    assert r.status_code == 403, r.text
    assert await _state(db_session, target) == _UNTOUCHED


# ── A stored factor the current key cannot decrypt ──────────────────────────


def _foreign() -> bytes:
    return Fernet(Fernet.generate_key()).encrypt(b"under-another-key")


@pytest.mark.asyncio
async def test_unreadable_factor_says_so(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    admin = await _user(db_session, superadmin=True)
    target = await _user(db_session, mfa=True)
    target.totp_secret_encrypted = _foreign()
    target.recovery_codes_encrypted = _foreign()
    await db_session.commit()

    for body in ({"code": "123456"}, {"recovery_code": "ABCD-EFGH"}):
        r = await client.post(
            "/api/v1/auth/login/mfa",
            json={"mfa_token": create_mfa_challenge_token(str(target.id)), **body},
        )
        assert r.status_code == 409, r.text
        assert "Reset second factor" in r.json()["detail"]
    await db_session.refresh(target)
    assert target.mfa_failed_count == 0 and target.failed_login_count == 0

    for path in ("disable", "recovery-codes/regenerate"):
        r = await client.post(
            f"/api/v1/auth/mfa/{path}",
            headers=_headers(target),
            json={"password": _USER_PW, "code": "123456"},
        )
        assert r.status_code == 409, r.text
    assert stepup_budget == []

    r = await client.post(_url(target), headers=_headers(admin), json={"stepup_password": _PW})
    assert r.status_code == 204, r.text
    assert await _state(db_session, target) == _CLEARED
