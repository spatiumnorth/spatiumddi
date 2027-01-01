"""Upper and lower case in an external user's name.

RADIUS and TACACS+ return no identifier for a person, so the key is the name
typed at the sign-in form, and a directory such as Active Directory takes it
in any letter case: every spelling is one person. And no new account, of any
external provider type, takes a name an account already has in another case.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.api.v1.auth.router as auth_router
import app.services.mfa_enrol_stepup as stepup
from app.core.auth.name_fold import person_key, taken_key
from app.core.auth.user_sync import ExternalAuthResult, ExternalSyncRejected, sync_external_user
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, User
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from app.models.base import Base

NAME_KEYED = ["radius", "tacacs"]
#: Names a full case folding holds equal and a directory need not.
LOOK_ALIKES = [
    ("strau\u00df", "strauss"),
    ("STRAUSS", "strau\u00df"),
    ("al\u0131", "ali"),
    ("\u0130lkay", "ilkay"),
    ("\u017fam", "sam"),
]
PASSWORD = "directory-password"


async def _provider(db: AsyncSession, ptype: str, *, auto_create: bool = True) -> AuthProvider:
    group = Group(name=f"g-{uuid.uuid4().hex[:8]}", description="")
    db.add(group)
    await db.flush()
    provider = AuthProvider(
        name=f"{ptype}-{uuid.uuid4().hex[:8]}",
        type=ptype,
        is_enabled=True,
        config={},
        auto_create_users=auto_create,
        auto_update_users=True,
    )
    db.add(provider)
    await db.flush()
    db.add(
        AuthGroupMapping(
            provider_id=provider.id, external_group="staff", internal_group_id=group.id
        )
    )
    await db.commit()
    return provider


def _typed(provider: AuthProvider, name: str) -> ExternalAuthResult:
    """What ``radius.py`` / ``tacacs.py`` return for ``name``."""
    return ExternalAuthResult(
        external_id=f"{provider.id}:{name}",
        username=name,
        display_name=name,
        groups=["staff"],
    )


def _subject(external_id: str, username: str) -> ExternalAuthResult:
    return ExternalAuthResult(
        external_id=external_id, username=username, display_name=username, groups=["staff"]
    )


def _directory(monkeypatch: pytest.MonkeyPatch, ptype: str) -> None:
    """A server that takes any letter case of ``kim`` / ``admin``."""

    def authenticate(provider: AuthProvider, username: str, password: str):
        if password != PASSWORD:
            return None
        return _typed(provider, username)

    _, error = auth_router._PASSWORD_AUTH_DISPATCH[ptype]
    monkeypatch.setitem(auth_router._PASSWORD_AUTH_DISPATCH, ptype, (authenticate, error))


async def _login(client: AsyncClient, name: str):
    return await client.post("/api/v1/auth/login", json={"username": name, "password": PASSWORD})


async def _account(
    db: AsyncSession,
    provider: AuthProvider | None,
    name: str,
    *,
    external_id: str | None = None,
    active: bool = True,
    age_days: int = 0,
    auth_source: str | None = None,
) -> User:
    user = User(
        username=name,
        email="",
        display_name=name,
        hashed_password=None,
        auth_source=auth_source or (provider.type if provider else "local"),
        auth_provider_id=provider.id if provider else None,
        external_id=external_id,
        is_active=active,
        created_at=datetime.now(UTC) - timedelta(days=age_days),
    )
    db.add(user)
    await db.commit()
    return user


async def _admin_headers(db: AsyncSession) -> dict[str, str]:
    admin = User(
        username=f"root-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Root",
        hashed_password=hash_password("pw-spelling"),
        is_superadmin=True,
    )
    db.add(admin)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}


async def _count(db: AsyncSession, name: str) -> int:
    names = (await db.execute(select(User.username))).scalars().all()
    return sum(1 for n in names if taken_key(n) == taken_key(name))


async def _refusal(db: AsyncSession, provider: AuthProvider, result) -> ExternalSyncRejected:
    """The refusal, with the named account's id read before the rollback."""
    with pytest.raises(ExternalSyncRejected) as exc:
        await sync_external_user(db, provider, result)
    refused = exc.value
    refused.account_id = refused.user.id if refused.user else None
    await db.rollback()
    await db.refresh(provider)
    return refused


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_a_disabled_account_refuses_every_spelling(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, ptype: str
) -> None:
    await _provider(db_session, ptype)
    _directory(monkeypatch, ptype)
    headers = await _admin_headers(db_session)

    assert (await _login(client, "kim")).status_code == 200
    kim = (await db_session.execute(select(User).where(User.username == "kim"))).scalar_one()
    resp = await client.put(f"/api/v1/users/{kim.id}", headers=headers, json={"is_active": False})
    assert resp.status_code == 200

    for spelling in ("kim", "Kim", "KIM", "kIm"):
        resp = await _login(client, spelling)
        assert resp.status_code == 403, spelling
        assert resp.json() == {"detail": "Account disabled"}
    assert await _count(db_session, "kim") == 1
    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action == "login", AuditLog.result == "failure")
            )
        )
        .scalars()
        .all()
    )
    assert {r.resource_id for r in rows} == {str(kim.id)}
    assert {r.new_value["reason"] for r in rows} == {"account_disabled"}


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_another_spelling_is_the_same_account_and_keeps_its_name(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, ptype: str
) -> None:
    provider = await _provider(db_session, ptype)
    provider_id = provider.id
    _directory(monkeypatch, ptype)

    assert (await _login(client, "Kim")).status_code == 200
    resp = await _login(client, "KIM")
    assert resp.status_code == 200
    me = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {resp.json()['access_token']}"}
    )
    assert me.json()["username"] == "Kim"
    assert me.json()["display_name"] == "Kim"
    db_session.expire_all()
    (only,) = (
        await db_session.execute(select(User).where(User.auth_provider_id == provider_id))
    ).scalars()
    # The stored key keeps the first spelling, as a release that compares
    # exactly expects.
    assert only.external_id == f"{only.auth_provider_id}:Kim"


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_duplicates_use_the_oldest_whatever_is_typed(
    db_session: AsyncSession, ptype: str
) -> None:
    p = await _provider(db_session, ptype)
    oldest = await _account(db_session, p, "KIM", external_id=f"{p.id}:KIM", age_days=30)
    await _account(db_session, p, "kim", external_id=f"{p.id}:kim", age_days=1)

    for spelling in ("kim", "Kim", "KIM"):
        user = await sync_external_user(db_session, p, _typed(p, spelling))
        assert user.id == oldest.id, spelling
        await db_session.commit()


@pytest.mark.parametrize("disabled", ["oldest", "newest"])
@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_duplicates_with_a_disabled_one_are_refused(
    db_session: AsyncSession, ptype: str, disabled: str
) -> None:
    p = await _provider(db_session, ptype)
    old = await _account(
        db_session,
        p,
        "kim",
        external_id=f"{p.id}:kim",
        age_days=30,
        active=disabled != "oldest",
    )
    new = await _account(
        db_session, p, "Kim", external_id=f"{p.id}:Kim", active=disabled != "newest"
    )
    target = old if disabled == "oldest" else new
    target_id, target_name = target.id, target.username

    for spelling in ("kim", "Kim", "kIM"):
        exc = await _refusal(db_session, p, _typed(p, spelling))
        assert exc.reason == "account_disabled", spelling
        assert exc.account_id == target_id
        assert exc.audit == {"disabled_accounts": [target_name]}


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.parametrize("stored", ["KSmith", "Åsa Öberg", "MÜLLER", "ΝΙΚΟΣ"])
@pytest.mark.asyncio
async def test_an_old_row_is_found_by_comparison(
    db_session: AsyncSession, ptype: str, stored: str
) -> None:
    p = await _provider(db_session, ptype)
    row = await _account(db_session, p, stored, external_id=f"{p.id}:{stored}")
    typed = {
        "KSmith": "ksmith",
        "Åsa Öberg": "åsa öberg",
        "MÜLLER": "müller",
        "ΝΙΚΟΣ": "νικος",
    }[stored]

    user = await sync_external_user(db_session, p, _typed(p, typed))

    assert user.id == row.id
    assert user.username == stored


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_a_precreated_account_is_claimed_under_any_spelling(
    db_session: AsyncSession, ptype: str
) -> None:
    p = await _provider(db_session, ptype, auto_create=False)
    pending = await _account(db_session, p, "KSmith")

    user = await sync_external_user(db_session, p, _typed(p, "ksmith"))

    assert user.id == pending.id
    assert user.external_id == f"{p.id}:ksmith"


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_a_disabled_precreated_account_refuses_every_spelling(
    db_session: AsyncSession, ptype: str
) -> None:
    p = await _provider(db_session, ptype)
    await _account(db_session, p, "KSmith", active=False)

    assert (await _refusal(db_session, p, _typed(p, "ksmith"))).reason == "account_disabled"
    assert await _count(db_session, "ksmith") == 1


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_an_account_without_a_provider(
    db_session: AsyncSession, ptype: str, active: bool
) -> None:
    p = await _provider(db_session, ptype)
    legacy = await _account(
        db_session,
        None,
        "KSmith",
        external_id=f"{p.id}:KSmith",
        auth_source=ptype,
        active=active,
    )
    legacy_id = legacy.id

    exc = await _refusal(db_session, p, _typed(p, "ksmith"))

    assert exc.reason == ("account_link_required" if active else "account_disabled")
    assert exc.account_id == legacy_id
    assert await _count(db_session, "ksmith") == 1


@pytest.mark.parametrize("ptype", ["radius", "tacacs", "ldap", "oidc", "saml"])
@pytest.mark.parametrize("name", ["Admin", "ADMIN"])
@pytest.mark.asyncio
async def test_no_new_account_beside_a_local_one(
    db_session: AsyncSession, ptype: str, name: str
) -> None:
    local = User(
        username="admin",
        email="admin@example.com",
        display_name="Administrator",
        hashed_password=hash_password("x-local-pw"),
        is_superadmin=True,
    )
    db_session.add(local)
    await db_session.commit()
    local_id = local.id
    p = await _provider(db_session, ptype)
    result = _typed(p, name) if ptype in NAME_KEYED else _subject(f"sub-{name}", name)

    exc = await _refusal(db_session, p, result)

    assert exc.reason == "username_collision"
    assert exc.account_id == local_id
    assert exc.audit == {"existing_account": "admin"}
    assert await _count(db_session, "admin") == 1


@pytest.mark.parametrize("ptype", ["radius", "tacacs", "ldap", "oidc", "saml"])
@pytest.mark.asyncio
async def test_an_existing_look_alike_still_signs_in(db_session: AsyncSession, ptype: str) -> None:
    await _account(db_session, None, "kim")
    p = await _provider(db_session, ptype)
    key = f"{p.id}:Kim" if ptype in NAME_KEYED else "sub-kim"
    twin = await _account(db_session, p, "Kim", external_id=key)
    result = _typed(p, "Kim") if ptype in NAME_KEYED else _subject(key, "Kim")

    assert (await sync_external_user(db_session, p, result)).id == twin.id


@pytest.mark.parametrize("ptype", ["ldap", "oidc", "saml"])
@pytest.mark.asyncio
async def test_other_keys_are_compared_exactly(db_session: AsyncSession, ptype: str) -> None:
    """A DN, ``sub`` or NameID in another case is another subject."""
    p = await _provider(db_session, ptype)
    first = await sync_external_user(db_session, p, _subject("Sub-1", "kim"))
    await db_session.commit()
    first_id = first.id

    other = await sync_external_user(db_session, p, _subject("sub-1", "lee"))

    assert other.id != first_id


@pytest.mark.parametrize("ptype", ["ldap", "oidc", "saml"])
@pytest.mark.asyncio
async def test_a_precreated_account_of_another_type_takes_its_exact_name(
    db_session: AsyncSession, ptype: str
) -> None:
    p = await _provider(db_session, ptype)
    pending = await _account(db_session, p, "KSmith")
    pending_id = pending.id

    exc = await _refusal(db_session, p, _subject("sub-k", "ksmith"))

    assert exc.reason == "username_collision"
    assert exc.account_id == pending_id
    assert "waiting for its first sign-in" in exc.detail
    assert exc.audit == {"existing_account": "KSmith"}


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_two_first_sign_ins_under_two_spellings_make_one_account(
    db_session: AsyncSession, ptype: str
) -> None:
    p = await _provider(db_session, ptype)
    sessions = async_sessionmaker(db_session.bind, expire_on_commit=False)

    async with sessions() as one, sessions() as two:
        first = await sync_external_user(one, p, _typed(p, "kim"))
        second = asyncio.create_task(sync_external_user(two, p, _typed(p, "KIM")))
        await asyncio.sleep(0.5)
        assert not second.done(), "the second sign-in did not wait for the first"
        await one.commit()
        user = await asyncio.wait_for(second, 10)
        await two.commit()
        assert user.id == first.id

    assert await _count(db_session, "kim") == 1


@pytest.mark.parametrize("name", ["KIM", "Kim"])
@pytest.mark.parametrize("ptype", [None, "radius", "ldap"])
@pytest.mark.asyncio
async def test_an_administrator_cannot_create_a_second_spelling(
    client: AsyncClient, db_session: AsyncSession, ptype: str | None, name: str
) -> None:
    await _account(db_session, None, "kim")
    provider = await _provider(db_session, ptype) if ptype else None
    headers = await _admin_headers(db_session)
    body: dict[str, object] = {
        "username": name,
        "email": f"{uuid.uuid4().hex[:8]}@example.com",
        "display_name": "Kim",
    }
    if provider is None:
        body["password"] = "A-long-enough-passphrase-41"
    else:
        body["auth_provider_id"] = str(provider.id)

    resp = await client.post("/api/v1/users", headers=headers, json=body)

    assert resp.status_code == 409, resp.text
    assert "'kim' exists" in resp.json()["detail"]
    assert await _count(db_session, "kim") == 1


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_a_link_cannot_give_one_person_a_second_account(
    client: AsyncClient, db_session: AsyncSession, ptype: str
) -> None:
    p = await _provider(db_session, ptype)
    await _account(db_session, p, "kim", external_id=f"{p.id}:kim")
    other = await _account(
        db_session, None, "Kim", external_id="x:Kim", auth_source=ptype, age_days=3
    )
    headers = await _admin_headers(db_session)

    resp = await client.post(
        f"/api/v1/users/{other.id}/link-provider",
        headers=headers,
        json={"auth_provider_id": str(p.id)},
    )

    assert resp.status_code == 409, resp.text
    assert "'kim' is already this person" in resp.json()["detail"]
    count = await db_session.scalar(
        select(func.count()).select_from(User).where(User.auth_provider_id == p.id)
    )
    assert count == 1


@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_the_password_step_up_accepts_the_accounts_other_spelling(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, ptype: str
) -> None:
    p = await _provider(db_session, ptype)
    # Pre-created as ``Kim``; the first sign-in typed ``kim``.
    user = await _account(db_session, p, "Kim", external_id=f"{p.id}:kim")

    def authenticate(provider: AuthProvider, username: str, password: str):
        return _typed(provider, username)

    _, error = stepup._PASSWORD_AUTH[ptype]
    monkeypatch.setitem(stepup._PASSWORD_AUTH, ptype, (authenticate, error))

    outcome = await stepup._verify_provider_password(user, p, PASSWORD)

    assert outcome is stepup.ReauthOutcome.OK


@pytest.mark.parametrize("encoding", ["UTF8", "SQL_ASCII"])
@pytest.mark.asyncio
async def test_on_a_database_that_folds_a_to_z_only(
    db_session: AsyncSession, encoding: str
) -> None:
    """An appliance's database has ctype "C": ``lower()`` leaves ``Ü`` alone."""
    url = db_session.bind.url
    name = f"{url.database}_ctype_c"
    admin = create_async_engine(url, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        await conn.execute(
            text(
                f"CREATE DATABASE \"{name}\" TEMPLATE template0 ENCODING '{encoding}' "
                "LC_COLLATE 'C' LC_CTYPE 'C'"
            )
        )
    engine = create_async_engine(url.set(database=name))
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as db:
            assert await db.scalar(text("SELECT lower('M\u00dcLLER') <> 'm\u00fcller'"))
            p = await _provider(db, "radius")
            row = await _account(db, p, "M\u00dcLLER", external_id=f"{p.id}:M\u00dcLLER")
            await _account(db, None, "J\u00fcrgen")
            if encoding == "UTF8":
                # Stored outside ASCII, typed in it: the Kelvin sign, long s.
                kelvin = await _account(db, p, "\u212aay", external_id=f"{p.id}:\u212aay")
                await _account(db, None, "\u017fam")
                assert (await sync_external_user(db, p, _typed(p, "kay"))).id == kelvin.id
                await db.commit()
                with pytest.raises(ExternalSyncRejected) as long_s:
                    await sync_external_user(db, p, _typed(p, "sam"))
                assert long_s.value.reason == "username_collision"
                await db.rollback()
                await db.refresh(p)

            found = await sync_external_user(db, p, _typed(p, "m\u00fcller"))
            assert found.id == row.id
            await db.commit()

            with pytest.raises(ExternalSyncRejected) as exc:
                await sync_external_user(db, p, _typed(p, "J\u00dcRGEN"))
            assert exc.value.reason == "username_collision"
    finally:
        await engine.dispose()
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        await admin.dispose()


def test_person_key() -> None:
    assert person_key("KIM") == person_key("kim") == "kim"
    assert person_key("A\u030asa") == person_key("\u00e5SA")
    greek_upper = "\u039d\u0399\u039a\u039f\u03a3"
    assert person_key(greek_upper) == person_key("\u03bd\u03b9\u03ba\u03bf\u03c2")
    assert person_key("kim\u00b2") != person_key("kim2")
    for one, other in LOOK_ALIKES:
        assert person_key(one) != person_key(other), (one, other)
        assert taken_key(one) == taken_key(other), (one, other)


def test_one_person_is_always_one_taken_name() -> None:
    """``taken_key`` is the wider of the two for every character."""
    for point in range(0x110000):
        if not 0xD800 <= point < 0xE000:
            char = chr(point)
            assert taken_key(person_key(char)) == taken_key(char), hex(point)


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("stored,typed", LOOK_ALIKES)
@pytest.mark.parametrize("ptype", NAME_KEYED)
@pytest.mark.asyncio
async def test_a_look_alike_name_is_another_person(
    db_session: AsyncSession, ptype: str, stored: str, typed: str, active: bool
) -> None:
    """Not signed in to the account, and given none beside it."""
    p = await _provider(db_session, ptype)
    held = await _account(db_session, p, stored, external_id=f"{p.id}:{stored}", active=active)
    held_id = held.id

    exc = await _refusal(db_session, p, _typed(p, typed))

    assert exc.reason == "username_collision"
    assert exc.account_id == held_id
    assert await _count(db_session, stored) == 1
