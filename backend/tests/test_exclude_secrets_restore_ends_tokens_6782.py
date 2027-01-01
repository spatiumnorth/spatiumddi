"""#6782: a token that an "Exclude secrets" restore cleared is not called active.

An "Exclude secrets" archive holds the rows of the API tokens with a value in
place of each digest that no token hashes to. After a restore every one of them
gets a 401, and the console went on counting them: "3 API tokens are still
active" after the password change that the recovery recipe leads to, and
"Active" for each on the API Tokens page.
"""

from __future__ import annotations

import shutil
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.api_tokens.router import list_tokens
from app.api.v1.backup.router import _restore_note
from app.core.security import generate_api_token, hash_api_token
from app.models.auth import APIToken, User
from app.services.api_token_revocation import count_live_api_tokens
from app.services.backup import restore
from tests.test_api_token_revoke_1359 import _NEW, _OLD, _token
from tests.test_api_token_update_stepup import _PW, _budget  # noqa: F401
from tests.test_api_token_update_stepup import _user as _user_with_password
from tests.test_backup_leaves_out_sections_6582 import (  # noqa: F401
    _PASS,
    _Install,
    _RequestSession,
    install,
)
from tests.test_fix_m3_m4_auth_session import _bearer, _ensure_settings, _user

_needs_pg_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)

LIVE, BY_HAND = "nightly-script", "left-the-company"


async def _seed(db: AsyncSession) -> str:
    """A superadmin with a working token and one that a person revoked; the
    working one's value is returned."""
    owner = User(
        username="ops6782",
        email="ops6782@example.test",
        display_name="Ops",
        hashed_password="x",
        auth_source="local",
        is_superadmin=True,
    )
    db.add(owner)
    await db.flush()
    raws = {}
    for name in (LIVE, BY_HAND):
        raws[name], _prefix, digest = generate_api_token()
        db.add(
            APIToken(
                name=name,
                token_hash=digest,
                prefix=raws[name][:10],
                scope="user",
                user_id=owner.id,
                created_by_user_id=owner.id,
                is_active=name == LIVE,
            )
        )
    await db.commit()
    return raws[LIVE]


def _cleared() -> str:
    """What the scrub writes in place of a digest."""
    return f"scrubbed-{uuid.uuid4().hex}"


async def _restore(
    url: str, data: bytes, monkeypatch: pytest.MonkeyPatch, **kw: Any
) -> restore.RestoreOutcome:
    async def _no_safety_dump(_db: object) -> None:
        return None

    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _no_safety_dump)
    return await restore.apply_backup_restore(
        _RequestSession(),
        archive_bytes=data,
        passphrase=_PASS,
        confirmation_phrase=restore.CONFIRM_PHRASE,
        db_url=url,
        **kw,
    )


async def _after(url: str, raw: str) -> dict[str, Any]:
    """What the restored install says of the tokens: the list as its page gets
    it, the count Change Password prints, the stored flags, and whether the
    token that used to work still names a row."""
    engine = create_async_engine(url, poolclass=NullPool)
    try:
        async with AsyncSession(engine) as db:
            owner = (await db.execute(select(User).where(User.username == "ops6782"))).scalar_one()
            listed = {row.name: row for row in await list_tokens(db, owner)}
            return {
                "status": {name: row.status for name, row in listed.items()},
                "listed": listed,
                "live": await count_live_api_tokens(db, owner.id),
                "stored": dict(
                    (await db.execute(text("SELECT name, is_active FROM api_token"))).all()
                ),
                "matches": (
                    await db.execute(
                        select(APIToken.name).where(APIToken.token_hash == hash_api_token(raw))
                    )
                ).scalar_one_or_none(),
            }
    finally:
        await engine.dispose()


# ── a restore ─────────────────────────────────────────────────────────


@_needs_pg_tools
async def test_an_exclude_secrets_restore_leaves_no_token_active(
    install: _Install, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    raw = await _seed(install.db)
    data = await install.archive(exclude_secrets=True)
    await install.db.close()

    await _restore(install.url, data, monkeypatch)

    after = await _after(install.url, raw)
    assert after["matches"] is None, "the token was to be cleared"
    assert after["status"] == {LIVE: "revoked", BY_HAND: "revoked"}
    assert after["live"] == 0
    # What else asks for active tokens (the provider list, the expiry alert,
    # the security dashboard) reads the column.
    assert after["stored"] == {LIVE: False, BY_HAND: False}
    said = after["listed"][LIVE].blocked_reason
    assert "restore" in said and "Create a new token" in said


@_needs_pg_tools
async def test_a_cleared_token_that_an_archive_calls_active_is_settled_by_a_selective_restore(
    install: _Install, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """The ordinary archive of an install that restored an "Exclude secrets"
    one before this release. Those are plain SQL, so a selective restore meets
    such a row only this way."""
    raw = await _seed(install.db)
    await install.db.execute(
        update(APIToken).where(APIToken.name == LIVE).values(token_hash=_cleared())
    )
    await install.db.commit()
    data = await install.archive()
    await install.db.close()

    await _restore(install.url, data, monkeypatch, sections=["auth"])

    after = await _after(install.url, raw)
    assert after["stored"] == {LIVE: False, BY_HAND: False}


@_needs_pg_tools
async def test_an_ordinary_restore_leaves_the_tokens_as_they_were(
    install: _Install, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    raw = await _seed(install.db)
    data = await install.archive()
    await install.db.close()

    await _restore(install.url, data, monkeypatch)

    after = await _after(install.url, raw)
    assert after["matches"] == LIVE
    assert after["status"] == {LIVE: "active", BY_HAND: "revoked"}
    assert after["live"] == 1
    assert after["stored"] == {LIVE: True, BY_HAND: False}
    assert after["listed"][BY_HAND].blocked_reason == "The token was revoked."
    assert after["listed"][BY_HAND].cleared_by_restore is False


def test_the_result_says_to_create_new_tokens() -> None:
    note = _restore_note(
        restore.RestoreOutcome(
            manifest={"secrets_excluded": True},
            pre_restore_path=None,
            secrets_payload_keys=[],
            duration_ms=1,
        )
    )
    assert "every local password and API token is cleared" in note
    assert "create new API tokens" in note


# ── an install that restored one before this ──────────────────────────


async def test_a_token_an_earlier_restore_cleared_is_not_counted_or_listed_active(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Its row still says ``is_active``: nothing wrote it down then."""
    await _ensure_settings(db_session)
    user = await _user(db_session, password=_OLD, is_superadmin=True)
    cleared, working = await _token(db_session, user), await _token(db_session, user)
    cleared.token_hash = _cleared()
    await db_session.commit()
    headers = _bearer(user)

    rows = {r["id"]: r for r in (await client.get("/api/v1/api-tokens", headers=headers)).json()}
    row, other = rows[str(cleared.id)], rows[str(working.id)]
    assert {r["name"]: r["status"] for r in (row, other)} == {
        cleared.name: "revoked",
        working.name: "active",
    }
    assert (row["is_active"], row["cleared_by_restore"]) == (False, True)
    assert (other["is_active"], other["cleared_by_restore"]) == (True, False)
    one = (await client.get(f"/api/v1/api-tokens/{cleared.id}", headers=headers)).json()
    assert one == row

    changed = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": _OLD, "new_password": _NEW},
        headers=headers,
    )
    assert changed.json() == {"api_tokens_revoked": 0, "api_token_count": 1}


# ── bringing one back ─────────────────────────────────────────────────


async def test_a_cleared_token_cannot_be_re_enabled(
    client: AsyncClient, db_session: AsyncSession, _budget: dict[str, object]  # noqa: F811
) -> None:
    """It would read as active again and still get a 401."""
    owner, owners = await _user_with_password(db_session, superadmin=False)
    _admin, headers = await _user_with_password(db_session, superadmin=True)
    token = await _token(db_session, owner)
    token.token_hash, token.is_active = _cleared(), False
    await db_session.commit()
    body = {"is_active": True, "stepup_password": _PW}

    refused = await client.patch(f"/api/v1/api-tokens/{token.id}", headers=headers, json=body)

    assert refused.status_code == 422, refused.text
    assert "Create a new token instead" in refused.json()["detail"]
    await db_session.refresh(token)
    assert token.is_active is False
    # The rest of the token can still be put in order, and its owner is told
    # nothing a superadmin's refusal says.
    renamed = await client.patch(
        f"/api/v1/api-tokens/{token.id}", headers=headers, json={"name": "old"}
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["cleared_by_restore"] is True
    own = await client.patch(f"/api/v1/api-tokens/{token.id}", headers=owners, json=body)
    assert own.status_code == 403, own.text
