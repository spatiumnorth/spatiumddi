"""Every text column of an audit row is made to fit where it is assigned.

A value somebody chose (a typed name, an object's name, a request path) that the
column cannot hold failed the INSERT, so the refusal it belonged to left no
row. The fit happens before the row hash is computed, and never on load, so
rows already stored keep their hash.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import permissions
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.services.audit_chain import canonical_json, hash_row, verify_chain

LONG = "n" * 300


@pytest.fixture(autouse=True)
def _open_throttles(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.stepup as stepup
    from app.api.v1.auth import router as auth_router

    async def _no(_value: object) -> bool:
        return False

    async def _claim(_user_id: object) -> str:
        return "claim"

    async def _settle(_user_id: object, _claim_id: str, *, wrong: bool) -> None:
        return None

    monkeypatch.setattr(auth_router, "login_rate_limited", _no)
    monkeypatch.setattr(stepup, "stepup_password_blocked", _no)
    monkeypatch.setattr(stepup, "claim_stepup_attempt", _claim)
    monkeypatch.setattr(stepup, "settle_stepup_attempt", _settle)


async def _user(
    db: AsyncSession, *, superadmin: bool = False, permissions_: list[dict] | None = None
) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name=f"User {tag}",
        hashed_password=hash_password("A-long-password-1!"),
        auth_source="local",
        is_superadmin=superadmin,
    )
    user.groups = []
    if permissions_:
        role = Role(name=f"r-{tag}", description="", permissions=permissions_)
        group = Group(name=f"g-{tag}", description="")
        group.roles = [role]
        user.groups = [group]
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _rows(db: AsyncSession, *where: Any) -> list[AuditLog]:
    db.expire_all()
    stmt = select(AuditLog).where(*where).order_by(AuditLog.seq)
    return list((await db.execute(stmt)).scalars().all())


@pytest.mark.asyncio
async def test_each_column_fits_and_the_chain_verifies(db_session: AsyncSession) -> None:
    long = "x" * 700
    db_session.add(
        AuditLog(
            user_display_name=f"a\n{long}",
            auth_source=long,
            source_ip=long,
            user_agent=long,
            action=long,
            resource_type=long,
            resource_id=long,
            resource_display="one\r\ntwo\x00three\ud800",
            request_id=long,
            result=long,
            error_detail="line one\nline\x00two",
        )
    )
    await db_session.commit()

    row = (await _rows(db_session))[0]
    assert row.user_display_name == "a " + "x" * 252 + "\u2026"
    assert len(row.resource_id) == 255
    assert (len(row.action), len(row.resource_type), len(row.result)) == (50, 100, 20)
    assert (len(row.auth_source), len(row.user_agent or ""), len(row.request_id or "")) == (
        255,
        500,
        64,
    )
    assert row.source_ip is None
    assert row.resource_display == "one  two three\ufffd"
    assert row.error_detail == "line one\nline\ufffdtwo"
    assert (await verify_chain(db_session)).ok


@pytest.mark.asyncio
async def test_a_stored_row_keeps_its_values_and_its_hash(db_session: AsyncSession) -> None:
    """A row an older release wrote, line breaks and all, is read as stored."""
    old = AuditLog(
        id=uuid.uuid4(),
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        auth_source="local",
        action="login",
        resource_type="user",
        result="failure",
    )
    values: dict[str, Any] = {
        "id": old.id,
        "timestamp": old.timestamp,
        "auth_source": "local",
        "action": "login",
        "resource_type": "user",
        "resource_id": "",
        "resource_display": "nobody\n.\n.",
        "user_display_name": "nobody\n.\n.",
        "result": "failure",
    }
    # Set past the validators, as the older model did.
    for key, value in values.items():
        old.__dict__[key] = value
    stored_hash = hash_row(None, canonical_json(old))
    await db_session.execute(insert(AuditLog.__table__).values(**values, row_hash=stored_hash))
    await db_session.commit()
    db_session.add(
        AuditLog(
            user_display_name="next",
            action="create",
            resource_type="subnet",
            resource_id="1",
            resource_display="10.0.0.0/24",
        )
    )
    await db_session.commit()

    first, second = await _rows(db_session)
    assert first.user_display_name == "nobody\n.\n."
    assert first.row_hash == stored_hash
    assert hash_row(None, canonical_json(first)) == stored_hash
    assert second.prev_hash == stored_hash
    result = await verify_chain(db_session)
    assert result.ok and result.rows_checked == 2


@pytest.mark.asyncio
async def test_refused_sign_in_with_a_very_long_name_is_recorded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await client.post("/api/v1/auth/login", json={"username": LONG, "password": "x"})

    assert r.status_code == 401, r.text
    (row,) = await _rows(db_session, AuditLog.action == "login")
    assert row.result == "failure"
    assert row.user_display_name == "n" * 254 + "\u2026"


@pytest.mark.asyncio
async def test_refused_role_and_group_with_very_long_names_are_recorded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(
        db_session,
        permissions_=[
            {"action": "admin", "resource_type": "role"},
            {"action": "admin", "resource_type": "group"},
        ],
    )
    wildcard = [{"action": "*", "resource_type": "*"}]
    star = Role(name="star", description="", permissions=wildcard)
    db_session.add(star)
    await db_session.commit()

    r = await client.post(
        "/api/v1/roles",
        headers=headers,
        json={"name": LONG, "description": "x", "permissions": wildcard},
    )
    assert r.status_code == 403, r.text
    r = await client.post(
        "/api/v1/groups",
        headers=headers,
        json={"name": LONG, "description": "x", "role_ids": [str(star.id)]},
    )
    assert r.status_code == 403, r.text

    rows = await _rows(db_session, AuditLog.result == "denied")
    assert [(x.resource_type, len(x.resource_id)) for x in rows] == [("role", 255), ("group", 255)]


@pytest.mark.asyncio
async def test_refused_step_up_with_very_long_names_is_recorded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session, superadmin=True)

    r = await client.post(
        "/api/v1/users",
        headers=headers,
        json={
            "username": LONG,
            "email": "long@example.test",
            "display_name": "x",
            "password": "Another-long-password-2!",
            "is_superadmin": True,
        },
    )

    assert r.status_code == 403, r.text
    (row,) = await _rows(db_session, AuditLog.result == "denied")
    assert (row.resource_type, row.error_detail) == ("user", "stepup_missing")


@pytest.mark.asyncio
async def test_a_denial_row_that_cannot_be_written_leaves_the_fallback_row(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = await _user(db_session, permissions_=[{"action": "admin", "resource_type": "role"}])
    # NOT NULL: the handler's own row fails at commit, whatever the reason.
    monkeypatch.setattr(permissions, "AuditLog", lambda **kw: AuditLog(**{**kw, "action": None}))

    r = await client.post(
        "/api/v1/roles",
        headers=headers,
        json={"name": "wide", "permissions": [{"action": "*", "resource_type": "*"}]},
    )

    assert r.status_code == 403, r.text
    (row,) = await _rows(db_session, AuditLog.result == "denied")
    assert (row.resource_type, row.resource_id) == ("endpoint", "/api/v1/roles")


@pytest.mark.asyncio
async def test_a_refused_agent_path_is_cleaned_and_shortened(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.core.denial_audit import reset_agent_refusals

    reset_agent_refusals()
    segment = "%3C!here%3E%20*b*%20%5Bx%5D(y)" + "z" * 600

    r = await client.post(f"/api/v1/dns/agents/ops/{segment}/ack", json={})

    assert r.status_code == 401, r.text
    (row,) = await _rows(db_session, AuditLog.action == "dns.agent.auth_refused")
    assert row.resource_display.startswith("POST /api/v1/dns/agents/ops/__here___b___x__y_zz")
    assert len(row.resource_display) == len("POST ") + 200
