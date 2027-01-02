"""A tenant user gets the running version, and nothing else from it (#6317)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token
from app.models.audit import AuditLog
from app.models.auth import APIToken
from app.models.settings import PlatformSettings
from tests._tenancy_helpers import get, make_side, make_user, reset_scope

pytestmark = pytest.mark.asyncio


async def test_tenant_user_gets_the_version_and_nothing_more(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "version", "1.1.0")
    monkeypatch.setattr(settings, "appliance_mode", True)
    monkeypatch.setattr(settings, "appliance_version", "1.1.0")
    monkeypatch.setattr(settings, "appliance_hostname", "node-a")
    db_session.add(
        PlatformSettings(
            id=1,
            latest_version="9.9.9",
            latest_release_url="https://example.test/release",
            latest_check_error="HTTP 500",
        )
    )
    side = await make_side(db_session, "Acme")
    ordinary = await make_user(db_session)
    await db_session.commit()
    user_id, headers = side.user.id, side.headers
    other = {"Authorization": f"Bearer {create_access_token(str(ordinary.id))}"}
    raw, prefix, token_hash = generate_api_token()
    db_session.add(
        APIToken(
            name="t",
            token_hash=token_hash,
            prefix=prefix,
            user_id=user_id,
            created_by_user_id=user_id,
        )
    )
    await db_session.commit()
    token_headers = {"Authorization": f"Bearer {raw}"}

    for credential in (headers, token_headers):
        body = (await get(client, db_session, "/api/v1/version", credential)).json()
        assert body == {
            "product": "SpatiumDDI",
            "api_level": 1,
            "restricted": False,
            "version": "1.1.0",
            "latest_version": None,
            "update_available": False,
            "latest_release_url": None,
            "latest_checked_at": None,
            "release_check_enabled": False,
            "latest_check_error": None,
            "latest_check_error_kind": None,
            "appliance_mode": False,
            "appliance_version": None,
            "appliance_hostname": None,
        }
    reset_scope(db_session)
    denied = select(AuditLog).where(AuditLog.user_id == user_id, AuditLog.result == "denied")
    assert (await db_session.execute(denied)).scalars().all() == []

    full = (await get(client, db_session, "/api/v1/version", other)).json()
    assert full["latest_version"] == "9.9.9"
    assert full["appliance_hostname"] == "node-a"
    reset_scope(db_session)
    anonymous = (await client.get("/api/v1/version")).json()
    assert (anonymous["restricted"], anonymous["version"]) == (True, "restricted")
