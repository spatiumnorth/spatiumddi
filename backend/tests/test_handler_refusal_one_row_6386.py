"""A handler that writes its own refusal row and answers 403 leaves only that
row: the central 403 handler adds no second one (#6386)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User

pytestmark = pytest.mark.asyncio


async def _user(
    db: AsyncSession, *, superadmin: bool = False, permissions: list[dict] | None = None
) -> tuple[uuid.UUID, dict[str, str]]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="Refused",
        hashed_password=hash_password("correct horse"),
        is_superadmin=superadmin,
    )
    if permissions:
        role = Role(name=f"r-{uuid.uuid4().hex[:6]}", description="", permissions=permissions)
        group = Group(name=f"g-{uuid.uuid4().hex[:6]}", description="")
        group.roles = [role]
        group.users = [u]
        db.add_all([role, group])
    db.add(u)
    await db.commit()
    return u.id, {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _rows(db: AsyncSession, user_id: uuid.UUID) -> list[tuple[str, str]]:
    res = await db.execute(select(AuditLog).where(AuditLog.user_id == user_id))
    return [(r.action, r.result) for r in res.scalars().all()]


@pytest.mark.parametrize(
    ("url", "body", "action"),
    [
        ("/api/v1/admin/agent-keys/reveal", {}, "agent_keys_reveal_denied"),
        ("/api/v1/settings/snmp/reveal-community", {}, "snmp_community_reveal_denied"),
    ],
)
async def test_refused_reveal_is_recorded_once(
    client: AsyncClient, db_session: AsyncSession, url: str, body: dict, action: str
) -> None:
    user_id, headers = await _user(db_session)

    resp = await client.post(url, headers=headers, json=body)

    assert resp.status_code == 403, resp.text
    assert await _rows(db_session, user_id) == [(action, "forbidden")]


async def test_refused_kubeconfig_reveal_is_recorded_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # Holds the route's appliance permission, so the refusal is the handler's.
    user_id, headers = await _user(
        db_session, permissions=[{"action": "admin", "resource_type": "appliance"}]
    )

    resp = await client.post(
        f"/api/v1/appliance/appliances/{uuid.uuid4()}/k8s/kubeconfig/reveal",
        headers=headers,
        json={},
    )

    assert resp.status_code == 403, resp.text
    assert await _rows(db_session, user_id) == [("appliance_kubeconfig_reveal_denied", "forbidden")]


async def test_refused_break_glass_is_recorded_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.api.v1.admin.feature_modules import BREAK_GLASS_PHRASE

    user_id, headers = await _user(db_session, superadmin=True)

    resp = await client.post(
        "/api/v1/admin/feature-modules/break-glass",
        headers=headers,
        json={"kind": "disable_module", "confirm_phrase": BREAK_GLASS_PHRASE, "password": "no"},
    )

    assert resp.status_code == 403, resp.text
    assert await _rows(db_session, user_id) == [("approvals.break_glass_denied", "forbidden")]
