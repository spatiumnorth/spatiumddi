"""#5430 — Edit Blocking List saves the list and its scope in one transaction.

The dialog used to send the list, then its scope; a refused scope (a view
another client deleted) left the list's changes stored.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSBlockList, DNSServerGroup, DNSView


async def _admin(db: AsyncSession, superadmin: bool = True) -> dict[str, str]:
    u = User(
        username=f"bl5430-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="bl5430",
        hashed_password=hash_password("password123"),
        is_superadmin=superadmin,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _setup(client: AsyncClient, db: AsyncSession):
    h = await _admin(db)
    g = DNSServerGroup(name=f"g5430-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    v = DNSView(name="v5430", group_id=g.id)
    db.add(v)
    await db.flush()
    r = await client.post(
        "/api/v1/dns/blocklists", json={"name": "l5430", "description": "before"}, headers=h
    )
    assert r.status_code == 201, r.text
    return h, r.json()["id"], g, v


async def _audit_count(db: AsyncSession) -> int:
    return await db.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "update")
    )


@pytest.mark.asyncio
async def test_refused_scope_stores_nothing(client: AsyncClient, db_session: AsyncSession) -> None:
    h, lid, _, _ = await _setup(client, db_session)
    r = await client.put(
        f"/api/v1/dns/blocklists/{lid}/edit",
        headers=h,
        json={
            "blocklist": {"description": "after", "enabled": False},
            "assignments": {"add_view_ids": [str(uuid.uuid4())]},
        },
    )
    assert r.status_code == 404, r.text
    assert "views not found" in r.json()["detail"]
    await db_session.rollback()
    bl = await db_session.get(DNSBlockList, uuid.UUID(lid))
    assert bl.description == "before"
    assert bl.enabled is True
    assert await _audit_count(db_session) == 0


@pytest.mark.asyncio
async def test_clean_edit_applies_both_and_audits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, lid, g, v = await _setup(client, db_session)
    r = await client.put(
        f"/api/v1/dns/blocklists/{lid}/edit",
        headers=h,
        json={
            "blocklist": {"description": "after"},
            "assignments": {"add_view_ids": [str(v.id)], "add_server_group_ids": [str(g.id)]},
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["description"] == "after"
    assert body["applied_view_ids"] == [str(v.id)]
    assert str(g.id) in body["applied_group_ids"]
    assert await _audit_count(db_session) == 2


@pytest.mark.asyncio
async def test_list_only_and_scope_only_edits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, lid, _, v = await _setup(client, db_session)
    url = f"/api/v1/dns/blocklists/{lid}/edit"
    r = await client.put(url, headers=h, json={"blocklist": {"description": "x"}})
    assert r.status_code == 200 and r.json()["description"] == "x"
    assert await _audit_count(db_session) == 1
    r = await client.put(url, headers=h, json={"assignments": {"add_view_ids": [str(v.id)]}})
    assert r.status_code == 200 and r.json()["applied_view_ids"] == [str(v.id)]
    assert await _audit_count(db_session) == 2


@pytest.mark.asyncio
async def test_edit_requires_superadmin(client: AsyncClient, db_session: AsyncSession) -> None:
    _, lid, _, _ = await _setup(client, db_session)
    h = await _admin(db_session, superadmin=False)
    r = await client.put(
        f"/api/v1/dns/blocklists/{lid}/edit", headers=h, json={"blocklist": {"description": "x"}}
    )
    assert r.status_code == 403, r.text
