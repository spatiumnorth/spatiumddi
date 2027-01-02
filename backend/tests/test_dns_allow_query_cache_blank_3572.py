"""A blank ``allow_query_cache`` saves as the default, not as "nobody" (#3572).

An empty list renders ``allow-query-cache { none; }`` on BIND9, which refuses
recursion to every client, while the Options tab shows an empty box as the
default (localhost, localnets). Same rule as ``allow_recursion`` (#1817).
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DEFAULT_ALLOW_QUERY_CACHE, DNSServer, DNSServerGroup
from app.services.dns.agent_config import render_bundle_body


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"sa-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="sa",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    u.groups = []  # mark loaded — is_effective_superadmin walks .groups (#351)
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _group(db: AsyncSession) -> tuple[DNSServerGroup, DNSServer]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", is_recursive=True)
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver="bind9",
        host=f"h-{uuid.uuid4().hex[:6]}",
        port=53,
    )
    db.add(server)
    await db.flush()
    return group, server


@pytest.mark.asyncio
@pytest.mark.parametrize("blank", [[], [""], ["  "]])
async def test_blank_saves_as_the_default(
    client: AsyncClient, db_session: AsyncSession, blank: list[str]
) -> None:
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/options"
    r = await client.put(url, json={"allow_query_cache": ["10.1.0.0/28"]}, headers=headers)
    assert r.status_code == 200, r.text
    body = (await render_bundle_body(db_session, server)).body
    assert body["options"]["allow_query_cache"] == ["10.1.0.0/28"]
    r = await client.put(url, json={"allow_query_cache": blank}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["allow_query_cache"] == list(DEFAULT_ALLOW_QUERY_CACHE)
    body = (await render_bundle_body(db_session, server)).body
    # Back at the default, the key is not shipped at all, so the agent renders
    # no allow-query-cache statement and never ``{ none; }``.
    assert "allow_query_cache" not in body["options"]


@pytest.mark.asyncio
async def test_none_still_refuses_everyone(client: AsyncClient, db_session: AsyncSession) -> None:
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"allow_query_cache": ["none"]},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["allow_query_cache"] == ["none"]
    body = (await render_bundle_body(db_session, server)).body
    assert body["options"]["allow_query_cache"] == ["none"]
