"""#5662 -- the template schemas validate ``ddns_domain_override`` like the subnet's.

A template stamps the value onto subnets, whose own update refuses anything
that is not an FQDN, so a template must not store free text there.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"td-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="TD",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _body(**extra: object) -> dict[str, object]:
    return {"name": f"tpl-{uuid.uuid4().hex[:6]}", "applies_to": "subnet", **extra}


@pytest.mark.asyncio
async def test_create_refuses_bad_ddns_domain(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _headers(db_session)
    bad = await client.post(
        "/api/v1/ipam/templates",
        headers=hdr,
        json=_body(ddns_domain_override="not a domain!"),
    )
    assert bad.status_code == 422
    good = await client.post(
        "/api/v1/ipam/templates",
        headers=hdr,
        json=_body(ddns_domain_override="corp.example.com"),
    )
    assert good.status_code in (200, 201), good.text


@pytest.mark.asyncio
async def test_update_refuses_bad_ddns_domain(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _headers(db_session)
    made = await client.post("/api/v1/ipam/templates", headers=hdr, json=_body())
    assert made.status_code in (200, 201), made.text
    url = f"/api/v1/ipam/templates/{made.json()['id']}"
    bad = await client.put(url, headers=hdr, json={"ddns_domain_override": "bad domain!"})
    assert bad.status_code == 422
    ok = await client.put(url, headers=hdr, json={"ddns_domain_override": "corp.example.com"})
    assert ok.status_code == 200, ok.text
