"""A refusal made while authenticating a tenant user, or a bound token, leaves
a ``denied`` audit row (#6316)."""

from __future__ import annotations

import json
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.tenant_binding import TENANT_REFUSED_DETAIL
from app.core.security import create_access_token, generate_api_token
from app.models.audit import AuditLog
from app.models.auth import APIToken
from tests._tenancy_helpers import get, make_side, make_user, reset_scope, send

pytestmark = pytest.mark.asyncio


async def _denied(db: AsyncSession, user_id: uuid.UUID) -> list[AuditLog]:
    reset_scope(db)
    res = await db.execute(
        select(AuditLog).where(AuditLog.user_id == user_id, AuditLog.result == "denied")
    )
    return list(res.scalars().all())


async def _token(db: AsyncSession, user_id: uuid.UUID, **kw: object) -> tuple[str, dict[str, str]]:
    raw, prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name="t",
            token_hash=token_hash,
            prefix=prefix,
            user_id=user_id,
            created_by_user_id=user_id,
            **kw,
        )
    )
    await db.commit()
    return raw, {"Authorization": f"Bearer {raw}"}


@pytest.mark.parametrize("credential", ["session", "api_token"])
async def test_tenant_refusal_writes_one_denied_row(
    client: AsyncClient, db_session: AsyncSession, credential: str
) -> None:
    side = await make_side(db_session, "Acme")
    user_id = side.user.id
    headers = side.headers
    raw = None
    if credential == "api_token":
        raw, headers = await _token(db_session, user_id)

    resp = await get(client, db_session, "/api/v1/users", headers)

    assert resp.status_code == 403
    assert resp.json() == {"detail": TENANT_REFUSED_DETAIL}
    rows = await _denied(db_session, user_id)
    assert [(r.action, r.resource_type, r.resource_display) for r in rows] == [
        ("read", "endpoint", "GET /api/v1/users")
    ]
    assert rows[0].error_detail == TENANT_REFUSED_DETAIL
    # Nothing of the credential is stored.
    stored = json.dumps({c.key: str(getattr(rows[0], c.key)) for c in AuditLog.__table__.columns})
    assert (raw or headers["Authorization"].split()[1]) not in stored


async def test_refused_tenant_write_and_refused_ipam_route_are_one_row_each(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    side = await make_side(db_session, "Acme")
    user_id, subnet_id, headers = side.user.id, side.subnet.id, side.headers

    first = await send(client, db_session, "POST", "/api/v1/webhooks", headers, json={})
    second = await get(
        client, db_session, f"/api/v1/ipam/subnets/{subnet_id}/dns-sync/summary", headers
    )

    assert (first.status_code, second.status_code) == (403, 403)
    rows = await _denied(db_session, user_id)
    assert sorted(r.resource_display for r in rows) == [
        f"GET /api/v1/ipam/subnets/{subnet_id}/dns-sync/summary",
        "POST /api/v1/webhooks",
    ]


async def test_tenant_refused_by_a_grant_is_not_recorded_twice(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    side = await make_side(db_session, "Acme")
    reader = await make_user(
        db_session,
        tenant=side.tenant,
        permissions=[{"action": "read", "resource_type": "subnet"}],
        group_name="Readers",
    )
    await db_session.commit()
    user_id = reader.id
    headers = {"Authorization": f"Bearer {create_access_token(str(user_id))}"}

    resp = await send(
        client, db_session, "POST", "/api/v1/ipam/spaces", headers, json={"name": "nope"}
    )

    assert resp.status_code == 403
    assert len(await _denied(db_session, user_id)) == 1


async def test_bound_token_refusal_writes_one_denied_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session, superadmin=True)
    user_id = user.id
    _, headers = await _token(
        db_session,
        user_id,
        resource_grants=[
            {"action": "read", "resource_type": "subnet", "resource_id": str(uuid.uuid4())}
        ],
    )

    resp = await get(client, db_session, "/api/v1/users", headers)

    assert resp.status_code == 403
    assert "restricted to specific subnets" in resp.json()["detail"]
    rows = await _denied(db_session, user_id)
    assert [r.resource_display for r in rows] == ["GET /api/v1/users"]


@pytest.mark.parametrize("state", ["disabled", "password_change"])
async def test_account_state_refusal_still_writes_no_row(
    client: AsyncClient, db_session: AsyncSession, state: str
) -> None:
    side = await make_side(db_session, "Acme")
    user_id, headers = side.user.id, side.headers
    if state == "disabled":
        side.user.is_active = False
    else:
        side.user.force_password_change = True
    await db_session.commit()

    resp = await get(client, db_session, "/api/v1/users", headers)

    assert resp.status_code == 403
    assert await _denied(db_session, user_id) == []


async def test_an_admin_reads_the_row_and_the_tenant_user_cannot(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    side = await make_side(db_session, "Acme")
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    user_id, headers = side.user.id, side.headers
    admin_headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}
    await get(client, db_session, "/api/v1/users", headers)

    listed = await get(client, db_session, "/api/v1/audit?result=denied", admin_headers)
    own = await get(client, db_session, "/api/v1/audit?result=denied", headers)

    assert listed.status_code == 200, listed.text
    assert "GET /api/v1/users" in [i["resource_display"] for i in listed.json()["items"]]
    assert own.status_code == 403
    assert len(await _denied(db_session, user_id)) == 2  # the users list, then the log
