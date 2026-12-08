"""POST /conformity/policies/{id}/clone (#5419)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.conformity import ConformityPolicy


async def _user(db, *, superadmin: bool) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"u-{tag}@t.io",
        display_name="u",
        hashed_password=hash_password("password123"),
        is_superadmin=superadmin,
    )
    user.groups = []
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _builtin(db) -> ConformityPolicy:
    p = ConformityPolicy(
        name="HIPAA subnets must be in a dedicated VRF",
        framework="HIPAA",
        severity="critical",
        target_kind="subnet",
        target_filter={"classification": "hipaa_phi"},
        check_kind="has_field",
        check_args={"field": "vrf_id"},
        is_builtin=True,
        enabled=True,
    )
    db.add(p)
    await db.commit()
    return p


@pytest.mark.asyncio
async def test_clone_builtin_makes_editable_disabled_copy(client: AsyncClient, db_session) -> None:
    src = await _builtin(db_session)
    auth_headers = await _user(db_session, superadmin=True)
    r = await client.post(f"/api/v1/conformity/policies/{src.id}/clone", headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["id"] != str(src.id)
    assert body["is_builtin"] is False
    assert body["enabled"] is False
    assert body["name"] == f"Copy of {src.name}"
    assert body["check_args"] == {"field": "vrf_id"}
    assert body["target_filter"] == {"classification": "hipaa_phi"}
    # The copy takes an identity edit the built-in refuses.
    r = await client.patch(
        f"/api/v1/conformity/policies/{body['id']}",
        json={"check_args": {"field": "other"}},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == "conformity_policy",
                    AuditLog.resource_id == body["id"],
                )
            )
        )
        .scalars()
        .all()
    )
    assert any((a.new_value or {}).get("cloned_from") == str(src.id) for a in audit)


@pytest.mark.asyncio
async def test_clone_accepts_name_and_404s(client: AsyncClient, db_session) -> None:
    src = await _builtin(db_session)
    auth_headers = await _user(db_session, superadmin=True)
    r = await client.post(
        f"/api/v1/conformity/policies/{src.id}/clone",
        json={"name": "Mine"},
        headers=auth_headers,
    )
    assert r.status_code == 201 and r.json()["name"] == "Mine"
    r = await client.post(
        "/api/v1/conformity/policies/00000000-0000-0000-0000-000000000000/clone",
        headers=auth_headers,
    )
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_clone_requires_admin(client: AsyncClient, db_session) -> None:
    src = await _builtin(db_session)
    headers = await _user(db_session, superadmin=False)
    r = await client.post(f"/api/v1/conformity/policies/{src.id}/clone", headers=headers)
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_copilot_clone_op_copies_builtin(db_session) -> None:
    from app.services.ai.operations import get_operation
    from app.services.ai.operations_writes import CloneConformityPolicyArgs

    src = await _builtin(db_session)
    await _user(db_session, superadmin=True)
    user = (await db_session.execute(select(User))).scalars().first()
    op = get_operation("clone_conformity_policy")
    assert op is not None
    res = await op.apply(db_session, user, CloneConformityPolicyArgs(policy_id=src.id))
    row = await db_session.get(ConformityPolicy, uuid.UUID(res["id"]))
    assert row is not None
    assert row.is_builtin is False and row.enabled is False
    assert row.check_args == src.check_args and row.name == f"Copy of {src.name}"
