"""Approving an appliance asks for the operator's password or code.

An approved appliance is handed the install's agent keys, so a session token
alone must not get a row there, by Approve, by Re-authorize or by a Copilot
proposal.
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    APPLIANCE_STATE_PENDING_APPROVAL,
    APPLIANCE_STATE_REVOKED,
    Appliance,
)
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.ai.operations import get_operation

_PW = "Approve-confirm-pw-1!"

# verb, state before, denied audit action
_ROUTES = [
    ("approve", APPLIANCE_STATE_PENDING_APPROVAL, "appliance.approve_denied"),
    ("reauthorize", APPLIANCE_STATE_REVOKED, "appliance.reauthorize_denied"),
]


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.test",
        display_name="admin",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _appliance(db: AsyncSession, state: str) -> Appliance:
    der = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    row = Appliance(
        id=uuid.uuid4(),
        hostname=f"h-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=state,
        deployment_kind="appliance",
        appliance_variant="application",
    )
    db.add(row)
    await db.commit()
    return row


async def _audit(db: AsyncSession, action: str) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.action == action)
    return list((await db.execute(stmt)).scalars().all())


def _url(row: Appliance, verb: str) -> str:
    return f"/api/v1/appliance/appliances/{row.id}/{verb}"


@pytest.mark.parametrize(("verb", "state", "denied"), _ROUTES)
async def test_without_an_answer_nothing_is_approved(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    verb: str,
    state: str,
    denied: str,
) -> None:
    _, headers = await _admin(db_session)
    row = await _appliance(db_session, state)
    for body in (None, {}, {"stepup_password": ""}):
        res = await client.post(_url(row, verb), headers=headers, json=body)
        assert res.status_code == 403, res.text
        assert res.headers["X-Stepup-Required"] == "true"
    await db_session.refresh(row)
    assert row.state == state
    assert row.cert_pem is None
    rows = await _audit(db_session, denied)
    assert [r.result for r in rows] == ["denied"] * 3
    assert stepup_budget == []


@pytest.mark.parametrize(("verb", "state", "denied"), _ROUTES)
async def test_a_wrong_answer_is_counted(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    verb: str,
    state: str,
    denied: str,
) -> None:
    _, headers = await _admin(db_session)
    row = await _appliance(db_session, state)
    res = await client.post(_url(row, verb), headers=headers, json={"stepup_password": "nope"})
    assert res.status_code == 403
    assert "X-Stepup-Required" not in res.headers
    await db_session.refresh(row)
    assert row.state == state
    assert len(stepup_budget) == 1
    assert len(await _audit(db_session, denied)) == 1


@pytest.mark.parametrize(("verb", "state", "denied"), _ROUTES)
async def test_the_password_approves_also_for_an_api_token(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    verb: str,
    state: str,
    denied: str,
) -> None:
    _, headers = await _admin(db_session)
    minted = await client.post(
        "/api/v1/api-tokens", headers=headers, json={"name": "t", "stepup_password": _PW}
    )
    assert minted.status_code == 201, minted.text
    token = {"Authorization": f"Bearer {minted.json()['token']}"}

    for hdr in (headers, token):
        row = await _appliance(db_session, state)
        res = await client.post(_url(row, verb), headers=hdr, json={})
        assert res.status_code == 403, res.text
        res = await client.post(_url(row, verb), headers=hdr, json={"stepup_password": _PW})
        assert res.status_code == 200, res.text
        assert res.json()["state"] == APPLIANCE_STATE_APPROVED
    done = "appliance.approved" if verb == "approve" else "appliance.reauthorized"
    assert [r.new_value["stepup_method"] for r in await _audit(db_session, done)] == [
        "password",
        "password",
    ]


async def test_an_approved_row_and_a_reject_ask_nothing(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    _, headers = await _admin(db_session)
    approved = await _appliance(db_session, APPLIANCE_STATE_APPROVED)
    res = await client.post(_url(approved, "approve"), headers=headers)
    assert res.status_code == 200, res.text

    pending = await _appliance(db_session, APPLIANCE_STATE_PENDING_APPROVAL)
    res = await client.post(_url(pending, "reject"), headers=headers)
    assert res.status_code == 204, res.text


async def test_the_copilot_does_not_approve(db_session: AsyncSession) -> None:
    user, _ = await _admin(db_session)
    row = await _appliance(db_session, APPLIANCE_STATE_PENDING_APPROVAL)
    op = get_operation("approve_appliance")
    assert op is not None
    args = op.args_model.model_validate({"appliance_id": str(row.id)})
    preview = await op.preview(db_session, user, args)
    assert not preview.ok
    assert "password" in preview.detail
    # A proposal stored before the upgrade is refused at Apply.
    with pytest.raises(ValueError, match="password"):
        await op.apply(db_session, user, args)
    await db_session.refresh(row)
    assert row.state == APPLIANCE_STATE_PENDING_APPROVAL
