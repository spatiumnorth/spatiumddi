"""#7250 — a message about an approval-control request says what is asked, and
a change that was not made does not read as nothing left to change."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.change_request import ApprovalPolicy
from app.services import audit_forward

from .test_approvals_lock import _auth, _enable_module, _policy, _set_lock, _user

pytestmark = pytest.mark.asyncio


async def _message(db: AsyncSession, action: str) -> str:
    row = (
        await db.execute(
            select(AuditLog).where(
                AuditLog.action == action, AuditLog.resource_type == "change_request"
            )
        )
    ).scalar_one()
    payload = audit_forward._serialize(row)
    return str(audit_forward._slack_payload(payload)["blocks"][1]["text"]["text"])


async def _locked(db: AsyncSession) -> tuple[str, str]:
    await _enable_module(db)
    await _set_lock(db, on=True)
    _, asks = await _user(db, name="Rita", superadmin=True)
    _, approves = await _user(db, name="Abel", superadmin=True)
    await db.commit()
    return asks, approves


async def test_a_request_to_lift_the_lock_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    asks, _ = await _locked(db_session)
    r = await client.post(
        "/api/v1/admin/feature-modules/approvals-lock",
        headers=_auth(asks),
        json={"enabled": False},
    )
    assert r.status_code == 202, r.text

    body = await _message(db_session, "requested")
    assert body.startswith(
        "Rita asks for: Remove the require-approval-to-disable lock. It waits for approval."
    ), body


async def test_a_change_that_was_not_made_is_said_to_be_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    asks, approves = await _locked(db_session)
    policy = await _policy(db_session, name="two-pairs-of-eyes")
    await db_session.commit()
    r = await client.delete(f"/api/v1/change-requests/policies/{policy.id}", headers=_auth(asks))
    assert r.status_code == 202, r.text
    cr_id = r.json()["change_request_id"]
    assert (await _message(db_session, "requested")).startswith(
        "Rita asks for: Delete approval policy two-pairs-of-eyes."
    )
    await _set_lock(db_session, on=False)
    await db_session.commit()

    r = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(approves), json={}
    )
    assert r.status_code == 200, r.text
    assert await db_session.get(ApprovalPolicy, policy.id) is not None
    body = await _message(db_session, "executed")
    assert body.startswith(
        "Approved by Abel, but the change was not made: "
        "Delete approval policy two-pairs-of-eyes (asked for by Rita). "
        "Reason: the approval lock was lifted before the decision"
    ), body
    assert "nothing left to change" not in body


@pytest.mark.parametrize("lock_lifted", [False, True])
async def test_a_change_already_in_place_still_reads_as_nothing_left(
    client: AsyncClient, db_session: AsyncSession, lock_lifted: bool
) -> None:
    asks, approves = await _locked(db_session)
    policy = await _policy(db_session, name="gone-already")
    await db_session.commit()
    r = await client.delete(f"/api/v1/change-requests/policies/{policy.id}", headers=_auth(asks))
    assert r.status_code == 202, r.text
    await db_session.delete(await db_session.get(ApprovalPolicy, policy.id))
    if lock_lifted:
        await _set_lock(db_session, on=False)
    await db_session.commit()

    r = await client.post(
        f"/api/v1/change-requests/{r.json()['change_request_id']}/approve",
        headers=_auth(approves),
        json={},
    )
    assert r.status_code == 200, r.text
    body = await _message(db_session, "executed")
    assert body.startswith(
        "Approved by Abel, nothing left to change: Delete approval policy gone-already"
    ), body
