"""#7424 — the API says when an approved request's change was not carried out,
and when approving a pending one would change nothing."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.change_request import ChangeRequest
from app.services.ai.tools.changes import FindChangeRequestsArgs, find_change_requests

from .test_approvals_lock import _auth, _enable_module, _policy, _set_lock, _user

pytestmark = pytest.mark.asyncio


async def _queued_policy_delete(client: AsyncClient, db: AsyncSession) -> tuple[Any, ...]:
    await _enable_module(db)
    await _set_lock(db, on=True)
    _, asks = await _user(db, name="Rita", superadmin=True)
    abel, approves = await _user(db, name="Abel", superadmin=True)
    policy = await _policy(db, name="two-pairs-of-eyes")
    await db.commit()
    r = await client.delete(f"/api/v1/change-requests/policies/{policy.id}", headers=_auth(asks))
    assert r.status_code == 202, r.text
    return r.json()["change_request_id"], asks, approves, abel, policy


async def _get(client: AsyncClient, cr_id: str, token: str) -> dict[str, Any]:
    r = await client.get(f"/api/v1/change-requests/{cr_id}", headers=_auth(token))
    assert r.status_code == 200, r.text
    return r.json()


async def test_the_lifted_lock_is_said_before_and_after(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    cr_id, asks, approves, abel, _ = await _queued_policy_delete(client, db_session)
    assert (await _get(client, cr_id, approves))["approve_noop_reason"] is None

    await _set_lock(db_session, on=False)
    await db_session.commit()
    before = await _get(client, cr_id, approves)
    assert before["can_approve"] is True
    assert before["approve_noop_reason"].startswith("the approval lock was lifted")

    r = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(approves), json={}
    )
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "executed"
    assert r.json()["not_made"].startswith("the approval lock was lifted")
    # The requester reads the same.
    assert (await _get(client, cr_id, asks))["not_made"] == r.json()["not_made"]

    found = await find_change_requests(db_session, abel, FindChangeRequestsArgs())
    assert found["change_requests"][0]["not_made"] == r.json()["not_made"]
    assert found["change_requests"][0]["nothing_left_to_change"] is False


async def test_an_older_row_with_only_the_note_reads_the_same(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    cr_id, asks, approves, _, _ = await _queued_policy_delete(client, db_session)
    await _set_lock(db_session, on=False)
    await db_session.commit()
    await client.post(f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(approves), json={})

    row = await db_session.get(ChangeRequest, cr_id)
    assert row is not None
    await db_session.refresh(row)
    row.result = {k: v for k, v in (row.result or {}).items() if k != "not_made"}
    await db_session.commit()

    assert (await _get(client, cr_id, asks))["not_made"].startswith("the approval lock was lifted")


async def test_a_change_already_in_place_is_said_before_the_decision(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    cr_id, _, approves, _, policy = await _queued_policy_delete(client, db_session)
    await db_session.delete(policy)
    await db_session.commit()
    before = await _get(client, cr_id, approves)
    assert before["approve_noop_reason"] == "the change is already in place"

    r = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(approves), json={}
    )
    assert r.json()["not_made"] is None
    assert r.json()["result"]["idempotent"] is True
