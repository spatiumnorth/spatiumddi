"""The Copilot approve proposal states its superadmin step and its failure (#5238, #5280)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ai import AIOperationProposal
from app.models.change_request import ChangeRequest
from app.services.ai import operations
from tests.test_approval_workflows import _user as _gate_user
from tests.test_approve_apply_failure_2911 import (
    _fake_request,
    _patch_apply,
    _pending_gate_request,
    _raising,
)

APPROVE = [
    {"action": "approve", "resource_type": "change_request"},
    {"action": "delete", "resource_type": "subnet"},
]


async def _permanent_delete_cr(db: AsyncSession) -> ChangeRequest:
    requester, _ = await _gate_user(db, name="requester")
    sid = str(uuid.uuid4())
    cr = ChangeRequest(
        operation="delete_subnet",
        resource_type="subnet",
        resource_id=sid,
        resource_display="s",
        args={"subnet_id": sid, "force": False, "permanent": True},
        preview_text="Permanently delete",
        risk_reason="delete:subnet",
        state="pending",
        requested_by_user_id=requester.id,
        requested_by_display="requester",
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    db.add(cr)
    await db.flush()
    return cr


@pytest.mark.asyncio
async def test_preview_refuses_a_permanent_delete_for_a_non_superadmin(
    db_session: AsyncSession,
) -> None:
    cr = await _permanent_delete_cr(db_session)
    approver, _ = await _gate_user(db_session, name="approver", permissions=APPROVE)
    op = operations.get_operation("approve_change_request")
    assert op is not None
    res = await op.preview(db_session, approver, op.args_model(change_request_id=str(cr.id)))
    assert res.ok is False
    assert "superadmin" in res.detail.lower()


@pytest.mark.asyncio
async def test_failed_approve_is_reported_as_a_failure(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.ai.proposals import apply_proposal

    cr_id, _, approver = await _pending_gate_request(client, db_session)
    _patch_apply(monkeypatch, "delete_subnet", _raising(RuntimeError("driver exploded")))
    proposal = AIOperationProposal(
        session_id=None,
        user_id=approver.id,
        operation="approve_change_request",
        args={"change_request_id": cr_id},
        preview_text="preview",
        expires_at=operations.expires_at_default(),
    )
    db_session.add(proposal)
    await db_session.commit()
    await db_session.refresh(proposal)

    resp = await apply_proposal(proposal.id, approver, db_session, _fake_request())
    assert resp.ok is False
    assert "change failed" in resp.detail
    assert resp.proposal.error is not None
    assert resp.result is not None and resp.result["state"] == "failed"
    assert resp.proposal.applied_at is not None
