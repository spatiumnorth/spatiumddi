"""The queue says a pending row's scope drifted, without a press (#5142)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_approval_workflows import (
    _auth,
    _enable_delete_subnet_policy,
    _enable_module,
    _subnet,
    _user,
)

_APPROVE = {"action": "approve", "resource_type": "change_request"}
_DELETE = {"action": "delete", "resource_type": "subnet"}


@pytest.mark.asyncio
async def test_list_flags_drifted_row_for_every_approver(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _enable_delete_subnet_policy(db_session)
    drifted = await _subnet(db_session, "10.25.1.0/24")
    control = await _subnet(db_session, "10.25.2.0/24")
    _, rtoken = await _user(db_session, name="requester", permissions=[_DELETE])
    ids = {}
    for key, subnet in (("drifted", drifted), ("control", control)):
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet.id}", headers=_auth(rtoken))
        assert r.status_code == 202, r.text
        ids[key] = r.json()["change_request_id"]
    drifted.name = "renamed after it was queued"
    await db_session.commit()

    for name in ("approver-a", "approver-b"):
        _, atoken = await _user(db_session, name=name, permissions=[_APPROVE, _DELETE])
        r = await client.get("/api/v1/change-requests", headers=_auth(atoken))
        rows = {x["id"]: x for x in r.json()}
        assert rows[ids["drifted"]]["can_approve"] is False
        assert "scope changed" in rows[ids["drifted"]]["approve_blocked_reason"]
        assert rows[ids["control"]]["can_approve"] is True
        assert rows[ids["control"]]["approve_blocked_reason"] is None
