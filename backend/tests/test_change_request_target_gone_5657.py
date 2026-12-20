"""A queued change whose target is gone reads as refused on the single GET (#5657)."""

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
async def test_single_get_refuses_row_whose_target_is_gone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _enable_delete_subnet_policy(db_session)
    gone = await _subnet(db_session, "10.26.3.0/24")
    control = await _subnet(db_session, "10.26.4.0/24")
    _, rtoken = await _user(db_session, name="requester", permissions=[_DELETE])
    ids = {}
    for key, subnet in (("gone", gone), ("control", control)):
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet.id}", headers=_auth(rtoken))
        assert r.status_code == 202, r.text
        ids[key] = r.json()["change_request_id"]
    await db_session.delete(gone)
    await db_session.commit()
    _, atoken = await _user(db_session, name="approver", permissions=[_APPROVE, _DELETE])
    r = await client.get(f"/api/v1/change-requests/{ids['gone']}", headers=_auth(atoken))
    assert r.status_code == 200, r.text
    assert r.json()["can_approve"] is False
    assert r.json()["approve_blocked_reason"]
    r = await client.get(f"/api/v1/change-requests/{ids['control']}", headers=_auth(atoken))
    assert r.json()["can_approve"] is True
    assert r.json()["approve_blocked_reason"] is None
