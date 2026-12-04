"""The queue says a pending row's scope drifted, without a press (#5142)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.ai.operations import ApproveChangeRequestArgs, get_operation
from tests.test_approval_workflows import (
    _auth,
    _enable_delete_subnet_policy,
    _enable_module,
    _subnet,
    _user,
)

_APPROVE = {"action": "approve", "resource_type": "change_request"}
_DELETE = {"action": "delete", "resource_type": "subnet"}


def _count_statements() -> tuple[list[str], object]:
    seen: list[str] = []

    def _on(conn, cursor, statement, *args):  # type: ignore[no-untyped-def]
        seen.append(statement)

    event.listen(Engine, "before_cursor_execute", _on)
    return seen, lambda: event.remove(Engine, "before_cursor_execute", _on)


async def _queue_n(client: AsyncClient, db_session: AsyncSession, n: int, base: int) -> None:
    _, rtoken = await _user(db_session, name=f"requester{base}", permissions=[_DELETE])
    for i in range(n):
        subnet = await _subnet(db_session, f"10.{base}.{i}.0/24")
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet.id}", headers=_auth(rtoken))
        assert r.status_code == 202, r.text


@pytest.mark.asyncio
async def test_list_cost_is_independent_of_row_count(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The list does no per-row preview (#5283): SQL count is flat in the rows."""
    await _enable_module(db_session)
    await _enable_delete_subnet_policy(db_session)
    _, atoken = await _user(db_session, name="approver", permissions=[_APPROVE, _DELETE])
    counts = []
    for n, base in ((1, 41), (12, 42)):
        await _queue_n(client, db_session, n, base)
        seen, stop = _count_statements()
        try:
            r = await client.get("/api/v1/change-requests?state=pending", headers=_auth(atoken))
        finally:
            stop()  # type: ignore[operator]
        assert r.status_code == 200, r.text
        assert all(x["can_approve"] for x in r.json())
        counts.append(len(seen))
    assert len(r.json()) == 13
    assert counts[1] <= counts[0], counts


@pytest.mark.asyncio
async def test_single_get_flags_drift_for_every_approver(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _queue_drifted_and_control(client, db_session)
    for name in ("approver-a", "approver-b"):
        _, atoken = await _user(db_session, name=name, permissions=[_APPROVE, _DELETE])
        r = await client.get(f"/api/v1/change-requests/{ids['drifted']}", headers=_auth(atoken))
        assert r.json()["can_approve"] is False
        assert "scope changed" in r.json()["approve_blocked_reason"]


async def _queue_drifted_and_control(
    client: AsyncClient, db_session: AsyncSession
) -> dict[str, str]:
    await _enable_module(db_session)
    await _enable_delete_subnet_policy(db_session)
    drifted = await _subnet(db_session, "10.25.3.0/24")
    control = await _subnet(db_session, "10.25.4.0/24")
    _, rtoken = await _user(db_session, name="requester", permissions=[_DELETE])
    ids = {}
    for key, subnet in (("drifted", drifted), ("control", control)):
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet.id}", headers=_auth(rtoken))
        assert r.status_code == 202, r.text
        ids[key] = r.json()["change_request_id"]
    drifted.name = "renamed after it was queued"
    await db_session.commit()
    return ids


@pytest.mark.asyncio
async def test_single_get_flags_drifted_row(client: AsyncClient, db_session: AsyncSession) -> None:
    ids = await _queue_drifted_and_control(client, db_session)
    _, atoken = await _user(db_session, name="approver", permissions=[_APPROVE, _DELETE])
    r = await client.get(f"/api/v1/change-requests/{ids['drifted']}", headers=_auth(atoken))
    assert r.status_code == 200, r.text
    assert r.json()["can_approve"] is False
    assert "scope changed" in r.json()["approve_blocked_reason"]
    r = await client.get(f"/api/v1/change-requests/{ids['control']}", headers=_auth(atoken))
    assert r.json()["can_approve"] is True
    assert r.json()["approve_blocked_reason"] is None


@pytest.mark.asyncio
async def test_copilot_approve_proposal_refuses_drifted_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _queue_drifted_and_control(client, db_session)
    approver, _ = await _user(db_session, name="approver", permissions=[_APPROVE, _DELETE])
    op = get_operation("approve_change_request")
    assert op is not None
    drifted = await op.preview(
        db_session, approver, ApproveChangeRequestArgs(change_request_id=ids["drifted"])
    )
    assert drifted.ok is False
    assert "scope changed" in (drifted.detail or "")
    control = await op.preview(
        db_session, approver, ApproveChangeRequestArgs(change_request_id=ids["control"])
    )
    assert control.ok is True, control.detail
