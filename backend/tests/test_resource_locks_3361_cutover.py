"""The Windows cutover refuses an edit-locked managed scope the way it refuses
any other blocker (#3361): a 409 with the blocker, before the Windows scope is
touched, and the plan stays in the state it was in."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from app.services.cutover import readiness as readiness_mod
from app.services.cutover import switch as switch_mod
from tests.test_cutover import _dhcp_side, _FakeDHCPDriver, _plan_with_item, _user, _windows_scope

pytestmark = pytest.mark.asyncio


async def test_cutover_of_an_edit_locked_scope_is_a_blocker_and_changes_nothing(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _user(db_session)
    group, source, scope, _subnet = await _dhcp_side(db_session, is_active=False)
    scope.lock_level = "edit"
    scope.locked_by = "alice"
    scope.lock_reason = "change freeze"
    plan, item = await _plan_with_item(
        db_session,
        kind="dhcp_scope",
        source_ref="10.20.0.0",
        user=user,
        source_dhcp=source,
        dhcp_group_id=group.id,
        scope=scope,
        parity_ok=True,
    )
    plan_id, item_id, scope_id = plan.id, item.id, scope.id
    await db_session.commit()

    driver = _FakeDHCPDriver(scopes=[_windows_scope()])
    monkeypatch.setattr(switch_mod, "WindowsDHCPReadOnlyDriver", lambda: driver)
    monkeypatch.setattr(readiness_mod, "get_dhcp_driver", lambda _d: driver)

    resp = await client.post(
        f"/api/v1/migration/cutover/plans/{plan_id}/items/{item_id}/cutover",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        json={"force": True},
    )
    assert resp.status_code == 409, resp.text
    blockers = resp.json()["detail"]["blockers"]
    assert [b["code"] for b in blockers] == ["resource_locked"]
    assert "edit-locked by alice" in blockers[0]["message"]

    # Nothing moved: the Windows scope was never deactivated, the managed scope
    # is still off, and the plan and item are where they were.
    assert driver.state_calls == []
    await db_session.refresh(plan)
    await db_session.refresh(item)
    from app.models.dhcp import DHCPScope

    managed = await db_session.get(DHCPScope, scope_id)
    await db_session.refresh(managed)
    assert managed.is_active is False
    assert plan.status == "verifying"
    assert item.stage == "parity_checked"
