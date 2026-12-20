"""spatiumddi#5504 — a scope restore refused for a live scope on the same group + subnet names it."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPServerGroup
from tests.test_overlap_guards import _make_token, _space_subnet


@pytest.mark.asyncio
@pytest.mark.parametrize("holder_name", ["holder-5504", ""])
async def test_scope_restore_conflict_names_the_live_scope(
    client: AsyncClient, db_session: AsyncSession, holder_name: str
) -> None:
    h = {"Authorization": f"Bearer {await _make_token(db_session)}"}
    sub = await _space_subnet(db_session, "10.159.7.0/24")
    grp = DHCPServerGroup(name=f"g5504-{uuid.uuid4().hex[:6]}")
    db_session.add(grp)
    await db_session.flush()
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dhcp/subnets/{sub.id}/dhcp-scopes",
        headers=h,
        json={"group_id": str(grp.id), "name": "old"},
    )
    assert r.status_code == 201, r.text
    old_id = r.json()["id"]
    assert (await client.delete(f"/api/v1/dhcp/scopes/{old_id}", headers=h)).status_code == 204
    r = await client.post(
        f"/api/v1/dhcp/subnets/{sub.id}/dhcp-scopes",
        headers=h,
        json={"group_id": str(grp.id), "name": holder_name},
    )
    assert r.status_code == 201, r.text
    live_id = r.json()["id"]

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{old_id}/restore", headers=h)
    assert r.status_code == 409, r.text
    reasons = [c["reason"] for c in r.json()["detail"]["conflicts"]]
    assert len(reasons) == 1, reasons
    assert "10.159.7.0/24" in reasons[0], reasons
    assert (holder_name or live_id) in reasons[0], reasons
    assert old_id not in reasons[0]
