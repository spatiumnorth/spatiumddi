"""Delete and Re-authorize wake the appliance's held heartbeat (#6851)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import supervisor as supervisor_mod
from app.core.agent_wake import appliance_channel
from app.models.appliance import APPLIANCE_STATE_APPROVED, APPLIANCE_STATE_REVOKED
from tests.test_appliance_approve_confirmation import _PW, _admin, _appliance, _url


@pytest.fixture
def woken(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    channels: list[str] = []

    async def _publish(*names: str) -> None:
        channels.extend(names)

    monkeypatch.setattr(supervisor_mod, "publish_wake", _publish)
    return channels


async def test_delete_wakes_the_appliance(
    client: AsyncClient, db_session: AsyncSession, woken: list[str]
) -> None:
    _, headers = await _admin(db_session)
    row = await _appliance(db_session, APPLIANCE_STATE_APPROVED)
    res = await client.request(
        "DELETE",
        f"/api/v1/appliance/appliances/{row.id}",
        headers=headers,
        json={"password": _PW},
    )
    assert res.status_code in (200, 204), res.text
    assert appliance_channel(row.id) in woken


async def test_reauthorize_wakes_the_appliance(
    client: AsyncClient, db_session: AsyncSession, woken: list[str]
) -> None:
    _, headers = await _admin(db_session)
    row = await _appliance(db_session, APPLIANCE_STATE_REVOKED)
    res = await client.post(
        _url(row, "reauthorize"), headers=headers, json={"stepup_password": _PW}
    )
    assert res.status_code == 200, res.text
    assert appliance_channel(row.id) in woken
