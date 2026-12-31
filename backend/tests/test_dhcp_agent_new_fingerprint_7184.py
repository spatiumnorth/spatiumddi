"""#7184: a DHCP agent that comes back with a new fingerprint (a replaced
machine, a wiped state volume, a restore on a new host) waits for approval only
when ``DHCP_REQUIRE_AGENT_APPROVAL`` is on. With it off the pre-shared key is
enough, as on the DNS side."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPServer

PSK = "test-dhcp-psk"


@pytest.fixture(autouse=True)
def _psk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DHCP_AGENT_KEY", PSK)
    monkeypatch.delenv("DHCP_REQUIRE_AGENT_APPROVAL", raising=False)


async def _register(client: AsyncClient, fingerprint: str) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/dhcp/agents/register",
        headers={"X-DHCP-Agent-Key": PSK},
        json={
            "hostname": "kea-7184",
            "driver": "kea",
            "fingerprint": fingerprint,
            "agent_id": str(uuid.uuid4()),
            "version": "0.0.0-test",
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _config(client: AsyncClient, token: str) -> dict[str, Any]:
    resp = await client.get(
        "/api/v1/dhcp/agents/config", headers={"Authorization": f"Bearer {token}"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _quiet(db: AsyncSession) -> None:
    """The old agent has been silent for a while: it is gone (#7220)."""
    await db.execute(
        update(DHCPServer).values(agent_last_seen=datetime.now(UTC) - timedelta(minutes=2))
    )
    await db.commit()


async def _approved(db: AsyncSession) -> bool:
    db.expire_all()
    # One row only: the agent came back to its server, it got no second one.
    server = (
        await db.execute(select(DHCPServer).where(DHCPServer.name == "kea-7184"))
    ).scalar_one()
    return server.agent_approved


@pytest.mark.parametrize("switch", [None, "false"])
async def test_new_fingerprint_is_served_at_once_with_approval_off(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    switch: str | None,
) -> None:
    if switch is not None:
        monkeypatch.setenv("DHCP_REQUIRE_AGENT_APPROVAL", switch)
    first = await _register(client, "fp-old")
    await _quiet(db_session)
    again = await _register(client, "fp-new")

    assert again["server_id"] == first["server_id"]
    assert again["pending_approval"] is False
    assert await _approved(db_session) is True
    assert not (await _config(client, again["agent_token"])).get("pending_approval")


async def test_new_fingerprint_waits_with_approval_on(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Known and approved before the switch was turned on.
    await _register(client, "fp-old")
    monkeypatch.setenv("DHCP_REQUIRE_AGENT_APPROVAL", "true")

    # The same fingerprint again is no reason to wait.
    assert (await _register(client, "fp-old"))["pending_approval"] is False
    assert await _approved(db_session) is True

    again = await _register(client, "fp-new")
    assert again["pending_approval"] is True
    assert await _approved(db_session) is False
    assert (await _config(client, again["agent_token"]))["pending_approval"] is True


async def test_a_server_held_with_approval_on_stays_held_when_it_is_turned_off(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Turning the switch off approves nobody: a server that already waits is
    the operator's to approve."""
    await _register(client, "fp-old")
    monkeypatch.setenv("DHCP_REQUIRE_AGENT_APPROVAL", "true")
    await _register(client, "fp-new")
    monkeypatch.setenv("DHCP_REQUIRE_AGENT_APPROVAL", "false")

    await _register(client, "fp-new")
    assert await _approved(db_session) is False
