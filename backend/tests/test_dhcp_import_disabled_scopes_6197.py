"""#6197 — a scope imported from a live Windows server does not start serving.

The importer copied the source scope's state, so Kea answered the subnet while
Windows still did.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServer
from app.services.dhcp.config_bundle import build_config_bundle
from tests.test_dhcp_reservation_identifier_6199 import _import_from_windows


async def _scope(db: AsyncSession) -> DHCPScope:
    db.expire_all()
    return (await db.execute(select(DHCPScope))).scalar_one()


async def _recommit(client: AsyncClient, done: dict[str, Any], **extra: Any) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/dhcp/import/windows/commit",
        json={
            "target_group_id": str(done["group_id"]),
            "ipam_space_id": done["commit_body"]["ipam_space_id"],
            "ipam_block_id": done["commit_body"]["ipam_block_id"],
            "plan": done["preview"],
            "conflict_actions": {"10.250.5.0/24": {"action": "overwrite"}},
            **extra,
        },
        headers=done["headers"],
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_windows_scopes_are_imported_disabled(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = await _import_from_windows(db_session, client, monkeypatch)
    server_id = done["kea"].id

    # The preview says so, and the result does too.
    assert "disabled" in done["preview"]["activation_note"]
    assert done["commit"]["scopes"][0]["is_active"] is False
    held = [w for w in done["commit"]["warnings"] if "imported disabled" in w]
    assert len(held) == 1 and "guided Windows cutover" in held[0]
    assert (await _scope(db_session)).is_active is False
    # Nothing reaches the Kea server.
    server = await db_session.get(DHCPServer, server_id)
    assert server is not None
    bundle = await build_config_bundle(db_session, server)
    assert not [s for s in bundle.scopes if s.is_active]


@pytest.mark.asyncio
async def test_a_kea_file_is_not_sent_to_the_windows_cutover(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guided cutover takes Windows servers only."""
    done = await _import_from_windows(db_session, client, monkeypatch)
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        json={
            **done["commit_body"],
            "plan": {**done["preview"], "source": "kea"},
            "conflict_actions": {"10.250.5.0/24": {"action": "overwrite"}},
            "enable_scopes": False,
        },
        headers=done["headers"],
    )
    assert resp.status_code == 200, resp.text
    held = [w for w in resp.json()["warnings"] if "imported disabled" in w]
    assert len(held) == 1
    assert held[0].endswith("has stopped answering for it.")


@pytest.mark.asyncio
async def test_enable_scopes_takes_the_state_windows_has(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = await _import_from_windows(db_session, client, monkeypatch, enable_scopes=True)
    assert done["commit"]["scopes"][0]["is_active"] is True
    assert not any("imported disabled" in w for w in done["commit"]["warnings"])
    assert (await _scope(db_session)).is_active is True


@pytest.mark.asyncio
async def test_overwrite_does_not_disable_a_serving_scope(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = await _import_from_windows(db_session, client, monkeypatch)
    scope = await _scope(db_session)
    scope.is_active = True
    await db_session.commit()

    result = await _recommit(client, done)

    assert result["scopes"][0]["action_taken"] == "overwrote"
    assert result["scopes"][0]["is_active"] is True
    assert (await _scope(db_session)).is_active is True
