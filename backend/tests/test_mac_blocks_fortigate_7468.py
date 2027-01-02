"""#7468 — a FortiGate DHCP server is never told of a MAC block, and says so.

The block sync leaves it out (it used to take the empty ``sync_mac_blocks`` of
the driver base for a success), and the block answer, the server list, Sync
Leases and the Copilot preview name it.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import servers as servers_api
from app.core.security import create_access_token, hash_password
from app.drivers.dhcp import enforces_mac_blocks
from app.drivers.dhcp.base import DHCPDriver
from app.models.auth import User
from app.models.dhcp import DHCPMACBlock, DHCPServer, DHCPServerGroup
from app.models.feature_module import FeatureModule
from app.services import feature_modules
from app.services.ai import operations
from app.services.dhcp.deny_filter import deny_sync_lock
from app.services.dhcp.pull_leases import PullLeasesResult
from app.tasks import dhcp_mac_blocks
from tests.conftest import _test_engine
from tests.test_dhcp_agentless_intervals_4759 import _server, _use_test_db

_MAC = "02:00:00:00:74:68"


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _blocked(db: AsyncSession, server: DHCPServer) -> None:
    db.add(DHCPMACBlock(group_id=server.server_group_id, mac_address=_MAC, reason="rogue"))
    await db.commit()


def test_only_the_drivers_that_say_so_enforce_mac_blocks() -> None:
    assert enforces_mac_blocks("kea")
    assert enforces_mac_blocks("windows_dhcp")
    assert not enforces_mac_blocks("fortigate")
    # A new driver claims nothing until it says so.
    assert DHCPDriver.enforces_mac_blocks is False


@pytest.mark.asyncio
async def test_the_block_sync_leaves_a_fortigate_out(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    fg = await _server(db_session, "fortigate")
    await _blocked(db_session, fg)
    _use_test_db(monkeypatch, dhcp_mac_blocks)

    result = await dhcp_mac_blocks._run_sync(force=True)

    assert result["servers_synced"] == 0
    assert result["errors"] == [] and result["busy"] == []
    await db_session.refresh(fg)
    assert fg.mac_blocks_pushed is False

    # Nothing to wait for either: a held lock must not queue a retry.
    async with deny_sync_lock(_test_engine, fg.id) as locked:
        assert locked
        result = await dhcp_mac_blocks._run_sync(force=True, server_ids=[str(fg.id)])
    assert result["busy"] == []


@pytest.mark.asyncio
async def test_sync_leases_warns_and_records_no_push(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, auth = await _admin(db_session)
    fg = await _server(db_session, "fortigate")
    await db_session.commit()

    async def _no_leases(*_a: object, **_kw: object) -> PullLeasesResult:
        return PullLeasesResult()

    monkeypatch.setattr(servers_api, "pull_leases_from_server", _no_leases)
    url = f"/api/v1/dhcp/servers/{fg.id}/sync-leases"

    resp = await client.post(url, headers=auth)
    assert resp.status_code == 200, resp.text
    assert resp.json()["warnings"] == []  # no block, nothing to say

    await _blocked(db_session, fg)
    resp = await client.post(url, headers=auth)
    assert resp.status_code == 200, resp.text
    (warning,) = resp.json()["warnings"]
    assert fg.name in warning and "not enforced" in warning
    assert resp.json()["errors"] == []
    await db_session.refresh(fg)
    assert fg.mac_blocks_pushed is False


@pytest.mark.asyncio
async def test_the_server_list_says_which_server_does_not_enforce(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, auth = await _admin(db_session)
    fg = await _server(db_session, "fortigate")
    group = await db_session.get(DHCPServerGroup, fg.server_group_id)
    kea = await _server(db_session, "kea", group)
    await db_session.commit()

    resp = await client.get("/api/v1/dhcp/servers", headers=auth)

    assert resp.status_code == 200, resp.text
    flags = {row["id"]: row["enforces_mac_blocks"] for row in resp.json()}
    assert flags == {str(fg.id): False, str(kea.id): True}


@pytest.mark.asyncio
async def test_new_devices_block_and_copilot_preview_name_the_fortigate(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, auth = await _admin(db_session)
    fg = await _server(db_session, "fortigate")
    kea = await _server(db_session, "kea")
    db_session.add(FeatureModule(id="security.new_device_watch", enabled=True))
    await db_session.commit()
    feature_modules.invalidate_cache()
    args = operations.BlockMacArgs(mac_address=_MAC)

    preview = await operations._preview_block_mac(db_session, user, args)
    assert f"not enforced by {fg.name}:" in preview.preview_text
    assert kea.name not in preview.preview_text

    resp = await client.post("/api/v1/new-devices/block", headers=auth, json={"mac_address": _MAC})
    assert resp.status_code == 200, resp.text
    assert resp.json()["not_enforced_by"] == [fg.name]

    # A group with no such member says nothing.
    resp = await client.post(
        "/api/v1/new-devices/block",
        headers=auth,
        json={"mac_address": _MAC, "group_id": str(kea.server_group_id)},
    )
    assert resp.json()["not_enforced_by"] == []
    preview = await operations._preview_block_mac(
        db_session,
        user,
        operations.BlockMacArgs(mac_address=_MAC, group_id=kea.server_group_id),
    )
    assert "not enforced" not in preview.preview_text
