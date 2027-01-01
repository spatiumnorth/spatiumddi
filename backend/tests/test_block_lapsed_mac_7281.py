"""#7281 — Block on New Devices (and ``block_mac``) puts a lapsed block in force.

A MAC block that is switched off or has ended is in no server's configuration,
yet both paths took any row for the device as "already blocked".
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import mac_blocks
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPMACBlock, DHCPServerGroup

pytestmark = pytest.mark.asyncio

_MAC = "3c:5a:b4:de:ad:72"


@pytest.fixture(autouse=True)
def kicks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count the "sync the Windows deny lists now" requests."""
    calls: list[int] = []
    from app.tasks.dhcp_mac_blocks import sync_dhcp_mac_blocks

    monkeypatch.setattr(sync_dhcp_mac_blocks, "delay", lambda **_: calls.append(1))
    return calls


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _groups(db: AsyncSession) -> dict[str, uuid.UUID]:
    """One group per state of the device's block."""
    now = datetime.now(UTC)
    states: dict[str, dict | None] = {
        "none": None,
        "active": {"enabled": True, "expires_at": now + timedelta(days=1)},
        "disabled": {"enabled": False, "expires_at": None},
        "expired": {"enabled": True, "expires_at": now - timedelta(days=1)},
    }
    out: dict[str, uuid.UUID] = {}
    for name, state in states.items():
        group = DHCPServerGroup(name=f"{name}-{uuid.uuid4().hex[:6]}")
        db.add(group)
        await db.flush()
        out[name] = group.id
        if state is not None:
            db.add(
                DHCPMACBlock(
                    group_id=group.id,
                    mac_address=_MAC,
                    reason="lost_stolen",
                    description="kept note",
                    **state,
                )
            )
    await db.commit()
    return out


async def _rows(db: AsyncSession) -> dict[uuid.UUID, DHCPMACBlock]:
    db.expire_all()
    res = await db.execute(select(DHCPMACBlock).where(DHCPMACBlock.mac_address == _MAC))
    return {r.group_id: r for r in res.scalars().all()}


def _assert_lapsed_are_back(rows: dict, groups: dict, reason: str) -> None:
    for name in ("disabled", "expired"):
        row = rows[groups[name]]
        assert row.enabled is True
        assert row.expires_at is None
        assert row.reason == reason
        assert row.description == "kept note"
    assert rows[groups["none"]].enabled is True
    # A block in force keeps its reason and its end.
    assert rows[groups["active"]].reason == "lost_stolen"
    assert rows[groups["active"]].expires_at is not None


async def test_block_puts_a_lapsed_block_in_force(
    client: AsyncClient, db_session: AsyncSession, kicks: list[int]
) -> None:
    groups = await _groups(db_session)
    _, headers = await _admin(db_session)

    resp = await client.post(
        "/api/v1/new-devices/block",
        headers=headers,
        json={"mac_address": _MAC, "reason": "came back"},
    )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    lapsed = {str(groups["disabled"]), str(groups["expired"])}
    assert set(body["reactivated_group_ids"]) == lapsed
    assert set(body["blocked_group_ids"]) == lapsed | {str(groups["none"])}
    assert body["already_blocked_group_ids"] == [str(groups["active"])]
    _assert_lapsed_are_back(await _rows(db_session), groups, "came back")
    assert kicks == [1]

    audits = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == "dhcp_mac_block", AuditLog.action == "update"
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audits) == 2
    for entry in audits:
        assert "enabled" in entry.changed_fields or "expires_at" in entry.changed_fields
        assert entry.new_value["reason"] == "came back"
        assert entry.old_value["reason"] == "lost_stolen"

    # Everything is in force now: a second Block changes nothing.
    again = await client.post(
        "/api/v1/new-devices/block", headers=headers, json={"mac_address": _MAC}
    )
    assert again.json()["blocked_group_ids"] == []
    assert len(again.json()["already_blocked_group_ids"]) == 4
    assert kicks == [1]


async def test_copilot_block_mac_puts_a_lapsed_block_in_force(
    db_session: AsyncSession, kicks: list[int]
) -> None:
    from app.services.ai.operations import BlockMacArgs, get_operation

    groups = await _groups(db_session)
    user, _ = await _admin(db_session)
    op = get_operation("block_mac")
    assert op is not None
    args = BlockMacArgs(mac_address=_MAC, reason="rogue")

    preview = await op.preview(db_session, user, args)
    assert "2 group(s) hold a block that is switched off or has ended" in preview.preview_text
    assert "1 group(s) block it already" in preview.preview_text

    result = await op.apply(db_session, user, args)

    assert set(result["reactivated_group_ids"]) == {
        str(groups["disabled"]),
        str(groups["expired"]),
    }
    assert result["already_blocked_group_ids"] == [str(groups["active"])]
    _assert_lapsed_are_back(await _rows(db_session), groups, "rogue")
    assert kicks == [1]


async def test_mac_blocks_tab_says_the_held_block_is_not_in_force(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mac_blocks, "_kick_windows_sync", lambda: None)
    groups = await _groups(db_session)
    _, headers = await _admin(db_session)

    async def refusal(name: str) -> str:
        resp = await client.post(
            f"/api/v1/dhcp/server-groups/{groups[name]}/mac-blocks",
            headers=headers,
            json={"mac_address": _MAC},
        )
        assert resp.status_code == 409, resp.text
        return resp.json()["detail"]

    assert await refusal("active") == "This MAC is already blocked in the group"
    for name in ("disabled", "expired"):
        assert "switched off or has ended" in await refusal(name)
