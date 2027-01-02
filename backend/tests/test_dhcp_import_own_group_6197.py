"""#6197 — a Windows server imported into its own group keeps each scope's state.

The scopes were stored disabled while Windows went on serving them, so the next
save of one, a new lease time for example, switched it off on Windows.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp.windows import WindowsDHCPReadOnlyDriver, _parse_scopes
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer
from app.services.ai.operations_writes import CommitDHCPImportArgs, _preview_commit_dhcp_import
from app.services.ai.tools.imports import find_dhcp_import_preview
from tests.test_dhcp_import import _make_admin, _make_block, _make_group, _make_space
from tests.test_dhcp_reservation_identifier_6199 import WINDOWS_EXPORT

CIDR = "10.250.5.0/24"


async def _import(
    db: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    *,
    members: tuple[str, ...],
    source_in_group: bool = True,
    windows_state: bool = True,
    drop_source: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    """Import a Windows server into a group that also has ``members``."""

    async def _get_scopes(self: Any, server: Any) -> list[dict[str, Any]]:
        return [{**s, "is_active": windows_state} for s in _parse_scopes(WINDOWS_EXPORT)]

    monkeypatch.setattr(WindowsDHCPReadOnlyDriver, "get_scopes", _get_scopes)
    _, token = await _make_admin(db)
    headers = {"Authorization": f"Bearer {token}"}
    group = await _make_group(db, "own-6197")
    elsewhere = await _make_group(db, "elsewhere-6197")
    space = await _make_space(db, "space-6197")
    block = await _make_block(db, space, "10.250.0.0/16")
    source = DHCPServer(
        name="win-source",
        driver="windows_dhcp",
        host="10.0.0.3",
        server_group_id=group.id if source_in_group else elsewhere.id,
        credentials_encrypted=b"x",
    )
    db.add(source)
    for i, driver in enumerate(members):
        db.add(
            DHCPServer(
                name=f"member-{i}", driver=driver, host=f"10.0.1.{i}", server_group_id=group.id
            )
        )
    await db.commit()
    preview_body = {
        "server_id": str(source.id),
        "target_group_id": str(group.id),
        "ipam_space_id": str(space.id),
    }
    preview = await client.post(
        "/api/v1/dhcp/import/windows/preview", json=preview_body, headers=headers
    )
    assert preview.status_code == 200, preview.text
    plan = preview.json()
    if drop_source:
        plan = {
            k: v for k, v in plan.items() if k not in ("source_server_id", "keeps_source_state")
        }
    body = {
        "target_group_id": str(group.id),
        "ipam_space_id": str(space.id),
        "ipam_block_id": str(block.id),
        "plan": plan,
        **extra,
    }
    commit = await client.post("/api/v1/dhcp/import/windows/commit", json=body, headers=headers)
    assert commit.status_code == 200, commit.text
    assert commit.json()["total_scopes_failed"] == 0, commit.text
    return {
        "headers": headers,
        "preview": preview.json(),
        "preview_body": preview_body,
        "commit": commit.json(),
        "body": body,
    }


async def _scope(db: AsyncSession) -> DHCPScope:
    db.expire_all()
    return (await db.execute(select(DHCPScope))).scalar_one()


@pytest.mark.asyncio
@pytest.mark.parametrize("asked", [None, False])
async def test_a_save_after_the_import_leaves_the_scope_on(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    asked: bool | None,
) -> None:
    extra = {} if asked is None else {"enable_scopes": asked}
    done = await _import(db_session, client, monkeypatch, members=(), **extra)
    assert done["preview"]["keeps_source_state"] is True
    assert "as Windows has it" in done["preview"]["activation_note"]
    assert done["commit"]["scopes"][0]["is_active"] is True
    warnings = done["commit"]["warnings"]
    assert not any("imported disabled" in w for w in warnings)
    assert any("switch it off on Windows" in w for w in warnings) is (asked is False)
    scope = await _scope(db_session)
    assert scope.is_active is True

    sent: list[dict[str, Any]] = []

    async def _probe(self: Any, server: Any, scope_ids: list[str]) -> dict[str, Any]:
        return {
            "scopes": {
                s: {
                    "present": True,
                    "is_active": True,
                    "start_ip": "10.250.5.10",
                    "end_ip": "10.250.5.200",
                }
                for s in scope_ids
            },
            "failover": None,
        }

    async def _state(self: Any, server: Any, scope_id: str) -> dict[str, Any]:
        return {"present": True, "state": "Active", "lease": 3600}

    async def _apply(self: Any, server: Any, **kw: Any) -> bool:
        sent.append(kw)
        return True

    monkeypatch.setattr(WindowsDHCPReadOnlyDriver, "probe_scopes", _probe)
    monkeypatch.setattr(WindowsDHCPReadOnlyDriver, "read_scope_state", _state)
    monkeypatch.setattr(WindowsDHCPReadOnlyDriver, "apply_scope", _apply)
    resp = await client.put(
        f"/api/v1/dhcp/scopes/{scope.id}", json={"lease_time": 7200}, headers=done["headers"]
    )
    assert resp.status_code == 200, resp.text
    assert [(kw["lease_seconds"], kw["is_active"]) for kw in sent] == [(7200, True)]


@pytest.mark.asyncio
async def test_a_scope_disabled_on_windows_stays_disabled(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = await _import(db_session, client, monkeypatch, members=(), windows_state=False)
    assert done["commit"]["scopes"][0]["is_active"] is False
    assert (await _scope(db_session)).is_active is False


@pytest.mark.asyncio
async def test_overwrite_repairs_a_scope_stored_disabled(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One an earlier import into the same group stored as disabled."""
    done = await _import(db_session, client, monkeypatch, members=())
    scope = await _scope(db_session)
    scope.is_active = False
    await db_session.commit()
    again = await client.post(
        "/api/v1/dhcp/import/windows/preview",
        json=done["preview_body"],
        headers=done["headers"],
    )
    assert again.status_code == 200, again.text
    conflict = again.json()["conflicts"][0]
    assert "The scope becomes enabled, as on the Windows server." in conflict["overwrite_changes"]
    assert not any("ticked" in line for line in conflict["overwrite_settings_kept"])
    resp = await client.post(
        "/api/v1/dhcp/import/windows/commit",
        json={**done["body"], "conflict_actions": {CIDR: {"action": "overwrite"}}},
        headers=done["headers"],
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["scopes"][0]["action_taken"] == "overwrote"
    assert (await _scope(db_session)).is_active is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("members", "source_in_group", "drop_source", "keeps"),
    [
        # Another Windows server's group: the next save creates the scope there,
        # and two servers would hand out the same addresses.
        (("windows_dhcp",), False, False, False),
        # The source's group with a second Windows server in it.
        (("windows_dhcp",), True, False, True),
        # A Kea server in the source's own group changes nothing for Windows.
        (("kea",), True, False, True),
        # A plan from a client that does not hand the server back.
        ((), True, True, True),
        # Kea would start serving: disabled, as #6197 made it.
        (("kea",), False, False, False),
        (("kea", "windows_dhcp"), False, False, False),
        ((), False, False, False),
    ],
)
async def test_which_groups_keep_the_state(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    members: tuple[str, ...],
    source_in_group: bool,
    drop_source: bool,
    keeps: bool,
) -> None:
    done = await _import(
        db_session,
        client,
        monkeypatch,
        members=members,
        source_in_group=source_in_group,
        drop_source=drop_source,
    )
    assert done["preview"]["keeps_source_state"] is keeps
    assert done["commit"]["scopes"][0]["is_active"] is keeps


@pytest.mark.asyncio
@pytest.mark.parametrize("source_in_group", [True, False])
async def test_the_copilot_says_which_it_is(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    source_in_group: bool,
) -> None:
    done = await _import(
        db_session, client, monkeypatch, members=(), source_in_group=source_in_group
    )
    args = CommitDHCPImportArgs(
        source="windows_dhcp",
        server_id=done["preview_body"]["server_id"],
        target_group_id=done["preview_body"]["target_group_id"],
    )
    user = (await db_session.execute(select(User))).scalars().first()
    assert user is not None

    proposal = await _preview_commit_dhcp_import(db_session, user, args)
    assert proposal.ok, proposal.detail
    assert ("as Windows has it" in proposal.preview_text) is source_in_group
    assert ("imported disabled" in proposal.preview_text) is not source_in_group

    found = await find_dhcp_import_preview(db_session, user, args)
    assert found["activation"] == (
        "Scopes are imported enabled or disabled as Windows has them."
        if source_in_group
        else "New scopes are imported disabled."
    )
