"""A DHCP way back names the devices Windows does not know of (#7394)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.drivers.dhcp import windows as windows_drv
from app.models.cutover import CutoverItem
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer
from app.services.cutover import runbook as runbook_mod
from app.services.cutover import switch as switch_svc
from tests.test_cutover import _plan_with_item, _Switch, _user
from tests.test_cutover import switch as switch  # noqa: F401 — the fixture


async def _lease(switch: _Switch, ip: str, mac: str, **kw: Any) -> None:
    async with switch.sessions() as db:
        scope = await db.get(DHCPScope, switch.scope_id)
        assert scope is not None
        server_id = await db.scalar(
            select(DHCPServer.id).where(DHCPServer.server_group_id == scope.group_id)
        )
        db.add(
            DHCPLease(
                server_id=server_id,
                scope_id=scope.id,
                ip_address=ip,
                mac_address=mac,
                **kw,
            )
        )
        await db.commit()


async def _switch_with_leases(switch: _Switch) -> None:
    assert (await switch.post("cutover", force=True)).status_code == 200
    await _lease(switch, "10.20.0.100", "aa:bb:cc:00:00:01", hostname="known-lease")
    await _lease(switch, "10.20.0.101", "aa:bb:cc:00:00:02", hostname="newcomer")
    past = datetime.now(UTC) - timedelta(hours=1)
    await _lease(switch, "10.20.0.102", "aa:bb:cc:00:00:03", expires_at=past)
    await _lease(switch, "10.20.0.103", "aa:bb:cc:00:00:04", state="released")


async def test_way_back_names_the_devices_windows_does_not_know(switch: _Switch) -> None:
    await _switch_with_leases(switch)
    switch.windows._leases = [{"ip_address": "10.20.0.100", "mac_address": "aa:bb:cc:00:00:01"}]

    res = await switch.post("rollback")
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["clients_to_check"] == [
        {"ip_address": "10.20.0.101", "mac_address": "aa:bb:cc:00:00:02", "hostname": "newcomer"}
    ]
    assert "1 device(s)" in body["warnings"][0]
    assert any("Add-DhcpServerv4Reservation" in step for step in body["instructions"])
    assert body["recovery_estimate_seconds"] == 86400
    # Kept with the plan, not only in this one answer.
    last = (await switch.events())[-1]
    assert last["detail"]["clients_to_check"] == body["clients_to_check"]


async def test_way_back_lists_every_holder_when_windows_cannot_be_read(
    switch: _Switch,
) -> None:
    await _switch_with_leases(switch)

    async def _unreadable(server: Any, scope_id: str) -> list[dict[str, Any]]:
        raise RuntimeError("access denied")

    switch.windows.get_scope_holders = _unreadable  # type: ignore[method-assign]

    res = await switch.post("rollback")
    assert res.status_code == 200, res.text
    assert [c["ip_address"] for c in res.json()["clients_to_check"]] == [
        "10.20.0.100",
        "10.20.0.101",
    ]
    assert "could not be read" in res.json()["warnings"][0]


async def test_way_back_is_recorded_before_windows_is_read_again(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Windows server that hangs on the lease read cannot undo the record."""
    await _switch_with_leases(switch)
    monkeypatch.setattr(switch_svc, "_WAY_BACK_ANSWER_SECONDS", 0)
    monkeypatch.setattr(switch_svc, "_WAY_BACK_READ_MIN_SECONDS", 0.05)
    stages: list[str] = []

    async def _hangs(server: Any, scope_id: str) -> list[dict[str, Any]]:
        async with switch.sessions() as db:
            stages.extend((await db.execute(select(CutoverItem.stage))).scalars().all())
        await asyncio.sleep(30)
        return []

    switch.windows.get_scope_holders = _hangs  # type: ignore[method-assign]

    res = await switch.post("rollback")
    assert res.status_code == 200, res.text
    assert stages == ["rolled_back"]
    assert "could not be read" in res.json()["warnings"][0]


def test_way_back_answers_before_the_console_gives_up() -> None:
    """nginx waits 60 s for an answer; the read has to end well before."""
    longest = switch_svc._WAY_BACK_ANSWER_SECONDS + switch_svc._WAY_BACK_READ_MIN_SECONDS
    assert longest <= 50


async def test_holders_are_read_in_one_call_for_one_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scripts: list[str] = []
    rows = [
        {"IPAddress": "10.20.0.5", "ClientId": "aa-bb-cc-00-00-05", "AddressState": "Active"},
        {"IPAddress": "10.20.0.6", "ClientId": "aa-bb-cc-00-00-06", "AddressState": "Expired"},
        {
            "IPAddress": "10.20.0.7",
            "ClientId": "aa-bb-cc-00-00-07",
            "AddressState": "ActiveReservation",
        },
    ]

    def _run(server: Any, creds: Any, script: str, **kw: Any) -> str:
        scripts.append(script)
        return json.dumps(rows)

    monkeypatch.setattr(windows_drv, "_load_credentials", lambda server: {})
    monkeypatch.setattr(windows_drv, "_run_ps", _run)

    held = await windows_drv.WindowsDHCPReadOnlyDriver().get_scope_holders(object(), "10.20.0.0")

    assert [h["ip_address"] for h in held] == ["10.20.0.5", "10.20.0.7"]
    assert len(scripts) == 1
    assert "Get-DhcpServerv4Scope" not in scripts[0], "not the whole server"
    assert "Get-DhcpServerv4Reservation -ScopeId $sid" in scripts[0]


async def test_runbook_rollback_speaks_of_newer_devices(db_session) -> None:  # type: ignore[no-untyped-def]
    user = await _user(db_session)
    plan, item = await _plan_with_item(
        db_session, kind="dhcp_scope", source_ref="10.20.0.0", user=user
    )

    text = runbook_mod.render_runbook(plan, [item], source_dhcp_host="dc01")

    rollback = text.split("#### Rollback")[1].split("## After the window")[0]
    assert "after the switch" in rollback
    assert "Add-DhcpServerv4Reservation -ComputerName 'dc01'" in rollback
    assert "invisible to the client." not in rollback
