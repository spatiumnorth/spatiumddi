"""Windows DHCP defects found against real Windows Server 2025.

#6178 the lease time is stored as option 51, which the option reconcile
removed (lease time 0) or wrote back from a stale import (new value ignored);
#6183 ``Set-DhcpServerv4Reservation`` takes no ``-ScopeId``; #6180 the deny
filter list was never enabled and ``Remove-DhcpServerv4Filter`` has no
``-List``; #6173 option values need ``-Force``; #6184 the version text.

``FakeFilterServer`` answers the deny-filter scripts the way Windows does,
including refusing a parameter that does not exist.
"""

from __future__ import annotations

import base64
import json
import re
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.drivers.dhcp.base import MACBlockDef, ReservationItem
from app.models.dhcp import DHCPPool, DHCPScope
from app.services.dhcp import pull_leases as pl
from app.services.dhcp import windows_writethrough as wt
from app.services.dhcp_import import windows_dhcp_pull
from tests.test_dhcp_windows_scope_sync import _fixture, _patch, wire_scope

_SERVER = SimpleNamespace(id="s1", name="dhcp1", host="dhcp1.corp.example")


class _PS:
    def __init__(self, stdout: str = "OK") -> None:
        self.stdout = stdout
        self.scripts: list[str] = []

    def __call__(self, server: Any, creds: Any, script: str, **_kw: Any) -> str:
        self.scripts.append(script)
        return self.stdout


@pytest.fixture
def driver(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return windows.WindowsDHCPReadOnlyDriver()


def _payload(script: str) -> Any:
    found = re.search(r"FromBase64String\(\s*'([A-Za-z0-9+/=]+)'\)", script)
    assert found
    return json.loads(base64.b64decode(found.group(1)))


def _commands(script: str, cmdlet: str) -> list[str]:
    """Each call of ``cmdlet`` with its backtick continuation lines joined."""
    joined = re.sub(r"`\s*\n\s*", " ", script)
    return [line for line in joined.splitlines() if cmdlet in line and "#" not in line]


async def _apply(driver: Any, monkeypatch: pytest.MonkeyPatch, options: dict[str, Any]) -> str:
    ps = _PS()
    monkeypatch.setattr(windows, "_run_ps", ps)
    await driver.apply_scope(
        _SERVER,
        scope_id="10.1.2.0",
        subnet_mask="255.255.255.0",
        start_range="10.1.2.10",
        end_range="10.1.2.200",
        name="office",
        description="",
        lease_seconds=14400,
        is_active=True,
        options=options,
    )
    return ps.scripts[0]


# ── #6178 lease time ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_scope_save_never_writes_or_removes_option_51(driver, monkeypatch) -> None:
    script = await _apply(driver, monkeypatch, {"routers": ["10.1.2.1"], "opt-51": ["691200"]})
    assert set(_payload(script)["options"]) == {"3"}
    # The prune keeps 51 (the lease time) and 81 (the DNS update settings).
    assert "@($desiredIds + 51, 81) -notcontains" in script


def _wire_json(**overrides: Any) -> str:
    scope = {
        "scope_id": "10.1.2.0",
        "subnet_mask": "255.255.255.0",
        "lease_duration_seconds": 0,
        "state": "Active",
        "options": {
            "51": {"name": "Lease", "value": ["691200"]},
            "3": {"name": "Router", "value": ["10.1.2.1"]},
        },
    }
    scope.update(overrides)
    return json.dumps([scope])


def test_option_51_is_not_imported_and_a_zero_lease_is_reported_as_zero() -> None:
    [scope] = windows._parse_scopes(_wire_json())
    assert scope["options"] == {"routers": ["10.1.2.1"]}
    assert scope["lease_time"] == 0


def test_an_unlimited_lease_does_not_break_the_read() -> None:
    # TimeSpan.MaxValue.TotalSeconds, what Windows reports for "Unlimited".
    # An [int] cast of it aborts the whole topology script.
    assert "[long]$s.LeaseDuration.TotalSeconds" in windows._PS_LIST_TOPOLOGY
    assert windows.encoded_command_len(windows._PS_LIST_TOPOLOGY) <= windows.MAX_ENCODED_COMMAND
    [scope] = windows._parse_scopes(_wire_json(lease_duration_seconds=922337203685))
    assert (scope["lease_time"], scope["lease_unlimited"]) == (0, True)

    imported = windows_dhcp_pull._scope_from_dict(scope)
    assert imported is not None
    assert imported.lease_time == 86400
    assert any("unlimited lease" in w for w in imported.parse_warnings)


@pytest.mark.asyncio
async def test_sync_keeps_the_stored_lease_when_windows_has_none(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv, scope, _subnet = await _fixture(db_session)
    scope.lease_time = 14400
    scope.options = {"opt-51": ["691200"]}
    await db_session.commit()

    _patch(monkeypatch, [{**wire_scope(), "lease_time": 0}])
    result = await pl.pull_leases_from_server(db_session, srv, apply=True)
    await db_session.commit()
    await db_session.refresh(scope)

    assert scope.lease_time == 14400
    assert scope.options == {}
    assert any("no lease time" in w for w in result.warnings)


@pytest.mark.asyncio
async def test_saving_a_scope_drops_a_stored_option_51(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _srv, scope, _subnet = await _fixture(db_session)
    scope.options = {"opt-51": ["691200"], "routers": ["10.20.0.1"]}
    scope.lease_time = 7200
    db_session.add(
        DHCPPool(
            scope_id=scope.id, start_ip="10.20.0.100", end_ip="10.20.0.200", pool_type="dynamic"
        )
    )
    await db_session.flush()
    sent: dict[str, Any] = {}

    class _Drv:
        async def apply_scope(self, _server: Any, **kw: Any) -> bool:
            sent.update(kw)
            return True

    monkeypatch.setattr(wt, "get_driver", lambda _name: _Drv())
    await wt.push_scope_upsert(db_session, scope)

    assert sent["lease_seconds"] == 7200
    assert sent["options"] == {"routers": ["10.20.0.1"]}
    assert (await db_session.get(DHCPScope, scope.id)).options == {"routers": ["10.20.0.1"]}


@pytest.mark.asyncio
async def test_a_scope_save_leaves_room_for_the_options(driver, monkeypatch) -> None:
    # The script is not chunked: what it spends on itself, the description and
    # options cannot use. A long description and the usual options must fit.
    ps = _PS()
    monkeypatch.setattr(windows, "_run_ps", ps)
    await driver.apply_scope(
        _SERVER,
        scope_id="10.100.100.0",
        subnet_mask="255.255.255.0",
        start_range="10.100.100.100",
        end_range="10.100.100.200",
        name="office",
        description="d" * 650,
        lease_seconds=86400,
        is_active=True,
        options={
            "routers": ["10.100.100.1"],
            "dns-servers": ["10.100.100.2", "10.100.100.3"],
            "domain-name": "corp.example.com",
            "ntp-servers": ["10.100.100.4"],
            "tftp-server-name": "tftp.corp.example.com",
            "bootfile-name": "ipxe.efi",
        },
    )
    assert windows.encoded_command_len(ps.scripts[0]) <= windows.MAX_ENCODED_COMMAND


# ── #6173 / #6183 ────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_option_values_are_written_with_force(driver, monkeypatch) -> None:
    script = await _apply(driver, monkeypatch, {"dns-servers": ["10.1.2.250"]})
    [call] = _commands(script, "Set-DhcpServerv4OptionValue")
    assert "-Force" in call


@pytest.mark.asyncio
async def test_reservation_edit_passes_no_scope_id_to_set(driver, monkeypatch) -> None:
    ps = _PS()
    monkeypatch.setattr(windows, "_run_ps", ps)
    await driver.apply_reservation(
        _SERVER, scope_id="10.1.2.0", ip_address="10.1.2.5", mac_address="02:00:00:00:00:01"
    )
    ps.stdout = '{"index":0,"ok":true,"error":null}'
    await driver.apply_reservations(
        _SERVER,
        items=[
            ReservationItem(
                scope_id="10.1.2.0", ip_address="10.1.2.5", mac_address="02:00:00:00:00:01"
            )
        ],
    )
    for script in ps.scripts:
        [call] = _commands(script, "Set-DhcpServerv4Reservation")
        assert "-ScopeId" not in call
        assert "-IPAddress" in call


# ── #6184 ────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_health_check_reports_the_version_numbers(driver, monkeypatch) -> None:
    def windows_answer(server: Any, creds: Any, script: str, **_kw: Any) -> str:
        if "MajorVersion" in script:
            return "10.0\r\n"
        return "DhcpServerVersion\r\n"

    monkeypatch.setattr(windows, "_run_ps", windows_answer)
    assert await driver.health_check(_SERVER) == (True, "windows_dhcp reachable (version 10.0)")
    assert await windows.test_winrm_credentials("dhcp1", {}) == (
        True,
        "windows_dhcp reachable (version 10.0)",
    )


# ── #6180 MAC blocks ─────────────────────────────────────────────


class FakeFilterServer:
    def __init__(self, entries: dict[str, str], enabled: bool = False) -> None:
        self.entries = dict(entries)
        self.enabled = enabled
        self.scripts: list[str] = []
        self.refuse: set[str] = set()

    def __call__(self, server: Any, creds: Any, script: str, **_kw: Any) -> str:
        self.scripts.append(script)
        rows = [{"mac": m, "description": d} for m, d in self.entries.items()]
        if "ConvertFrom-Json" in script:
            added = removed = 0
            errors: list[str] = []
            for op in _payload(script):
                if op["mac"] in self.refuse:
                    errors.append(f"{op['op']} {op['mac']}: refused")
                elif op["op"] == "remove":
                    assert "Remove-DhcpServerv4Filter -MacAddress" in script
                    del self.entries[op["mac"]]
                    removed += 1
                else:
                    self.entries[op["mac"]] = op["desc"]
                    added += 1
            if "Set-DhcpServerv4FilterList -Deny $true" in script:
                self.enabled = True
            return json.dumps({"added": added, "removed": removed, "errors": errors})
        if "Get-DhcpServerv4FilterList" in script:
            return json.dumps({"enabled": self.enabled, "entries": rows})
        # Plain cmdlet lines, one per change, errors swallowed.
        for line in script.splitlines():
            mac = re.search(r"-MacAddress '([^']+)'", line)
            if mac and line.startswith("Add-"):
                self.entries[mac.group(1)] = ""
            elif mac and line.startswith("Remove-") and "-List" not in line:
                self.entries.pop(mac.group(1), None)
        return json.dumps(rows)


def _block(n: int) -> MACBlockDef:
    return MACBlockDef(mac_address=f"02:00:00:00:00:{n:02x}", reason="rogue", description="")


@pytest.mark.asyncio
async def test_a_block_turns_the_deny_list_on_and_an_unblock_removes_it(
    driver, monkeypatch
) -> None:
    server = FakeFilterServer({"0A-00-00-00-00-99": "added by hand"})
    monkeypatch.setattr(windows, "_run_ps", server)

    assert await driver.sync_mac_blocks(_SERVER, desired=[_block(1)]) == (1, 1)
    # The hand-added entry goes before the list is switched on.
    assert server.enabled is True
    assert set(server.entries) == {"02-00-00-00-00-01"}

    assert await driver.sync_mac_blocks(_SERVER, desired=[]) == (0, 1)
    assert server.entries == {}
    assert server.enabled is True  # never switched off


@pytest.mark.asyncio
async def test_a_disabled_list_is_enabled_even_with_nothing_to_change(driver, monkeypatch) -> None:
    server = FakeFilterServer({"02-00-00-00-00-01": "rogue"})
    monkeypatch.setattr(windows, "_run_ps", server)
    assert await driver.sync_mac_blocks(_SERVER, desired=[_block(1)]) == (0, 0)
    assert server.enabled is True
    assert await driver.sync_mac_blocks(_SERVER, desired=[_block(1)]) == (0, 0)
    assert len(server.scripts) == 3  # read, enable, read


@pytest.mark.asyncio
async def test_a_refused_removal_is_an_error_not_a_count(driver, monkeypatch) -> None:
    server = FakeFilterServer({"02-00-00-00-00-01": "rogue"}, enabled=True)
    server.refuse = {"02-00-00-00-00-01"}
    monkeypatch.setattr(windows, "_run_ps", server)
    with pytest.raises(RuntimeError, match="refused"):
        await driver.sync_mac_blocks(_SERVER, desired=[])


@pytest.mark.asyncio
async def test_a_large_block_list_is_sent_in_several_scripts(driver, monkeypatch) -> None:
    server = FakeFilterServer({})
    monkeypatch.setattr(windows, "_run_ps", server)
    blocks = [_block(n) for n in range(1, 151)]
    assert await driver.sync_mac_blocks(_SERVER, desired=blocks) == (150, 0)
    assert all(
        windows.encoded_command_len(s) <= windows.MAX_ENCODED_COMMAND for s in server.scripts
    )
    assert server.enabled is True


@pytest.mark.asyncio
async def test_manual_sync_leaves_a_server_that_never_had_a_block_alone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``sync-leases`` must apply the periodic task's skip: now that removal
    works, syncing with no blocks would delete hand-added deny entries."""
    from app.api.v1.dhcp import servers as servers_api
    from app.core.security import create_access_token, hash_password
    from app.models.auth import User

    srv, _scope, _subnet = await _fixture(db_session)
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    _patch(monkeypatch, [])
    calls: list[Any] = []

    class _Drv:
        async def sync_mac_blocks(self, _server: Any, *, desired: Any) -> tuple[int, int]:
            calls.append(desired)
            return (0, 0)

    monkeypatch.setattr(servers_api, "get_driver", lambda _name: _Drv())
    monkeypatch.setattr(servers_api, "is_agentless", lambda _name: True)
    r = await client.post(
        f"/api/v1/dhcp/servers/{srv.id}/sync-leases",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
    )
    assert r.status_code == 200, r.text
    assert calls == []
