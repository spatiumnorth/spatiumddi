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
import importlib.util
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.drivers.dhcp.base import MACBlockDef, MACSyncError, ReservationItem
from app.models.dhcp import DHCPMACBlock, DHCPPool, DHCPScope, DHCPServer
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
        async def read_scope_state(self, _server: Any, _scope_id: str) -> dict[str, Any]:
            return {"present": True}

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
                elif op["op"] == "adopt":
                    assert "-Description $o.desc -Force" in script
                    self.entries[op["mac"]] = op["desc"][:127]
                else:
                    self.entries[op["mac"]] = op["desc"][:127]
                    added += 1
            if "Set-DhcpServerv4FilterList -Deny $true" in script:
                self.enabled = True
            return json.dumps({"added": added, "removed": removed, "errors": errors})
        if "Get-DhcpServerv4FilterList" in script:
            state = json.dumps({"enabled": self.enabled, "entries": rows})
            if "ToBase64String" in script:
                return base64.b64encode(state.encode("utf-8")).decode("ascii")
            return state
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


def _counts(result: Any) -> tuple[int, int]:
    return (result.added, result.removed)


_OURS = windows.MAC_BLOCK_MARKER + "rogue"
_MIGRATION = "d1a6f4c8b2e9_dhcp_server_deny_filter_state.py"


@pytest.mark.asyncio
async def test_a_block_turns_the_deny_list_on_and_an_unblock_removes_only_ours(
    driver, monkeypatch
) -> None:
    by_hand = {"0A-00-00-00-00-99": "added by hand", "0A-00-00-00-00-98": ""}
    server = FakeFilterServer(by_hand)
    monkeypatch.setattr(windows, "_run_ps", server)

    result = await driver.sync_mac_blocks(_SERVER, desired=[_block(1)])
    assert _counts(result) == (1, 0)
    assert result.enabled_now is True and result.deny_enabled is True
    assert {e["mac"] for e in result.others} == set(by_hand)
    assert server.enabled is True
    assert server.entries == {**by_hand, "02-00-00-00-00-01": _OURS}

    assert _counts(await driver.sync_mac_blocks(_SERVER, desired=[])) == (0, 1)
    assert server.entries == by_hand
    assert server.enabled is True  # never switched off


@pytest.mark.asyncio
async def test_a_block_over_a_hand_added_entry_changes_nothing_on_it(driver, monkeypatch) -> None:
    server = FakeFilterServer({"02-00-00-00-00-01": "printer we banned"}, enabled=True)
    monkeypatch.setattr(windows, "_run_ps", server)
    for desired in ([_block(1)], []):
        assert _counts(await driver.sync_mac_blocks(_SERVER, desired=desired)) == (0, 0)
        assert server.entries == {"02-00-00-00-00-01": "printer we banned"}


@pytest.mark.asyncio
async def test_an_unmarked_entry_from_an_earlier_release_is_kept(driver, monkeypatch) -> None:
    """1.0.x and 1.1.0 wrote the reason or description with no marker, which
    cannot be told from a hand-added entry."""
    server = FakeFilterServer({"02-00-00-00-00-01": "rogue"}, enabled=True)
    monkeypatch.setattr(windows, "_run_ps", server)
    assert _counts(await driver.sync_mac_blocks(_SERVER, desired=[])) == (0, 0)
    assert server.entries == {"02-00-00-00-00-01": "rogue"}


def _upgraded(*rows: tuple[int, str]) -> SimpleNamespace:
    """A server row holding the blocks that existed when it was upgraded."""
    legacy = [{"mac": f"02:00:00:00:00:{n:02x}", "text": text} for n, text in rows]
    return SimpleNamespace(**vars(_SERVER), deny_legacy_blocks=legacy)


def _mac(n: int) -> str:
    return f"02-00-00-00-00-{n:02X}"


@pytest.mark.asyncio
async def test_an_entry_an_earlier_release_wrote_for_a_block_gets_the_marker(
    driver, monkeypatch
) -> None:
    # 1.1.0 sent the whole text; Windows kept 127 UTF-16 units of it, which
    # can cut a surrogate pair in two.
    long_text = "é" * 300
    split_pair = "\U0001f512" * 100
    server = FakeFilterServer(
        {
            _mac(1): "rogue",
            _mac(2): long_text[:127],
            _mac(3): "\U0001f512" * 63 + "\ufffd",
        }
    )
    monkeypatch.setattr(windows, "_run_ps", server)
    upgraded = _upgraded((1, "rogue"), (2, long_text), (3, split_pair))
    blocks = [_block(1), _block(2), _block(3)]

    result = await driver.sync_mac_blocks(upgraded, desired=blocks)
    assert _counts(result) == (0, 0) and result.others == ()
    assert all(d.startswith(windows.MAC_BLOCK_MARKER) for d in server.entries.values())
    assert server.entries[_mac(1)] == _OURS
    assert server.entries[_mac(2)] == (windows.MAC_BLOCK_MARKER + long_text)[:127]

    # Once: the marked entries are ordinary ones from here on.
    writes = len(server.scripts)
    await driver.sync_mac_blocks(upgraded, desired=blocks)
    assert len(server.scripts) == writes + 1

    assert _counts(await driver.sync_mac_blocks(_SERVER, desired=[])) == (0, 3)
    assert server.entries == {}


@pytest.mark.asyncio
async def test_only_the_exact_text_is_adopted(driver, monkeypatch) -> None:
    entries = {
        _mac(1): "printer we banned",  # added by hand for a blocked address
        _mac(2): "",  # added by hand with no text
        _mac(3): "rogue",  # the block's text was edited before the upgrade
        _mac(4): "Rogue",  # differs in case only
        _mac(5): "rogue",  # blocked only since the upgrade
    }
    server = FakeFilterServer(entries, enabled=True)
    monkeypatch.setattr(windows, "_run_ps", server)
    upgraded = _upgraded((1, "rogue"), (2, "rogue"), (3, "edited"), (4, "rogue"))

    result = await driver.sync_mac_blocks(upgraded, desired=[_block(n) for n in range(1, 6)])
    assert _counts(result) == (0, 0)
    assert server.entries == entries
    assert {e["mac"] for e in result.others} == set(entries)


@pytest.mark.asyncio
async def test_a_block_removed_before_the_first_sync_still_loses_its_old_entry(
    driver, monkeypatch
) -> None:
    server = FakeFilterServer(
        {_mac(1): "rogue", _mac(2): "other", _mac(3): "by hand"}, enabled=False
    )
    monkeypatch.setattr(windows, "_run_ps", server)
    # 1 was lifted since the upgrade; 2 was already disabled or expired then.
    upgraded = _upgraded((1, "rogue"), (2, "other"), (3, "rogue"))

    result = await driver.sync_mac_blocks(upgraded, desired=[])
    assert _counts(result) == (0, 2)
    assert server.entries == {_mac(3): "by hand"}
    assert server.enabled is False  # nothing is blocked, so it stays off
    assert result.legacy_pending == ()


@pytest.mark.asyncio
async def test_only_a_refused_take_over_stays_pending(driver, monkeypatch) -> None:
    """A block Windows always refuses (an Allow-listed MAC) must not keep the
    whole snapshot, and with it the licence to remove unmarked entries, alive."""
    server = FakeFilterServer({_mac(1): "rogue", _mac(2): "rogue"}, enabled=True)
    server.refuse = {_mac(2), _mac(9)}
    monkeypatch.setattr(windows, "_run_ps", server)
    upgraded = _upgraded((1, "rogue"), (2, "rogue"), (3, "rogue"))

    with pytest.raises(MACSyncError) as exc:
        await driver.sync_mac_blocks(upgraded, desired=[_block(9)])
    assert [r["mac"] for r in exc.value.result.legacy_pending] == ["02:00:00:00:00:02"]


@pytest.mark.asyncio
async def test_the_upgrade_remembers_the_blocks_and_the_first_sync_forgets_them(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The migration's snapshot holds the text 1.0.0 to 1.1.1 wrote, and the
    periodic sync reaches a server with a snapshot even with nothing blocked."""
    from app.drivers.dhcp.base import MACSyncResult
    from app.tasks import dhcp_mac_blocks
    from tests.test_dhcp_agentless_intervals_4759 import _use_test_db

    path = Path(__file__).parents[1] / "alembic/versions" / _MIGRATION
    spec = importlib.util.spec_from_file_location("mig_6180", path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    srv, _scope, _subnet = await _fixture(db_session)
    group_id, srv_id = srv.server_group_id, srv.id
    past = datetime.now(UTC) - timedelta(days=1)
    for n, extra in enumerate(
        (
            {"reason": "rogue", "description": "lost laptop"},
            {"reason": "rogue", "description": ""},
            {"enabled": False},
            {"expires_at": past},
        ),
        start=1,
    ):
        db_session.add(DHCPMACBlock(group_id=group_id, mac_address=f"02:00:00:00:00:0{n}", **extra))
    await db_session.flush()
    await db_session.execute(text(migration.SNAPSHOT_LEGACY_BLOCKS))
    await db_session.commit()

    db_session.expire_all()
    row = await db_session.get(DHCPServer, srv_id)
    assert row is not None and row.deny_legacy_blocks is not None
    assert sorted((r["mac"], r["text"]) for r in row.deny_legacy_blocks) == [
        ("02:00:00:00:00:01", "lost laptop"),
        ("02:00:00:00:00:02", "rogue"),
        ("02:00:00:00:00:03", "other"),
        ("02:00:00:00:00:04", "other"),
    ]

    for block in (await db_session.execute(select(DHCPMACBlock))).scalars():
        await db_session.delete(block)
    await db_session.commit()
    seen: list[Any] = []

    class _Drv:
        async def sync_mac_blocks(self, server: Any, *, desired: Any) -> MACSyncResult:
            seen.append(server.deny_legacy_blocks)
            return MACSyncResult(removed=1, deny_enabled=False)

    monkeypatch.setattr(dhcp_mac_blocks, "get_driver", lambda _name: _Drv())
    _use_test_db(monkeypatch, dhcp_mac_blocks)
    await dhcp_mac_blocks._run_sync(force=True)

    assert len(seen) == 1 and len(seen[0]) == 4
    db_session.expire_all()
    row = await db_session.get(DHCPServer, srv_id)
    assert row is not None and row.deny_legacy_blocks is None


@pytest.mark.asyncio
async def test_a_disabled_list_is_enabled_even_with_nothing_to_change(driver, monkeypatch) -> None:
    server = FakeFilterServer({"02-00-00-00-00-01": _OURS})
    monkeypatch.setattr(windows, "_run_ps", server)
    assert _counts(await driver.sync_mac_blocks(_SERVER, desired=[_block(1)])) == (0, 0)
    assert server.enabled is True
    assert _counts(await driver.sync_mac_blocks(_SERVER, desired=[_block(1)])) == (0, 0)
    assert len(server.scripts) == 3  # read, enable, read


@pytest.mark.asyncio
async def test_a_refused_removal_is_an_error_not_a_count(driver, monkeypatch) -> None:
    server = FakeFilterServer({"02-00-00-00-00-01": _OURS}, enabled=True)
    server.refuse = {"02-00-00-00-00-01"}
    monkeypatch.setattr(windows, "_run_ps", server)
    with pytest.raises(RuntimeError, match="refused"):
        await driver.sync_mac_blocks(_SERVER, desired=[])


@pytest.mark.asyncio
async def test_a_large_block_list_is_sent_in_several_scripts(driver, monkeypatch) -> None:
    server = FakeFilterServer({})
    monkeypatch.setattr(windows, "_run_ps", server)
    blocks = [_block(n) for n in range(1, 151)]
    assert _counts(await driver.sync_mac_blocks(_SERVER, desired=blocks)) == (150, 0)
    assert all(
        windows.encoded_command_len(s) <= windows.MAX_ENCODED_COMMAND for s in server.scripts
    )
    assert server.enabled is True


@pytest.mark.asyncio
async def test_manual_sync_records_and_warns_about_entries_added_on_the_server(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With nothing blocked a manual sync removes nothing that is not ours;
    it records the other entries for the MAC Blocks page."""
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
    server = FakeFilterServer({"0A-00-00-00-00-99": "added by hand"}, enabled=True)
    real = windows.WindowsDHCPReadOnlyDriver()

    class _Drv:
        async def sync_mac_blocks(self, srv_: Any, *, desired: Any) -> Any:
            monkeypatch.setattr(windows, "_run_ps", server)
            monkeypatch.setattr(windows, "_load_credentials", lambda s: {})
            return await real.sync_mac_blocks(srv_, desired=desired)

    monkeypatch.setattr(servers_api, "get_driver", lambda _name: _Drv())
    monkeypatch.setattr(servers_api, "is_agentless", lambda _name: True)
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    r = await client.post(f"/api/v1/dhcp/servers/{srv.id}/sync-leases", headers=headers)
    assert r.status_code == 200, r.text
    assert any("0A-00-00-00-00-99" in w for w in r.json()["warnings"])
    assert server.entries == {"0A-00-00-00-00-99": "added by hand"}

    listed = await client.get(
        f"/api/v1/dhcp/server-groups/{srv.server_group_id}/mac-blocks/server-entries",
        headers=headers,
    )
    assert listed.status_code == 200, listed.text
    (row,) = listed.json()
    assert row["enabled"] is True and row["error"] is None and row["read_at"]
    assert row["entries"] == [
        {"mac_address": "0a:00:00:00:00:99", "description": "added by hand", "also_blocked": False}
    ]


def test_a_server_that_cannot_be_read_keeps_what_was_read_and_says_so() -> None:
    from app.services.dhcp.deny_filter import deny_state

    before = {"read_at": "2026-12-22T00:00:00+00:00", "entries": [{"mac": "X"}], "enabled": True}
    after = deny_state(before, None, "timed out")
    assert after == {**before, "error": "timed out"}
    assert deny_state(None, None, "timed out") == {"error": "timed out"}


@pytest.mark.asyncio
async def test_the_periodic_sync_records_the_entries_and_the_copilot_lists_them(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.drivers.dhcp.base import MACSyncResult
    from app.services.ai.tools.dhcp import ListDHCPMACBlocksArgs, list_dhcp_mac_blocks
    from app.tasks import dhcp_mac_blocks
    from tests.test_dhcp_agentless_intervals_4759 import _use_test_db

    srv, _scope, _subnet = await _fixture(db_session)
    group_id, srv_id = srv.server_group_id, srv.id
    db_session.add(DHCPMACBlock(group_id=group_id, mac_address="02:00:00:00:00:01"))
    await db_session.commit()

    class _Drv:
        async def sync_mac_blocks(self, _server: Any, *, desired: Any) -> MACSyncResult:
            return MACSyncResult(
                added=1,
                deny_enabled=True,
                enabled_now=True,
                others=({"mac": "0A-00-00-00-00-99", "description": "added by hand"},),
            )

    monkeypatch.setattr(dhcp_mac_blocks, "get_driver", lambda _name: _Drv())
    _use_test_db(monkeypatch, dhcp_mac_blocks)
    await dhcp_mac_blocks._run_sync(force=True)

    db_session.expire_all()
    row = await db_session.get(DHCPServer, srv_id)
    assert row is not None and row.deny_filter_state is not None
    assert row.deny_filter_state["entries"][0]["mac"] == "0A-00-00-00-00-99"

    listed = await list_dhcp_mac_blocks(
        db_session, None, ListDHCPMACBlocksArgs(group_id=str(group_id))  # type: ignore[arg-type]
    )
    assert [(r["source"], r["mac_address"]) for r in listed] == [
        ("spatiumddi", "02:00:00:00:00:01"),
        ("added_on_server", "0a:00:00:00:00:99"),
    ]


@pytest.mark.asyncio
async def test_a_refused_deny_change_carries_the_windows_error_id(driver, monkeypatch) -> None:
    """#6658 — the id holds the Win32 code, as "WIN32 5" for missing rights."""
    read = base64.b64encode(json.dumps({"enabled": True, "entries": []}).encode()).decode()
    changed = json.dumps({"added": 1, "removed": 0, "errors": []})
    ran: list[str] = []

    def answer(server: Any, creds: Any, script: str, **_kw: Any) -> str:
        ran.append(script)
        return read if len(ran) == 1 else changed

    monkeypatch.setattr(windows, "_run_ps", answer)
    await driver.sync_mac_blocks(_SERVER, desired=[_block(1)])
    assert '$why = "$($_.Exception.Message) ($($_.FullyQualifiedErrorId))"' in ran[-1]
