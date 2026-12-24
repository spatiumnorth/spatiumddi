"""#6281 — two MAC block syncs at once on one Windows DHCP server.

Both removed the same Deny entry and the second reported "deny filter change
refused: ... is not present". One sync now runs per server, a run that finds it
busy queues itself again instead of losing its change, and a refused change the
server already reflects is not an error.

The concurrency tests use separate sessions and lock connections against the
real Postgres. The script tests run the generated PowerShell with stand-in
cmdlets and skip where there is no ``pwsh``.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.drivers.dhcp.base import MACSyncResult
from app.models.dhcp import DHCPMACBlock, DHCPServer
from app.services.dhcp.deny_filter import _SYNC_LOCK_NS, deny_sync_lock
from app.tasks import dhcp_mac_blocks, module_gate
from tests.conftest import _test_engine
from tests.test_dhcp_agentless_intervals_4759 import _server, _use_test_db

_OURS = windows.MAC_BLOCK_MARKER + "other"


class _Windows:
    """The deny list behind ``_run_ps``. Removing a missing entry is refused."""

    def __init__(self, entries: dict[str, str]) -> None:
        self.entries = dict(entries)
        self.removes: list[str] = []
        self.reading = threading.Event()
        self.go = threading.Event()
        self._held = False

    def __call__(self, server: Any, creds: Any, script: str, **_kw: Any) -> str:
        from tests.test_dhcp_windows_lab_fixes_6178 import _payload

        if "ConvertFrom-Json" not in script:
            import base64

            rows = [{"mac": m, "description": d} for m, d in self.entries.items()]
            state = json.dumps({"enabled": True, "entries": rows})
            if not self._held:
                # Hold the first sync between its read and its change.
                self._held = True
                self.reading.set()
                assert self.go.wait(30)
            return base64.b64encode(state.encode()).decode()
        added = removed = 0
        errors: list[str] = []
        for op in _payload(script):
            if op["op"] == "remove":
                self.removes.append(op["mac"])
                if self.entries.pop(op["mac"], None) is None:
                    errors.append(f"remove {op['mac']}: Filter is not present")
                else:
                    removed += 1
            else:
                self.entries[op["mac"]] = op["desc"]
                added += 1
        return json.dumps({"added": added, "removed": removed, "errors": errors})


def _use_fake(monkeypatch: pytest.MonkeyPatch, server: _Windows) -> None:
    _use_test_db(monkeypatch, dhcp_mac_blocks)
    monkeypatch.setattr(windows, "_run_ps", server)
    monkeypatch.setattr(windows, "_load_credentials", lambda s: {})
    monkeypatch.setattr(
        dhcp_mac_blocks, "get_driver", lambda _name: windows.WindowsDHCPReadOnlyDriver()
    )


@pytest.mark.asyncio
async def test_a_second_sync_neither_repeats_the_removal_nor_loses_its_change(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv = await _server(db_session, "windows_dhcp")
    srv.mac_blocks_pushed = True
    group_id, srv_id = srv.server_group_id, srv.id
    await db_session.commit()
    server = _Windows({"02-00-00-00-00-01": _OURS})
    _use_fake(monkeypatch, server)

    first = asyncio.create_task(dhcp_mac_blocks._run_sync(force=True))
    try:
        assert await asyncio.to_thread(server.reading.wait, 30)
        # Queued by a write made after the first run read the blocks.
        db_session.add(DHCPMACBlock(group_id=group_id, mac_address="02:00:00:00:00:02"))
        await db_session.commit()
        second = await asyncio.wait_for(dhcp_mac_blocks._run_sync(force=True), 30)
    finally:
        server.go.set()
    done = await first

    assert second["busy"] == [str(srv_id)] and second["errors"] == []
    assert done["errors"] == [] and done["busy"] == []
    assert server.removes == ["02-00-00-00-00-01"]

    # The run it queues for the busy server pushes the change.
    again = await dhcp_mac_blocks._run_sync(force=True, server_ids=second["busy"])
    assert again["added"] == 1 and again["errors"] == []
    assert list(server.entries) == ["02-00-00-00-00-02"]
    db_session.expire_all()
    row = await db_session.get(DHCPServer, srv_id)
    assert row is not None and row.deny_filter_state is not None
    assert row.deny_filter_state["error"] is None and row.mac_blocks_pushed is True


@pytest.mark.asyncio
async def test_each_server_is_read_when_its_turn_comes(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A change made while an earlier server is being synced reaches a later one:
    its blocks are read under its own lock, not at the start of the pass."""
    first = await _server(db_session, "windows_dhcp")
    later = await _server(db_session, "windows_dhcp")
    db_session.add(DHCPMACBlock(group_id=first.server_group_id, mac_address="02:00:00:00:00:01"))
    later_group = later.server_group_id
    await db_session.commit()
    _use_test_db(monkeypatch, dhcp_mac_blocks)
    seen: list[list[str]] = []

    class _Drv:
        async def sync_mac_blocks(self, _srv: Any, *, desired: Any) -> MACSyncResult:
            if not seen:
                db_session.add(DHCPMACBlock(group_id=later_group, mac_address="02:00:00:00:00:02"))
                await db_session.commit()
            seen.append([b.mac_address for b in desired])
            return MACSyncResult()

    monkeypatch.setattr(dhcp_mac_blocks, "get_driver", lambda _name: _Drv())
    await dhcp_mac_blocks._run_sync(force=True)
    assert seen == [["02:00:00:00:00:01"], ["02:00:00:00:00:02"]]


@pytest.mark.asyncio
async def test_the_lock_is_given_back_when_the_server_fails(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv = await _server(db_session, "windows_dhcp")
    srv.mac_blocks_pushed = True
    await db_session.commit()
    srv_id = srv.id
    _use_test_db(monkeypatch, dhcp_mac_blocks)

    class _Drv:
        async def sync_mac_blocks(self, _srv: Any, *, desired: Any) -> MACSyncResult:
            raise RuntimeError("unreachable")

    monkeypatch.setattr(dhcp_mac_blocks, "get_driver", lambda _name: _Drv())
    result = await dhcp_mac_blocks._run_sync(force=True)
    assert result["errors"] and result["busy"] == []
    async with deny_sync_lock(_test_engine, srv_id) as locked:
        assert locked


@pytest.mark.asyncio
async def test_a_lost_lock_connection_does_not_end_the_pass(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failover or an idle kill during a long WinRM call drops the lock's
    connection, and the lock with it. The other servers are still synced."""
    for _ in range(2):
        srv = await _server(db_session, "windows_dhcp")
        srv.mac_blocks_pushed = True
    await db_session.commit()
    _use_test_db(monkeypatch, dhcp_mac_blocks)
    calls: list[str] = []

    class _Drv:
        async def sync_mac_blocks(self, synced: Any, *, desired: Any) -> MACSyncResult:
            if not calls:
                killed = await db_session.execute(
                    text(
                        "SELECT pg_terminate_backend(pid, 5000) FROM pg_locks"
                        " WHERE locktype = 'advisory' AND classid = :ns AND database ="
                        " (SELECT oid FROM pg_database WHERE datname = current_database())"
                    ),
                    {"ns": _SYNC_LOCK_NS},
                )
                assert [row[0] for row in killed] == [True]
                await db_session.commit()
            calls.append(synced.name)
            return MACSyncResult()

    monkeypatch.setattr(dhcp_mac_blocks, "get_driver", lambda _name: _Drv())
    result = await dhcp_mac_blocks._run_sync(force=True)
    assert len(calls) == 2
    assert result["servers_synced"] == 2 and result["errors"] == []


@pytest.mark.asyncio
async def test_manual_sync_leaves_the_deny_list_to_a_running_sync(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.dhcp import servers as servers_api
    from app.core.security import create_access_token, hash_password
    from app.models.auth import User
    from tests.test_dhcp_windows_scope_sync import _fixture, _patch

    srv, _scope, _subnet = await _fixture(db_session)
    srv_id = srv.id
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

    free_during_call: list[bool] = []

    class _Drv:
        async def sync_mac_blocks(self, _srv: Any, *, desired: Any) -> MACSyncResult:
            calls.append(desired)
            # The other way round: the request's lock keeps the task off.
            async with deny_sync_lock(_test_engine, srv_id) as free:
                free_during_call.append(free)
            return MACSyncResult()

    monkeypatch.setattr(servers_api, "get_driver", lambda _name: _Drv())
    monkeypatch.setattr(servers_api, "is_agentless", lambda _name: True)
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    url = f"/api/v1/dhcp/servers/{srv_id}/sync-leases"

    async with deny_sync_lock(_test_engine, srv_id) as locked:
        assert locked
        r = await client.post(url, headers=headers)
    assert r.status_code == 200, r.text
    assert calls == []
    assert any("already running" in w for w in r.json()["warnings"])

    # Free again: the manual sync does the deny list itself.
    r = await client.post(url, headers=headers)
    assert r.status_code == 200, r.text
    assert len(calls) == 1 and free_during_call == [False]


@pytest.mark.parametrize(("retries", "queued"), [(0, True), (10_000, False)])
def test_the_task_queues_itself_again_for_busy_servers(
    monkeypatch: pytest.MonkeyPatch, retries: int, queued: bool
) -> None:
    async def busy(force: bool = False, server_ids: list[str] | None = None) -> dict[str, Any]:
        return {"status": "ok", "busy": ["abc"]}

    async def enabled(_module: str) -> bool:
        return True

    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(dhcp_mac_blocks, "_run_sync", busy)
    monkeypatch.setattr(module_gate, "_module_enabled", enabled)
    monkeypatch.setattr(
        dhcp_mac_blocks.sync_dhcp_mac_blocks, "apply_async", lambda **kw: sent.append(kw)
    )
    dhcp_mac_blocks.sync_dhcp_mac_blocks.run(busy_retries=retries)
    assert sent == (
        [
            {
                "kwargs": {"force": True, "server_ids": ["abc"], "busy_retries": 1},
                "countdown": dhcp_mac_blocks._BUSY_RETRY_SECONDS,
            }
        ]
        if queued
        else []
    )


# ── the generated script, run by PowerShell ──────────────────────

# Stand-ins for the DhcpServer cmdlets. The messages are German on purpose: the
# script must not depend on what Windows says.
_CMDLETS = r"""
$global:deny = @{}
foreach ($p in (@'
__ENTRIES__
'@ | ConvertFrom-Json).PSObject.Properties) { $global:deny[$p.Name] = [string]$p.Value }
function Get-DhcpServerv4Filter { param($List)
    if (__UNREADABLE__) { throw 'Zugriff verweigert' }
    foreach ($k in @($global:deny.Keys)) {
        [PSCustomObject]@{ MacAddress = $k; Description = $global:deny[$k] } } }
function Remove-DhcpServerv4Filter { param($MacAddress)
    if (__REFUSE__) { throw 'Zugriff verweigert' }
    if (-not $global:deny.ContainsKey($MacAddress)) { throw "Filter $MacAddress ist nicht vorhanden" }
    $global:deny.Remove($MacAddress) }
function Add-DhcpServerv4Filter { param($List, $MacAddress, $Description, [switch]$Force)
    if (__REFUSE__) { throw 'Zugriff verweigert' }
    if ($global:deny.ContainsKey($MacAddress) -and -not $Force) { throw 'Filter ist bereits vorhanden' }
    $global:deny[$MacAddress] = $Description }
"""


def _run_script(
    tmp_path: Path,
    entries: dict[str, str],
    op: dict[str, str],
    *,
    refuse: bool = False,
    unreadable: bool = False,
) -> dict[str, Any]:
    cmdlets = (
        _CMDLETS.replace("__ENTRIES__", json.dumps(entries))
        .replace("__REFUSE__", "$true" if refuse else "$false")
        .replace("__UNREADABLE__", "$true" if unreadable else "$false")
    )
    script = tmp_path / "apply.ps1"
    script.write_text(cmdlets + windows._ps_apply_deny_filter([op], False), encoding="utf-8")
    out = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
        cwd=tmp_path,  # pwsh may drop a profile file in its working directory
    )
    return json.loads(out.stdout)


_MAC = "02-00-00-00-00-01"
_needs_pwsh = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")


@_needs_pwsh
@pytest.mark.parametrize(
    ("entries", "op"),
    [
        ({}, {"op": "remove", "mac": _MAC}),
        ({_MAC: _OURS}, {"op": "add", "mac": _MAC, "desc": _OURS}),
    ],
    ids=["remove-already-gone", "add-already-there"],
)
def test_a_change_the_list_already_shows_is_done_and_not_counted(
    tmp_path: Path, entries: dict[str, str], op: dict[str, str]
) -> None:
    result = _run_script(tmp_path, entries, op)
    assert result == {"added": 0, "removed": 0, "errors": []}


@_needs_pwsh
@pytest.mark.parametrize(
    ("entries", "op", "kwargs"),
    [
        ({_MAC: _OURS}, {"op": "remove", "mac": _MAC}, {"refuse": True}),
        ({}, {"op": "add", "mac": _MAC, "desc": _OURS}, {"refuse": True}),
        ({_MAC: "added by hand"}, {"op": "add", "mac": _MAC, "desc": _OURS}, {}),
        ({_MAC: _OURS.upper()}, {"op": "add", "mac": _MAC, "desc": _OURS}, {}),
        ({}, {"op": "remove", "mac": _MAC}, {"unreadable": True}),
    ],
    ids=["remove-refused", "add-refused", "other-text", "other-case", "list-unreadable"],
)
def test_a_real_refusal_is_still_reported(
    tmp_path: Path, entries: dict[str, str], op: dict[str, str], kwargs: dict[str, bool]
) -> None:
    result = _run_script(tmp_path, entries, op, **kwargs)
    assert result["added"] == 0 and result["removed"] == 0
    (error,) = result["errors"]
    assert error.startswith(f"{op['op']} {_MAC}: ")
    # The refusal itself, not a failure of the read that follows it.
    assert not (kwargs.get("unreadable") and "Zugriff" in error)


@_needs_pwsh
def test_an_accepted_change_is_counted(tmp_path: Path) -> None:
    op = {"op": "remove", "mac": _MAC}
    assert _run_script(tmp_path, {_MAC: _OURS}, op) == {"added": 0, "removed": 1, "errors": []}
