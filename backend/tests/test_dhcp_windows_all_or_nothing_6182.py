"""Windows DHCP writes are all or nothing (#6182), failover management
works without a prompt or ``-ServerRole`` (#6175), and a refused row of an
address import is not stored as Static DHCP (#6177)."""

from __future__ import annotations

import base64
import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.models.dhcp import DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.services.dhcp import windows_writethrough as wt
from tests.test_dhcp_windows_failover_manage import _auth, _observe, _rel, _token, _world
from tests.test_dhcp_windows_failover_writethrough import _group
from tests.test_dhcp_windows_scope_sync import _fixture

MAC = "02:00:00:00:62:01"


class FakePair:
    """Two servers' reservations; a write to a name in ``refuse`` fails."""

    def __init__(self) -> None:
        self.res: dict[str, dict[str, str]] = {"dhcp1": {}, "dhcp2": {}}
        self.unreadable: set[str] = set()
        self.refuse: set[str] = set()
        self.writes: list[str] = []

    async def read_reservations(self, server: Any, *, scope_id: str, mac_addresses: Any) -> Any:
        if server.name in self.unreadable:
            raise RuntimeError("The DHCP server service is not running")
        return dict(self.res[server.name])

    async def restore_reservations(self, server: Any, *, scope_id: str, state: Any) -> None:
        self.res[server.name] = dict(state)

    async def apply_reservation(self, server: Any, *, mac_address: str, **kw: Any) -> bool:
        self.writes.append(server.name)
        if server.name in self.refuse:
            raise RuntimeError("Windows says no")
        self.res[server.name][mac_address] = kw["ip_address"]
        return True


async def _create_on_a_pair(
    db: AsyncSession, monkeypatch: pytest.MonkeyPatch, pair: FakePair
) -> None:
    _g, _s, scope = await _group(db)
    st = DHCPStaticAssignment(scope_id=scope.id, ip_address="10.30.0.5", mac_address=MAC)
    db.add(st)
    await db.flush()
    monkeypatch.setattr(wt, "get_driver", lambda _name: pair)
    await wt.push_static_change(db, st, action="create")


@pytest.mark.asyncio
async def test_a_failure_on_the_second_server_is_undone_on_the_first(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = FakePair()
    pair.refuse = {"dhcp2"}
    with pytest.raises(wt.WindowsPushError) as err:
        await _create_on_a_pair(db_session, monkeypatch, pair)
    assert pair.res == {"dhcp1": {}, "dhcp2": {}}
    assert "dhcp2: Windows says no" in err.value.detail
    assert "undone on dhcp1" in err.value.detail


@pytest.mark.asyncio
async def test_a_server_that_cannot_be_read_stops_the_change_before_any_write(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = FakePair()
    pair.unreadable = {"dhcp2"}
    with pytest.raises(wt.WindowsPushError) as err:
        await _create_on_a_pair(db_session, monkeypatch, pair)
    assert pair.writes == []
    assert "Nothing was written" in err.value.detail


# ── through the service: a refused reservation save ──────────────


class _Refusing:
    """A driver on which the reservation write fails; records the undo."""

    def __init__(self) -> None:
        self.restored: list[str] = []
        self.state = 0

    async def apply_reservation(self, server: Any, **kw: Any) -> bool:
        self.state = 1  # the remove half happened, the add was refused
        raise RuntimeError("address already reserved")

    async def remove_reservation(self, server: Any, **kw: Any) -> None:
        self.state = 1

    async def read_reservations(self, server: Any, **kw: Any) -> Any:
        return self.state

    async def restore_reservations(self, server: Any, *, scope_id: str, state: Any) -> None:
        self.state = state
        self.restored.append(server.name)


@pytest.mark.asyncio
async def test_a_refused_reservation_move_on_one_server_is_restored(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv, scope, _subnet = await _fixture(db_session)
    st = DHCPStaticAssignment(scope_id=scope.id, ip_address="10.20.0.10", mac_address=MAC)
    db_session.add(st)
    await db_session.flush()
    drv = _Refusing()
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    with pytest.raises(wt.WindowsPushError):
        await wt.push_static_change(db_session, st, action="update", prev_ip="10.20.0.9")
    assert drv.restored == [srv.name]
    assert drv.state == 0


# ── one server, one cmdlet: still read, so the answer is true ────


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["create", "delete"])
async def test_one_server_is_put_back_after_a_failed_create_or_delete(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    """A create removes the MAC's reservation at another address first, and a
    call that times out may have applied: both are only undone if read."""
    srv, scope, _subnet = await _fixture(db_session)
    st = DHCPStaticAssignment(scope_id=scope.id, ip_address="10.20.0.10", mac_address=MAC)
    db_session.add(st)
    await db_session.flush()
    drv = _Refusing()

    async def _remove(server: Any, **kw: Any) -> None:
        drv.state = 1
        raise RuntimeError("Read timed out.")

    drv.remove_reservation = _remove  # type: ignore[method-assign]
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    with pytest.raises(wt.WindowsPushError) as err:
        await wt.push_static_change(db_session, st, action=action)
    assert drv.restored == [srv.name]
    assert drv.state == 0
    assert f"undone on {srv.name}" in err.value.detail


@pytest.mark.asyncio
async def test_a_restore_that_did_not_take_is_not_reported_as_undone(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = FakePair()
    pair.refuse = {"dhcp2"}

    async def _restore(server: Any, **kw: Any) -> None:
        return None  # "succeeds" and changes nothing

    pair.restore_reservations = _restore  # type: ignore[method-assign]
    with pytest.raises(wt.WindowsPushError) as err:
        await _create_on_a_pair(db_session, monkeypatch, pair)
    assert "could NOT be undone or checked on dhcp1" in err.value.detail
    assert "undone on" not in err.value.detail.replace("NOT be undone", "")


# ── an unlimited lease, and removals that must not be silent ─────


def _scripts(monkeypatch: pytest.MonkeyPatch, answer: str = "OK") -> list[str]:
    scripts: list[str] = []

    def _ps(server: Any, creds: Any, script: str, **kw: Any) -> str:
        scripts.append(script)
        return answer

    monkeypatch.setattr(windows, "_run_ps", _ps)
    monkeypatch.setattr(windows, "_load_credentials", lambda s: {})
    return scripts


@pytest.mark.asyncio
async def test_an_unlimited_lease_is_read_and_restored(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {
        "present": True,
        "mask": "255.255.255.0",
        "start": "10.1.2.10",
        "end": "10.1.2.200",
        "name": "office",
        "description": "",
        "lease": 922337203685,
        "state": "Active",
        "options": {},
    }
    scripts = _scripts(monkeypatch, base64.b64encode(json.dumps(state).encode()).decode())
    drv = windows.WindowsDHCPReadOnlyDriver()
    server = SimpleNamespace(id="s", name="dhcp1")
    assert await drv.read_scope_state(server, "10.1.2.0") == state
    # An [int] cast of TimeSpan.MaxValue failed every save of such a scope.
    assert "[long]$s.LeaseDuration.TotalSeconds" in scripts[0]
    await drv.restore_scope_state(server, scope_id="10.1.2.0", state=state)
    assert "New-TimeSpan -Seconds 86400" in scripts[1]
    assert "-OptionId 51 -Value 4294967295" in scripts[2]


@pytest.mark.asyncio
async def test_a_removal_is_not_silent_about_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    scripts = _scripts(monkeypatch)
    drv = windows.WindowsDHCPReadOnlyDriver()
    server = SimpleNamespace(id="s", name="dhcp1")
    await drv.remove_reservation(server, scope_id="10.1.2.0", mac_address=MAC)
    await drv.remove_exclusion(server, scope_id="10.1.2.0", start_ip="a", end_ip="b")
    for script in [*scripts, windows._PS_BODY_REMOVE_RESERVATION]:
        assert "SilentlyContinue" not in script


# ── #6177 the address import ─────────────────────────────────────


@pytest.mark.asyncio
async def test_a_refused_import_row_is_not_stored_as_static_dhcp(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _srv, scope, subnet = await _fixture(db_session)
    token = await _token(db_session)
    await db_session.commit()
    monkeypatch.setattr(wt, "get_driver", lambda _name: _Refusing())

    csv = f"address,status,mac_address\n10.20.0.10,static_dhcp,{MAC}\n"
    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        data={"subnet_id": str(subnet.id), "strategy": "fail"},
        files={"file": ("a.csv", csv, "text/csv")},
        headers=_auth(token),
    )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["dhcp_synced"] == 0
    assert "stored as allocated" in body["errors"][0]
    row = (
        await db_session.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == subnet.id, IPAddress.address == "10.20.0.10")
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert row.status == "allocated"
    assert row.static_assignment_id is None
    statics = await db_session.execute(
        select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope.id)
    )
    assert statics.unique().scalars().all() == []


# ── #6175 failover ───────────────────────────────────────────────


def _capture_scripts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    scripts: list[str] = []

    def _ps(server: Any, creds: Any, script: str, **kw: Any) -> str:
        scripts.append(script)
        return json.dumps({"ok": True, "error": None, "error_code": None, "relationships": []})

    monkeypatch.setattr(windows, "_run_ps", _ps)
    monkeypatch.setattr(windows, "_load_credentials", lambda s: {})
    monkeypatch.setattr(windows, "failover_management_blocker", lambda s: None)
    return scripts


@pytest.mark.asyncio
async def test_failover_create_cannot_prompt_and_update_sends_no_server_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scripts = _capture_scripts(monkeypatch)
    drv = windows.WindowsDHCPReadOnlyDriver()
    server = SimpleNamespace(id=str(uuid.uuid4()), name="dhcp1")
    await drv.create_failover_relationship(
        server, name="r", partner_server="dhcp2", scope_ids=["10.0.0.0"], mode="LoadBalance"
    )
    assert "Add-DhcpServerv4Failover @p -Force" in scripts[0]
    await drv.update_failover_relationship(server, name="r", mode="HotStandby")
    update = scripts[2]
    assert "Set-DhcpServerv4Failover @p" in update
    assert "ServerRole" not in update


@pytest.mark.asyncio
@pytest.mark.parametrize(("role", "status"), [(None, 200), ("Active", 422), ("Standby", 422)])
async def test_switching_to_hot_standby_needs_no_role(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    role: str | None,
    status: int,
) -> None:
    from app.services.dhcp import windows_failover_manage as fo_manage

    w = await _world(db_session)
    token = await _token(db_session)
    await _observe(db_session, w["dhcp1"], [_rel("r", "dhcp2")])
    await db_session.commit()
    sent: dict[str, Any] = {}

    class _Drv:
        async def update_failover_relationship(self, server: Any, **kw: Any) -> Any:
            sent.update(kw)
            return {"ok": True, "error": None, "relationships": []}

        async def get_scopes(self, server: Any) -> list[Any]:
            return []

        async def get_failover_relationships(self, server: Any) -> Any:
            return {"ok": True, "error": None, "relationships": []}

    monkeypatch.setattr(fo_manage, "get_driver", lambda _n: _Drv())
    monkeypatch.setattr(fo_manage, "failover_management_blocker", lambda _s: None)
    # Windows keeps the roles fixed at creation, so no side has to be named.
    body: dict[str, Any] = {"mode": "HotStandby"}
    if role:
        body["server_role"] = role
    resp = await client.patch(
        f"/api/v1/dhcp/server-groups/{w['group'].id}/failover/relationships/r",
        json=body,
        headers=_auth(token),
    )
    assert resp.status_code == status, resp.text
    if status == 200:
        assert sent == {"name": "r", "mode": "HotStandby"}


@pytest.mark.asyncio
async def test_the_mode_a_relationship_already_has_is_not_sent(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.dhcp import windows_failover_manage as fo_manage

    w = await _world(db_session)
    token = await _token(db_session)
    await _observe(db_session, w["dhcp1"], [_rel("r", "dhcp2")])
    await db_session.commit()
    sent: dict[str, Any] = {}

    class _Drv:
        async def update_failover_relationship(self, server: Any, **kw: Any) -> Any:
            sent.update(kw)
            return {"ok": True, "error": None, "relationships": []}

        async def get_scopes(self, server: Any) -> list[Any]:
            return []

        async def get_failover_relationships(self, server: Any) -> Any:
            return {"ok": True, "error": None, "relationships": []}

    monkeypatch.setattr(fo_manage, "get_driver", lambda _n: _Drv())
    monkeypatch.setattr(fo_manage, "failover_management_blocker", lambda _s: None)
    resp = await client.patch(
        f"/api/v1/dhcp/server-groups/{w['group'].id}/failover/relationships/r",
        json={"mode": "LoadBalance", "max_client_lead_time_seconds": 1800},
        headers=_auth(token),
    )
    assert resp.status_code == 200, resp.text
    assert sent.get("mode") is None
    assert sent["max_client_lead_time_seconds"] == 1800
