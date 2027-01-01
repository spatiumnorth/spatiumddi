"""A Windows DHCP scope hands out no address nobody asked for (#7385), and a
server that gets a scope anew gets all of it (#7386).

``FakeWindows`` models a server's scopes the way the cmdlets behave: one range
per scope, exclusions that must lie in it and must not overlap, reservations,
and on or off. The assertions are on what such a server would hand out.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.drivers.dhcp.base import ReservationResult
from app.models.dhcp import DHCPPool, DHCPStaticAssignment
from app.services.dhcp import pull_leases as pl
from app.services.dhcp import windows_writethrough as wt
from app.services.dhcp.windows_failover import effective_ranges
from tests.test_dhcp_windows_failover_manage import _auth, _token
from tests.test_dhcp_windows_failover_writethrough import _group
from tests.test_dhcp_windows_scope_sync import _fixture, _patch, wire_scope

SID = "10.30.0.0"
WHOLE = ("10.30.0.1", "10.30.0.254")


class FakeWindows:
    def __init__(self) -> None:
        self.scopes: dict[str, dict[str, Any]] = {}
        self.refuse_reservations: set[str] = set()
        self.on_with_reservations: list[int] = []

    # ── what the server would do ──
    def handed_out(self) -> int:
        """Addresses it may give to a device with no reservation."""
        sc = self.scopes.get(SID)
        if sc is None or not sc["active"]:
            return 0
        ranges = effective_ranges(sc["start"], sc["end"], sc["exclusions"])
        assert ranges is not None
        return sum(hi - lo + 1 for lo, hi in ranges)

    def _exclude(self, sc: dict[str, Any], start: str, end: str) -> None:
        lo, hi = ipaddress.ip_address(start), ipaddress.ip_address(end)
        assert ipaddress.ip_address(sc["start"]) <= lo <= hi <= ipaddress.ip_address(sc["end"])
        for a, b in sc["exclusions"]:
            if (a, b) == (start, end):
                return
            assert hi < ipaddress.ip_address(a) or lo > ipaddress.ip_address(b), "overlap"
        sc["exclusions"].append((start, end))

    # ── the driver ──
    async def apply_scope(self, server: Any, *, scope_id: str, **kw: Any) -> bool:
        sc = self.scopes.get(scope_id)
        if sc is None and not kw.get("create_if_missing", True):
            return False
        if sc is None:
            sc = self.scopes[scope_id] = {"exclusions": [], "reservations": {}}
        sc.update(start=kw["start_range"], end=kw["end_range"], active=kw["is_active"])
        ex = kw.get("exclusions")
        if ex is None:
            return True
        have = [f"{a} {b}" for a, b in sc["exclusions"]]
        want = list(ex.get("want", []))
        drop = list(ex.get("drop", []))
        if ex.get("exact") or ex.get("block") in have:
            drop = have
        else:
            want = []
        sc["exclusions"] = [
            (a, b) for a, b in sc["exclusions"] if f"{a} {b}" not in drop or f"{a} {b}" in want
        ]
        for item in want:
            self._exclude(sc, *item.split(" "))
        return True

    async def apply_reservations(self, server: Any, *, items: Any) -> list[ReservationResult]:
        sc = self.scopes[SID]
        self.on_with_reservations.append(int(sc["active"]))
        out = []
        for it in items:
            if it.ip_address in self.refuse_reservations:
                out.append(ReservationResult(ok=False, item=it, error="Windows says no"))
                continue
            sc["reservations"][it.mac_address] = it.ip_address
            out.append(ReservationResult(ok=True, item=it))
        return out

    async def apply_reservation(self, server: Any, *, scope_id: str, **kw: Any) -> bool:
        if scope_id not in self.scopes:
            return False
        self.scopes[scope_id]["reservations"][kw["mac_address"]] = kw["ip_address"]
        return True

    async def set_scope_state(self, server: Any, scope_id: str, *, active: bool) -> None:
        self.scopes[scope_id]["active"] = active

    async def remove_scope(self, server: Any, scope_id: str) -> bool:
        return self.scopes.pop(scope_id, None) is not None

    async def apply_exclusion(self, server: Any, *, scope_id: str, start_ip: str, end_ip: str):
        if scope_id not in self.scopes:
            return False
        self._exclude(self.scopes[scope_id], start_ip, end_ip)
        return True

    async def remove_exclusion(self, server: Any, *, scope_id: str, start_ip: str, end_ip: str):
        sc = self.scopes.get(scope_id)
        if sc and (start_ip, end_ip) in sc["exclusions"]:
            sc["exclusions"].remove((start_ip, end_ip))

    async def read_scope_state(self, server: Any, scope_id: str) -> dict[str, Any]:
        sc = self.scopes.get(scope_id)
        if sc is None:
            return {"present": False}
        return {"present": True, "lease": 86400, **{k: repr(v) for k, v in sc.items()}}

    async def restore_scope_state(self, server: Any, *, scope_id: str, state: Any) -> None:
        if not state["present"]:
            self.scopes.pop(scope_id, None)

    async def read_reservations(self, server: Any, **kw: Any) -> Any:
        return None

    async def restore_reservations(self, server: Any, **kw: Any) -> None:
        return None

    async def read_exclusions(self, server: Any, **kw: Any) -> Any:
        return None

    async def restore_exclusions(self, server: Any, **kw: Any) -> None:
        return None


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> FakeWindows:
    drv = FakeWindows()
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    return drv


async def _scope(db: AsyncSession):
    _g, _s, scope = await _group(db, ("dhcp1",))
    return scope


async def _add_pool(client: AsyncClient, token: str, scope: Any, start: str, end: str, kind: str):
    res = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/pools",
        json={"name": kind, "start_ip": start, "end_ip": end, "pool_type": kind},
        headers=_auth(token),
    )
    assert res.status_code == 201, res.text
    return res.json()["id"]


# ── #7385 ──


@pytest.mark.parametrize(
    "cidr", ["10.0.0.0/24", "10.0.0.4/30", "10.0.0.4/31", "10.0.0.4/32", "2001:db8::/120"]
)
def test_the_host_range_is_that_of_hosts(cidr: str) -> None:
    net = ipaddress.ip_network(cidr)
    hosts = list(net.hosts())
    assert wt._host_range(net) == (str(hosts[0]), str(hosts[-1]))


@pytest.mark.asyncio
async def test_a_save_does_not_list_the_addresses_of_the_subnet(
    db_session, win, monkeypatch
) -> None:
    """A /8 has 16.7 million of them, which ended the API for lack of memory (#7441)."""

    def _listed(self: ipaddress.IPv4Network) -> Any:
        raise AssertionError("the subnet was listed")

    scope = await _scope(db_session)
    monkeypatch.setattr(ipaddress.IPv4Network, "hosts", _listed)
    await wt.push_scope_upsert(db_session, scope)


@pytest.mark.asyncio
async def test_a_scope_without_a_pool_hands_out_nothing(db_session, win) -> None:
    scope = await _scope(db_session)
    await wt.push_scope_upsert(db_session, scope)
    assert win.scopes[SID]["active"] is True, "reservations are still served"
    assert (win.scopes[SID]["start"], win.scopes[SID]["end"]) == WHOLE
    assert win.handed_out() == 0
    # A second save changes nothing.
    await wt.push_scope_upsert(db_session, scope)
    assert win.scopes[SID]["exclusions"] == [WHOLE]


@pytest.mark.asyncio
async def test_pools_added_and_deleted_again(client, db_session, win) -> None:
    scope = await _scope(db_session)
    await wt.push_scope_upsert(db_session, scope)
    token = await _token(db_session)

    pool = await _add_pool(client, token, scope, "10.30.0.100", "10.30.0.150", "dynamic")
    assert win.handed_out() == 51

    res = await client.delete(f"/api/v1/dhcp/pools/{pool}", headers=_auth(token))
    assert res.status_code == 204, res.text
    assert win.handed_out() == 0


@pytest.mark.asyncio
async def test_a_change_of_type_takes_the_old_exclusion_with_it(client, db_session, win) -> None:
    scope = await _scope(db_session)
    await wt.push_scope_upsert(db_session, scope)
    token = await _token(db_session)
    pool = await _add_pool(client, token, scope, "10.30.0.100", "10.30.0.150", "dynamic")

    for kind, expected in (("excluded", 0), ("dynamic", 51), ("excluded", 0)):
        res = await client.put(
            f"/api/v1/dhcp/pools/{pool}", json={"pool_type": kind}, headers=_auth(token)
        )
        assert res.status_code == 200, res.text
        assert win.handed_out() == expected, kind


@pytest.mark.asyncio
async def test_an_exclusion_in_a_scope_without_a_pool(client, db_session, win) -> None:
    """Windows refuses an exclusion that overlaps the whole-range one."""
    scope = await _scope(db_session)
    await wt.push_scope_upsert(db_session, scope)
    token = await _token(db_session)
    pool = await _add_pool(client, token, scope, "10.30.0.1", "10.30.0.30", "excluded")
    assert win.handed_out() == 0
    res = await client.delete(f"/api/v1/dhcp/pools/{pool}", headers=_auth(token))
    assert res.status_code == 204, res.text
    assert win.handed_out() == 0


def test_the_whole_range_excluded_reads_as_no_pool() -> None:
    raw = (
        '{"scope_id":"10.30.0.0","subnet_mask":"255.255.255.0","start_range":"10.30.0.1",'
        '"end_range":"10.30.0.254","state":"Active",'
        '"exclusions":[{"start_ip":"10.30.0.1","end_ip":"10.30.0.254"}]}'
    )
    assert windows._parse_scopes(raw)[0]["pools"] == []


@pytest.mark.asyncio
async def test_the_sync_leaves_the_rows_of_such_a_scope(db_session, monkeypatch) -> None:
    srv, scope, _subnet = await _fixture(db_session)
    db_session.add(
        DHCPPool(
            scope_id=scope.id,
            start_ip="10.20.0.1",
            end_ip="10.20.0.30",
            pool_type="excluded",
        )
    )
    await db_session.flush()
    _patch(monkeypatch, [{**wire_scope(pools=[]), "serves_none": True}])
    result = await pl.pull_leases_from_server(db_session, srv, apply=True)
    assert result.pools_removed == 0 and not result.errors


# ── #7386 ──


async def _full_scope(db: AsyncSession):
    """The issue's scope: a range, an exclusion in it, three reservations."""
    scope = await _scope(db)
    for start, end, kind in (
        ("10.30.0.1", "10.30.0.254", "dynamic"),
        ("10.30.0.1", "10.30.0.30", "excluded"),
    ):
        db.add(DHCPPool(scope_id=scope.id, start_ip=start, end_ip=end, pool_type=kind))
    for n in (40, 41, 42):
        db.add(
            DHCPStaticAssignment(
                scope_id=scope.id,
                ip_address=f"10.30.0.{n}",
                mac_address=f"02:00:00:00:00:{n}",
                description=f"device {n}",
            )
        )
    await db.flush()
    return scope


@pytest.mark.asyncio
async def test_a_save_that_creates_the_scope_sends_all_of_it(db_session, win) -> None:
    scope = await _full_scope(db_session)
    await wt.push_scope_upsert(db_session, scope)
    sc = win.scopes[SID]
    assert sc["exclusions"] == [("10.30.0.1", "10.30.0.30")]
    assert len(sc["reservations"]) == 3
    assert sc["active"] is True
    assert win.on_with_reservations == [0], "switched on only after the reservations"
    assert win.handed_out() == 224


@pytest.mark.asyncio
async def test_an_exclusion_outside_the_range_does_not_fail_the_save(db_session, win) -> None:
    """The fake refuses one outside the range, as Windows may."""
    scope = await _scope(db_session)
    for start, end, kind in (
        ("10.30.0.100", "10.30.0.199", "dynamic"),
        ("10.30.0.1", "10.30.0.9", "excluded"),
    ):
        db_session.add(DHCPPool(scope_id=scope.id, start_ip=start, end_ip=end, pool_type=kind))
    await db_session.flush()
    await wt.push_scope_upsert(db_session, scope)
    assert win.handed_out() == 100


@pytest.mark.asyncio
async def test_a_refused_reservation_leaves_no_scope_behind(db_session, win) -> None:
    scope = await _full_scope(db_session)
    win.refuse_reservations = {"10.30.0.41"}
    with pytest.raises(wt.WindowsPushError) as err:
        await wt.push_scope_upsert(db_session, scope)
    assert "10.30.0.41: Windows says no" in err.value.detail
    assert win.scopes == {}


@pytest.mark.asyncio
async def test_the_refusal_says_to_save_and_the_save_works(client, db_session, win) -> None:
    scope = await _full_scope(db_session)
    token = await _token(db_session)
    await db_session.commit()
    body = {"ip_address": "10.30.0.50", "mac_address": "02:00:00:00:00:50"}
    scope_id = scope.id
    url = f"/api/v1/dhcp/scopes/{scope_id}/statics"

    res = await client.post(url, json=body, headers=_auth(token))
    assert res.status_code == 409, res.text
    assert "click Save" in res.json()["detail"]
    await db_session.rollback()  # the request's session is this one

    # The console's Save with nothing changed.
    res = await client.put(f"/api/v1/dhcp/scopes/{scope_id}", json={}, headers=_auth(token))
    assert res.status_code == 200, res.text
    res = await client.post(url, json=body, headers=_auth(token))
    assert res.status_code == 201, res.text
    assert len(win.scopes[SID]["reservations"]) == 4
    rows = await db_session.execute(
        select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope_id)
    )
    assert len(rows.scalars().all()) == 4


# ── the script itself ──


@pytest.mark.asyncio
async def test_apply_scope_switches_the_scope_off_while_ranges_change(monkeypatch) -> None:
    scripts: list[str] = []
    monkeypatch.setattr(windows, "_run_ps", lambda s, c, script, **kw: scripts.append(script) or "")
    monkeypatch.setattr(windows, "_load_credentials", lambda s: {})
    args: dict[str, Any] = {
        "scope_id": SID,
        "subnet_mask": "255.255.255.0",
        "start_range": WHOLE[0],
        "end_range": WHOLE[1],
        "name": "office",
        "description": "",
        "lease_seconds": 600,
        "is_active": True,
        "options": {},
    }
    drv = windows.WindowsDHCPReadOnlyDriver()
    await drv.apply_scope(object(), **args, exclusions={"exact": True, "want": [" ".join(WHOLE)]})
    script = scripts[0]
    off = script.index("-State InActive")
    add_scope = script.index("Add-DhcpServerv4Scope ")
    exclude = script.index("Add-DhcpServerv4ExclusionRange")
    on = script.index("Set-DhcpServerv4Scope -ScopeId $scopeId -State $state")
    assert off < add_scope < exclude < on
    await drv.apply_scope(object(), **args)
    assert "ExclusionRange" not in scripts[1]
