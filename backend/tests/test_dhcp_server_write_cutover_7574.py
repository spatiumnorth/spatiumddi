"""The guided cutover writes the scope to a Windows or FortiGate server of the
target group (#7574). The assertions are on what the stand-in servers hold: after
Cut over and after Roll back exactly one serves."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import delete, select

from app.core.crypto import encrypt_dict
from app.models.dhcp import DHCPScope, DHCPServer, DHCPStaticAssignment
from app.services.dhcp.windows_write_mark import read_write_mark
from tests._dhcp_standins import SOURCE, Forti, Windows, install
from tests.test_cutover import _Switch
from tests.test_cutover import switch as switch  # noqa: F401 — the fixture

SID = "10.20.0.0"
NEW = "dc-new"
MAC = "02:00:00:00:75:01"


class World:
    def __init__(self, run: _Switch, kind: str) -> None:
        self.run, self.kind = run, kind
        self.windows, self.forti = Windows(), Forti()
        self.windows.add(SOURCE, SID, active=True)

    def serving(self) -> list[str]:
        out = [n for n, s in self.windows.servers.items() if SID in s and s[SID]["active"]]
        if self.forti.enabled():
            out.append("fw")
        return sorted(out)

    @property
    def new(self) -> str:
        return NEW if self.kind == "windows" else "fw"

    def reservations(self) -> dict[str, str]:
        if self.kind == "windows":
            return self.windows.scopes(NEW).get(SID, {}).get("reservations", {})
        return self.forti.reservations()

    def fail(self, op: str) -> None:
        if self.kind == "windows":
            self.windows.fail.add((NEW, op))
        else:
            self.forti.fail.add(op)

    async def stored(self) -> list[str]:
        async with self.run.sessions() as db:
            rows = await db.scalars(
                select(DHCPStaticAssignment.ip_address).where(
                    DHCPStaticAssignment.scope_id == self.run.scope_id
                )
            )
            return sorted(str(ip) for ip in rows)


async def _world(
    run: _Switch, monkeypatch: pytest.MonkeyPatch, kind: str, *, reservation: bool = True
) -> World:
    world = World(run, kind)
    install(monkeypatch, world.windows, world.forti)
    async with run.sessions() as db:
        scope = await db.get(DHCPScope, run.scope_id)
        assert scope is not None
        await db.execute(delete(DHCPServer).where(DHCPServer.server_group_id == scope.group_id))
        db.add(
            DHCPServer(
                server_group_id=scope.group_id,
                name=world.new,
                driver="windows_dhcp" if kind == "windows" else "fortigate",
                host="10.0.0.67",
                credentials_encrypted=(
                    None if kind == "windows" else encrypt_dict({"api_token": "t"})
                ),
            )
        )
        if reservation:
            db.add(
                DHCPStaticAssignment(scope_id=scope.id, ip_address="10.20.0.10", mac_address=MAC)
            )
        await db.commit()
    return world


KINDS = ["windows", "fortigate"]


@pytest.mark.parametrize("kind", KINDS)
async def test_cut_over_then_roll_back_leaves_one_server_serving(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    world = await _world(switch, monkeypatch, kind)

    res = await switch.post("cutover", force=True)
    assert res.status_code == 200, res.text
    assert world.serving() == [world.new]
    assert world.reservations() == {MAC: "10.20.0.10"}

    # Pressed twice.
    res = await switch.post("cutover", force=True)
    assert res.status_code == 200, res.text
    assert world.serving() == [world.new]

    for _ in range(2):
        res = await switch.post("rollback")
        assert res.status_code == 200, res.text
        assert world.serving() == [SOURCE]
    assert await switch.managed_active() is False


async def test_a_server_that_has_the_scope_gets_its_reservations(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(switch, monkeypatch, "windows")
    world.windows.add(NEW, SID, active=False)
    res = await switch.post("cutover", force=True)
    assert res.status_code == 200, res.text
    assert world.serving() == [NEW]
    assert world.reservations() == {MAC: "10.20.0.10"}


@pytest.mark.parametrize(
    ("kind", "op"),
    [
        ("windows", "read"),
        ("windows", "apply_scope"),
        ("windows", "apply_reservations"),
        ("windows", "set_on"),
        ("fortigate", "get"),
        ("fortigate", "post"),
    ],
)
async def test_a_failed_write_gives_the_scope_back_to_windows(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch, kind: str, op: str
) -> None:
    world = await _world(switch, monkeypatch, kind)
    world.fail(op)

    res = await switch.post("cutover", force=True)

    assert res.status_code == 502, res.text
    assert world.serving() == [SOURCE]
    assert await switch.managed_active() is False
    assert (await switch.plan())["stage"] != "cut_over"
    assert ("cutover_item_failed", "error") in await switch.audit()


async def test_a_new_server_that_cannot_be_switched_off_keeps_windows_off(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(switch, monkeypatch, "windows")
    world.windows.lost.add((NEW, "set_on"))
    world.fail("restore")
    world.fail("set_off")

    res = await switch.post("cutover", force=True)

    assert res.status_code == 502, res.text
    assert world.serving() == [NEW]
    assert "still serves" in res.json()["detail"]


@pytest.mark.parametrize(("kind", "op"), [("windows", "set_off"), ("fortigate", "put")])
async def test_way_back_waits_for_the_new_server_to_be_off(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch, kind: str, op: str
) -> None:
    world = await _world(switch, monkeypatch, kind)
    assert (await switch.post("cutover", force=True)).status_code == 200
    world.fail(op)

    res = await switch.post("rollback")

    assert res.status_code == 502, res.text
    assert world.serving() == [world.new]
    assert await switch.managed_active() is True
    assert (await switch.plan())["stage"] == "cut_over"


@pytest.mark.parametrize("kind", KINDS)
async def test_way_back_gives_the_scope_back_when_windows_refuses(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    world = await _world(switch, monkeypatch, kind)
    assert (await switch.post("cutover", force=True)).status_code == 200
    world.windows.fail.add((SOURCE, "set_on"))

    res = await switch.post("rollback")

    assert res.status_code == 502, res.text
    assert world.serving() == [world.new]
    assert await switch.managed_active() is True


async def test_way_back_does_not_switch_on_over_an_unread_windows(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(switch, monkeypatch, "windows")
    assert (await switch.post("cutover", force=True)).status_code == 200
    world.windows.lost.add((SOURCE, "set_on"))
    world.windows.fail.add((SOURCE, "get_scopes"))

    res = await switch.post("rollback")

    assert res.status_code == 502, res.text
    assert world.serving() == [SOURCE]


@pytest.mark.parametrize("step", ["rollback", "failed cutover"])
async def test_a_pull_sees_the_new_server_being_switched_off(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    # #7443: a lease pull that reads it meanwhile must drop what it read.
    world = await _world(switch, monkeypatch, "windows")
    seen: list[bool] = []
    real = world.windows.set_scope_state

    async def switching(server: Any, scope_id: str, *, active: bool) -> None:
        if server.name == NEW and not active:
            async with switch.sessions() as pull:
                seen.append((await read_write_mark(pull, server.id)).writing)
        await real(server, scope_id, active=active)

    monkeypatch.setattr(world.windows, "set_scope_state", switching)
    if step == "rollback":
        assert (await switch.post("cutover", force=True)).status_code == 200
        assert (await switch.post("rollback")).status_code == 200
    else:
        world.windows.lost.add((NEW, "set_on"))
        world.fail("restore")
        assert (await switch.post("cutover", force=True)).status_code == 502
    assert seen == [True]
    assert world.serving() == [SOURCE]


def _lease(ip: str, n: int) -> dict[str, Any]:
    return {"ip_address": ip, "mac_address": f"02:00:00:00:76:0{n}", "hostname": f"pc{n}"}


async def _handover(switch: _Switch) -> dict[str, Any]:
    base = f"{switch.base}/items/{switch.item_id}/lease-handover"
    res = await switch.client.post(f"{base}/preview", headers=switch.headers)
    assert res.status_code == 200, res.text
    res = await switch.client.post(
        f"{base}/commit", headers=switch.headers, json={"entries": res.json()["entries"]}
    )
    assert res.status_code == 200, res.text
    return res.json()


@pytest.mark.parametrize("has_scope", [True, False])
async def test_the_handover_writes_the_reservations_and_keeps_none_refused(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch, has_scope: bool
) -> None:
    world = await _world(switch, monkeypatch, "windows", reservation=False)
    if has_scope:
        world.windows.add(NEW, SID, active=False)
    world.windows.leases = [_lease("10.20.0.100", 1), _lease("10.20.0.101", 2)]
    world.windows.refuse_ips = {"10.20.0.101"}

    body = await _handover(switch)

    assert (body["created"], body["failed"]) == (1, 1), body
    assert world.reservations() == {"02:00:00:00:76:01": "10.20.0.100"}
    assert await world.stored() == ["10.20.0.100"]
    assert world.serving() == [SOURCE]


async def test_the_handover_stores_nothing_when_the_server_cannot_be_written(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(switch, monkeypatch, "windows", reservation=False)
    world.windows.leases = [_lease("10.20.0.100", 1)]
    world.fail("apply_scope")

    body = await _handover(switch)

    assert (body["created"], body["failed"]) == (0, 1), body
    assert await world.stored() == []
    assert (await switch.plan())["stage"] != "preflight_done"


async def test_the_handover_writes_a_fortigate_switched_off(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(switch, monkeypatch, "fortigate", reservation=False)
    world.windows.leases = [_lease("10.20.0.100", 1)]

    body = await _handover(switch)

    assert body["created"] == 1, body
    assert world.reservations() == {"02:00:00:00:76:01": "10.20.0.100"}
    assert world.serving() == [SOURCE]


async def test_the_old_server_in_the_target_group_is_refused(
    switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The switch writes the scope to every Windows server of the target group:
    the one just switched off would come on again beside the new one."""
    world = await _world(switch, monkeypatch, "fortigate")
    async with switch.sessions() as db:
        scope = await db.get(DHCPScope, switch.scope_id)
        source = await db.scalar(select(DHCPServer).where(DHCPServer.name == SOURCE))
        assert scope is not None and source is not None
        source.server_group_id = scope.group_id
        await db.commit()

    res = await switch.post("cutover", force=True)
    assert res.status_code == 409, res.text
    assert "source_server_in_target_group" in res.text
    assert world.serving() == [SOURCE]
    assert await switch.managed_active() is False
