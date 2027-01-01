"""A Delete that a Windows DHCP server or a FortiGate refuses half way puts back
what it had removed (#7575). The assertions are on what the stand-ins hold."""

from __future__ import annotations

import copy
import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.models.audit import AuditLog
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dhcp.server_write import write_scope
from tests._dhcp_standins import Forti, Windows, install
from tests.test_dhcp_windows_failover_manage import _auth, _token

NETS = ["10.20.0", "10.20.1"]


@dataclass
class World:
    client: AsyncClient
    db: AsyncSession
    headers: dict[str, str]
    windows: Windows
    forti: Forti
    #: Ids: the API shares the test's session, and its rollback expires rows.
    space: uuid.UUID
    block: uuid.UUID
    subnets: list[uuid.UUID]
    scopes: list[uuid.UUID]

    def on_windows(self, name: str = "dc1") -> dict[str, bool]:
        return {sid: sc["active"] for sid, sc in self.windows.scopes(name).items()}

    def on_forti(self) -> dict[str, dict[str, str]]:
        return {
            s["interface"]: {r["ip"]: r["mac"] for r in s.get("reserved-address") or []}
            for s in self.forti.dhcp.values()
        }

    async def enabled(self) -> list[bool]:
        stmt = select(DHCPScope).execution_options(include_deleted=True, populate_existing=True)
        by_id = {s.id: s for s in (await self.db.execute(stmt)).scalars()}
        out = [by_id[i].is_active for i in self.scopes]
        await self.db.rollback()
        return out

    async def live(self) -> int:
        found = len((await self.db.execute(select(DHCPScope.id))).all())
        await self.db.rollback()
        return found

    async def delete(self, path: str) -> Any:
        return await self.client.delete(f"/api/v1/ipam/{path}", headers=self.headers)


async def _world(
    client: AsyncClient,
    db: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    groups: list[list[str]],
    *,
    active: tuple[bool, bool] = (True, True),
) -> World:
    """Two subnets in one block. ``groups``: the drivers of each scope's group;
    one list serves both scopes."""
    windows, forti = Windows(), Forti()
    forti.add_interface("port3", "10.20.1.1")
    install(monkeypatch, windows, forti)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.20.0.0/16", name="blk")
    db.add(block)
    await db.flush()
    made: list[DHCPServerGroup] = []
    for i, drivers in enumerate(groups):
        group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
        db.add(group)
        await db.flush()
        made.append(group)
        for driver in drivers:
            name = {"windows_dhcp": f"dc{i + 1}", "fortigate": f"fw{i + 1}", "kea": f"kea{i}"}
            db.add(
                DHCPServer(
                    name=name[driver],
                    driver=driver,
                    host="10.0.0.67",
                    server_group_id=group.id,
                    credentials_encrypted=encrypt_dict({"api_token": "t"}),
                )
            )
    subnets, ids = [], []
    for i, net in enumerate(NETS):
        subnet = Subnet(space_id=space.id, block_id=block.id, network=f"{net}.0/24", name=net)
        db.add(subnet)
        await db.flush()
        scope = DHCPScope(
            group_id=made[i % len(made)].id,
            subnet_id=subnet.id,
            name=net,
            is_active=active[i],
            options={"dns-servers": ["10.20.0.53"]},
        )
        db.add(scope)
        await db.flush()
        db.add(DHCPPool(scope_id=scope.id, start_ip=f"{net}.100", end_ip=f"{net}.150", name="p"))
        await db.flush()
        await write_scope(db, scope)
        subnets.append(subnet.id)
        ids.append(scope.id)
    await db.commit()
    sid, bid = space.id, block.id
    token = await _token(db)
    await db.commit()
    return World(client, db, _auth(token), windows, forti, sid, bid, subnets, ids)


def _path(w: World, what: str) -> str:
    return f"blocks/{w.block}" if what == "block" else f"spaces/{w.space}"


@pytest.mark.parametrize("what", ["block", "space"])
async def test_a_refused_delete_puts_windows_back(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    w = await _world(client, db_session, monkeypatch, [["windows_dhcp"]], active=(False, True))
    before = w.on_windows()
    w.windows.fail_scope.add(("dc1", "remove_scope", "10.20.1.0"))

    res = await w.delete(_path(w, what))

    assert res.status_code == 502, res.text
    assert "put back" in res.json()["detail"]
    assert w.on_windows() == before == {"10.20.0.0": False, "10.20.1.0": True}
    assert w.windows.scopes("dc1")["10.20.0.0"]["options"] == {"dns-servers": ["10.20.0.53"]}
    assert await w.enabled() == [False, True]
    assert await w.live() == 2


@pytest.mark.parametrize("what", ["block", "space"])
async def test_a_fortigate_scope_put_back_is_still_owned(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    w = await _world(client, db_session, monkeypatch, [["fortigate"]])
    w.forti.fail_on.add(("delete", "port3"))

    res = await w.delete(_path(w, what))

    assert res.status_code == 502, res.text
    assert sorted(w.on_forti()) == ["port2", "port3"]

    # The new id was kept: the next Delete takes it off the device.
    w.forti.fail_on.clear()
    res = await w.delete(_path(w, what))
    assert res.status_code in (200, 204), res.text
    assert w.on_forti() == {}


async def test_a_permanent_subnet_delete_puts_the_first_group_back(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await _world(client, db_session, monkeypatch, [["fortigate", "windows_dhcp"]])
    before = (w.on_windows(), sorted(w.on_forti()))
    w.windows.fail_scope.add(("dc1", "remove_scope", "10.20.0.0"))

    res = await w.delete(f"subnets/{w.subnets[0]}?permanent=true&force=true")

    assert res.status_code == 502, res.text
    assert (w.on_windows(), sorted(w.on_forti())) == before
    assert await w.live() == 2


async def test_a_single_scope_delete_puts_the_fortigate_back(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await _world(client, db_session, monkeypatch, [["fortigate", "windows_dhcp"]])
    w.windows.fail_scope.add(("dc1", "remove_scope", "10.20.0.0"))

    res = await client.delete(f"/api/v1/dhcp/scopes/{w.scopes[0]}", headers=w.headers)

    assert res.status_code == 502, res.text
    assert sorted(w.on_forti()) == ["port2", "port3"]
    assert await w.live() == 2


async def test_a_scope_in_a_failover_relationship_stops_the_press_first(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await _world(client, db_session, monkeypatch, [["windows_dhcp"]])
    w.windows.relationships["10.20.1.0"] = {
        "name": "rel",
        "partner_server": "dc9",
        "scope_ids": ["10.20.1.0"],
    }
    w.windows.calls.clear()

    res = await w.delete(_path(w, "block"))

    assert res.status_code == 409, res.text
    assert "Nothing was removed" in res.json()["detail"]
    assert ("dc1", "remove_scope") not in w.windows.calls
    assert len(w.on_windows()) == 2


@pytest.mark.parametrize("relationship", [True, False])
async def test_both_windows_members_get_the_scope_back(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    relationship: bool,
) -> None:
    """A failover pair and two members with no relationship."""
    w = await _world(client, db_session, monkeypatch, [["windows_dhcp"]])
    group_id = await db_session.scalar(
        select(DHCPScope.group_id).where(DHCPScope.id == w.scopes[0])
    )
    db_session.add(
        DHCPServer(
            name="dc2",
            driver="windows_dhcp",
            host="10.0.0.68",
            server_group_id=group_id,
            credentials_encrypted=encrypt_dict({"transport": "credssp"}),
        )
    )
    first = await db_session.scalar(select(DHCPServer).where(DHCPServer.name == "dc1"))
    assert first is not None
    first.credentials_encrypted = encrypt_dict({"transport": "credssp"})
    await db_session.commit()
    w.windows.servers["dc2"] = copy.deepcopy(w.windows.scopes("dc1"))
    if relationship:
        for sid in ("10.20.0.0", "10.20.1.0"):
            w.windows.relationships[sid] = {
                "name": "rel",
                "mode": "LoadBalance",
                "partner_server": "dc2",
                "server_role": None,
                "scope_ids": [sid],
            }
        # A relationship lives while it has a scope: one this press leaves.
        for name in ("dc1", "dc2"):
            w.windows.add(name, "10.30.0.0", active=True)
        w.windows.relationships["10.30.0.0"] = {
            **w.windows.relationships["10.20.0.0"],
            "scope_ids": ["10.30.0.0"],
        }
    # Whichever member the delete of the second scope goes to.
    for name in ("dc1", "dc2"):
        w.windows.fail_scope.add((name, "remove_scope", "10.20.1.0"))

    res = await w.delete(_path(w, "block"))

    assert res.status_code == 502, res.text
    for name in ("dc1", "dc2"):
        assert {"10.20.0.0", "10.20.1.0"} <= set(w.on_windows(name)), res.text
    assert sorted(w.windows.relationships) == (
        ["10.20.0.0", "10.20.1.0", "10.30.0.0"] if relationship else []
    )


@pytest.mark.parametrize("why", ["refused", "no time"])
async def test_a_scope_that_cannot_be_put_back_is_stored_switched_off(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    w = await _world(client, db_session, monkeypatch, [["windows_dhcp"]])
    w.windows.fail_scope.add(("dc1", "remove_scope", "10.20.1.0"))
    if why == "refused":
        w.windows.fail_scope.add(("dc1", "apply_scope", "10.20.0.0"))
    else:
        from app.services.dhcp import scope_removal

        monkeypatch.setattr(scope_removal, "_ANSWER_SECONDS", 0)
        monkeypatch.setattr(scope_removal, "_PUT_BACK_MIN_SECONDS", 0)

    res = await w.delete(_path(w, "block"))

    assert res.status_code == 502, res.text
    assert "10.20.0.0/24" in res.json()["detail"]
    assert "stored switched off" in res.json()["detail"]
    assert "10.20.0.0" not in w.on_windows()
    assert (await w.enabled())[0] is False
    assert await w.live() == 2


async def _audit_of(w: World, scope: int) -> dict[str, Any]:
    row = await w.db.scalar(
        select(AuditLog.new_value).where(
            AuditLog.resource_id == str(w.scopes[scope]), AuditLog.result == "error"
        )
    )
    await w.db.rollback()
    assert row is not None
    return row


async def test_a_scope_kea_still_serves_is_left_on_and_a_save_sends_it_again(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await _world(client, db_session, monkeypatch, [["kea", "windows_dhcp"]])
    res = await client.post(
        f"/api/v1/dhcp/scopes/{w.scopes[0]}/statics",
        headers=w.headers,
        json={"ip_address": "10.20.0.10", "mac_address": "02:00:00:00:75:00"},
    )
    assert res.status_code == 201, res.text
    before = copy.deepcopy(w.windows.scopes("dc1")["10.20.0.0"])
    w.windows.fail_scope.add(("dc1", "remove_scope", "10.20.1.0"))
    w.windows.fail_scope.add(("dc1", "apply_scope", "10.20.0.0"))

    res = await w.delete(_path(w, "block"))

    assert res.status_code == 502, res.text
    detail = res.json()["detail"]
    assert "is missing on dc1" in detail and "kea0 still serves it" in detail, detail
    assert "10.20.0.0" not in w.on_windows()
    assert (await w.enabled())[0] is True
    row = await _audit_of(w, 0)
    assert (row["missing_on"], row["served_by"]) == (["dc1"], ["kea0"])

    # What the answer says to do.
    w.windows.fail_scope.clear()
    res = await client.put(
        f"/api/v1/dhcp/scopes/{w.scopes[0]}", headers=w.headers, json={"description": "again"}
    )
    assert res.status_code == 200, res.text
    after = w.windows.scopes("dc1")["10.20.0.0"]
    assert after["reservations"] == before["reservations"] != {}
    assert after["exclusions"] == before["exclusions"]
    assert after["active"] is True


@pytest.mark.parametrize("stuck", ["windows", "fortigate"])
async def test_one_of_two_members_cannot_be_put_back(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, stuck: str
) -> None:
    w = await _world(client, db_session, monkeypatch, [["fortigate", "windows_dhcp"]])
    w.windows.fail_scope.add(("dc1", "remove_scope", "10.20.1.0"))
    if stuck == "windows":
        w.windows.fail_scope.add(("dc1", "apply_scope", "10.20.0.0"))
    else:
        w.forti.fail_on.add(("post", "port2"))

    res = await w.delete(_path(w, "block"))

    assert res.status_code == 502, res.text
    # The other member got it back, and serves it: the scope stays on.
    assert ("10.20.0.0" in w.on_windows()) is (stuck == "fortigate")
    assert ("port2" in w.on_forti()) is (stuck == "windows")
    assert (await w.enabled())[0] is True
    lacking, other = ("dc1", "fw1") if stuck == "windows" else ("fw1", "dc1")
    assert f"is missing on {lacking}" in res.json()["detail"], res.text
    assert f"{other} still serves it" in res.json()["detail"], res.text
    assert (await _audit_of(w, 0))["missing_on"] == [lacking]


@pytest.mark.parametrize("fail", [("put", "port3"), ("put", "port2")])
async def test_a_refused_delete_of_addresses_keeps_every_reservation(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    fail: tuple[str, str],
) -> None:
    w = await _world(client, db_session, monkeypatch, [["fortigate"]])
    for i, net in enumerate(NETS):
        res = await client.post(
            f"/api/v1/dhcp/scopes/{w.scopes[i]}/statics",
            headers=w.headers,
            json={"ip_address": f"{net}.10", "mac_address": f"02:00:00:00:75:0{i}"},
        )
        assert res.status_code == 201, res.text
    before = w.on_forti()
    ips = (
        await db_session.execute(select(IPAddress.id).where(IPAddress.status == "static_dhcp"))
    ).all()
    await db_session.rollback()
    assert len(ips) == 2 and all(before.values())
    # The first PUT on this interface fails, the one putting back goes through.
    failing = _Once(w.forti, fail)
    monkeypatch.setattr(w.forti, "_on", failing)

    res = await client.post(
        "/api/v1/ipam/addresses/bulk-delete",
        headers=w.headers,
        json={"ip_ids": [str(row[0]) for row in ips]},
    )

    assert res.status_code == 502, res.text
    assert failing.failed
    assert w.on_forti() == before


class _Once:
    def __init__(self, forti: Forti, fail: tuple[str, str]) -> None:
        self.fail, self.failed, self.real = fail, False, forti._on

    def __call__(self, verb: str, interface: str) -> None:
        if (verb, interface) == self.fail and not self.failed:
            self.failed = True
            raise RuntimeError(f"{verb} of {interface} refused")
        self.real(verb, interface)


async def test_a_kea_group_is_not_read(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await _world(client, db_session, monkeypatch, [["kea"]])
    w.forti.fail |= {"get", "post", "put", "delete"}

    res = await w.delete(_path(w, "block"))

    assert res.status_code in (200, 204), res.text
    assert w.windows.calls == []
