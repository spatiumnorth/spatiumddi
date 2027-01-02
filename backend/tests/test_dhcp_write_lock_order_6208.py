"""#6208, #6480: the Windows lease pull beside the other writers of its rows.

The pull held its server's row from its first flush and took one reservation's
address at a time, between writes of reservations; a bulk delete holds its
addresses and then needs the reservations and, at commit, every server row.
Each pair below was a deadlock and a 500 (or, for a reservation form, a failed
pull on the unique index).

As in ``test_ipam_delete_beside_edit_6208``, two real sessions run and the
first is held part of the way through until the second is parked on one of its
locks or has finished. The driver is a stand-in; no Windows server is needed.
"""

# ruff: noqa: F811  (pytest fixtures imported from the sibling module)

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import String, select
from sqlalchemy import cast as sql_cast
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dhcp import mac_blocks, servers, statics
from app.api.v1.ipam import router
from app.drivers.dhcp import registry
from app.drivers.dhcp.base import MACSyncResult, ReservationResult
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.services.dhcp import pull_leases
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401  (fixtures)
    Net,
    Race,
    _superadmin_token,
    engine,
    make_net,
    race,
    succeeded,
)

pytestmark = pytest.mark.asyncio


class FakeWindows:
    """One Windows server's reservations for one scope."""

    enforces_mac_blocks = True
    cidr = ""
    wire: list[dict[str, Any]] = []

    async def get_scopes(self, server: Any) -> list[dict[str, Any]]:
        return [
            {
                "subnet_cidr": self.cidr,
                "name": "s",
                "is_active": True,
                "lease_time": 86400,
                "options": {},
                "pools": [],
                "statics": [dict(s) for s in FakeWindows.wire],
            }
        ]

    async def get_failover_relationships(self, server: Any) -> dict[str, Any]:
        return {"ok": True, "relationships": []}

    async def get_leases(self, server: Any) -> list[dict[str, Any]]:
        return []

    async def sync_mac_blocks(self, server: Any, *, desired: Any) -> MACSyncResult:
        return MACSyncResult(added=len(desired), removed=0)

    async def read_reservations(self, server: Any, **_: Any) -> None:
        return None

    async def restore_reservations(self, server: Any, **_: Any) -> None:
        return None

    async def remove_reservations(self, server: Any, *, items: Any) -> list[ReservationResult]:
        return [ReservationResult(ok=True, item=i) for i in items]


def _wire(net: Net, host: int, name: str) -> dict[str, Any]:
    return {
        "ip_address": net.address(host),
        "mac_address": f"02:00:00:00:00:{host:02x}",
        "hostname": name,
    }


@pytest.fixture(autouse=True)
def _fake_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(registry._DRIVERS, "windows_dhcp", FakeWindows)
    monkeypatch.setattr(mac_blocks, "_kick_windows_sync", lambda: None)


class Win:
    net: Net
    group_id: uuid.UUID
    server_id: uuid.UUID


async def _windows(
    client: AsyncClient, db: AsyncSession, engine: AsyncEngine, second: int, hosts: range
) -> Win:
    """A subnet with DNS, and a Windows server whose reservations are pulled."""
    w = Win()
    w.net = await make_net(client, db, second)
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db.add(group)
    await db.flush()
    server = DHCPServer(
        name=uuid.uuid4().hex[:8], driver="windows_dhcp", host="10.0.0.9", server_group_id=group.id
    )
    db.add(server)
    await db.commit()
    w.group_id, w.server_id = group.id, server.id
    FakeWindows.cidr = f"10.{second}.1.0/24"
    FakeWindows.wire = [_wire(w.net, h, f"r{h}") for h in hosts]
    async with AsyncSession(engine, expire_on_commit=False) as own:
        result = await _pull_once(own, w)
        assert not result.errors, result.errors
    return w


async def _pull_once(db: AsyncSession, w: Win) -> Any:
    server = await db.get(DHCPServer, w.server_id)
    assert server is not None
    result = await pull_leases.pull_leases_from_server(db, server)
    await db.commit()
    return result


def _pull(w: Win) -> Any:
    async def _write(db: AsyncSession, user: User) -> Any:
        return await _pull_once(db, w)

    return _write


async def _reservations(engine: AsyncEngine, w: Win) -> dict[str, tuple[uuid.UUID, uuid.UUID]]:
    """``{address: (ip_address id, reservation id)}`` of the group's scope."""
    async with AsyncSession(engine) as db:
        res = await db.execute(
            select(DHCPStaticAssignment.ip_address, IPAddress.id, DHCPStaticAssignment.id)
            .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
            .join(
                IPAddress,
                IPAddress.static_assignment_id == sql_cast(DHCPStaticAssignment.id, String),
            )
            .where(DHCPScope.group_id == w.group_id)
        )
        return {str(a): (ip, st) for a, ip, st in res.all()}


async def _same_network_in_another_space(client: AsyncClient, db: AsyncSession, net: Net) -> None:
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    await db.commit()
    r = await client.post("/api/v1/ipam/spaces", headers=h, json={"name": uuid.uuid4().hex[:8]})
    assert r.status_code == 201, r.text
    space_id = r.json()["id"]
    r = await client.post(
        "/api/v1/ipam/blocks",
        headers=h,
        json={"space_id": space_id, "network": "10.101.0.0/16", "name": "b"},
    )
    assert r.status_code == 201, r.text
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=h,
        json={
            "space_id": space_id,
            "block_id": r.json()["id"],
            "network": "10.101.1.0/24",
            "name": "other",
        },
    )
    assert r.status_code == 201, r.text


@pytest.mark.parametrize(
    "permanent,second", [(True, 101), (False, 102), (True, 101)], ids=["gone", "orphan", "twice"]
)
async def test_pull_that_renames_beside_a_bulk_delete(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    request: pytest.FixtureRequest,
    permanent: bool,
    second: int,
) -> None:
    w = await _windows(client, db_session, engine, second, range(20, 28))
    if request.node.callspec.id == "twice":
        # Made after the first pull, so the reservations are the first space's.
        await _same_network_in_another_space(client, db_session, w.net)
    rows = await _reservations(engine, w)
    # Every reservation is renamed on the server, and listed highest row id
    # first: a pull that locks as it goes holds that row and wants lower ones,
    # which the delete (in id order) already has.
    order = sorted(FakeWindows.wire, key=lambda s: rows[s["ip_address"]][0], reverse=True)
    FakeWindows.wire = [{**s, "hostname": s["hostname"] + "-new"} for s in order]
    ids = [ip for ip, _st in rows.values()]

    async def _delete(db: AsyncSession, user: User) -> Any:
        return await router.bulk_delete_addresses(
            router.IPAddressBulkDeleteRequest(ip_ids=ids, permanent=permanent), user, db, None
        )

    race.hold(pull_leases, "upsert_ipam_for_static", nth=2)
    pulled, deleted = await race.run(w.net.user_id, _pull(w), _delete)

    succeeded(pulled, deleted)
    assert deleted.deleted_count == len(ids)
    # With the network in two spaces, which one the merge writes is not fixed
    # (#6200), so only the race itself is judged there.
    if request.node.callspec.id != "twice":
        assert await _reservations(engine, w) == {}


async def test_pull_beside_an_edit_of_its_server(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
) -> None:
    w = await _windows(client, db_session, engine, 104, range(20, 22))
    FakeWindows.wire = [*FakeWindows.wire, _wire(w.net, 30, "new30"), _wire(w.net, 31, "new31")]

    async def _edit(db: AsyncSession, user: User) -> Any:
        return await servers.update_server(
            w.server_id, servers.ServerUpdate(description="edited"), db, user
        )

    race.hold(pull_leases, "upsert_ipam_for_static", nth=2)
    pulled, edited = await race.run(w.net.user_id, _pull(w), _edit)

    succeeded(pulled, edited)
    async with AsyncSession(engine) as db:
        server = await db.get(DHCPServer, w.server_id)
        assert server is not None
        assert (server.description, server.last_sync_error) == ("edited", None)
        assert server.last_sync_at is not None and server.scopes_observed_at is not None


async def test_pull_that_reads_a_reservation_still_being_created(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    w = await _windows(client, db_session, engine, 105, range(20, 22))
    async with AsyncSession(engine) as db:
        scope_id = await db.scalar(select(DHCPScope.id).where(DHCPScope.group_id == w.group_id))

    async def _pushed(*_args: Any, **_kwargs: Any) -> list[str]:
        return []

    monkeypatch.setattr(statics, "push_static_change", _pushed)

    async def _create(db: AsyncSession, user: User) -> Any:
        new = _wire(w.net, 40, "new40")
        return await statics.create_static(scope_id, statics.StaticCreate(**new), db, user)

    async def _wire_then_pull(db: AsyncSession, user: User) -> Any:
        FakeWindows.wire = [*FakeWindows.wire, _wire(w.net, 40, "new40")]
        return await _pull_once(db, w)

    # The server has it once pushed; held there, the row inserted and not committed.
    race.hold(statics, "upsert_ipam_for_static")
    created, pulled = await race.run(w.net.user_id, _create, _wire_then_pull)

    succeeded(created, pulled)
    assert not pulled.errors, pulled.errors
    assert w.net.address(40) in await _reservations(engine, w)
