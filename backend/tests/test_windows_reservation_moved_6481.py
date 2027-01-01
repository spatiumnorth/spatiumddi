"""#6481: saving a reservation for a device that holds one on Windows at another
address moves it, and says which address lost its reservation."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.services.dhcp import windows_writethrough as wt
from tests.test_dhcp_windows_failover_manage import _auth, _token
from tests.test_dhcp_windows_scope_sync import _fixture

MAC = "02:00:00:75:00:70"
CLIENT_ID = "02-00-00-75-00-70"
OLD, NEW = "10.20.0.70", "10.20.0.71"


class _Windows:
    """One server's reservations, keyed by client id as Windows keys them."""

    def __init__(self, held: dict[str, str] | None = None) -> None:
        self.res = dict(held or {})

    async def read_reservations(self, server: Any, *, scope_id: str, mac_addresses: Any) -> Any:
        ids = {m.lower().replace(":", "-") for m in mac_addresses}
        return {
            "ids": sorted(ids),
            "rows": [{"client_id": c, "ip": ip} for c, ip in self.res.items() if c in ids],
        }

    async def restore_reservations(self, server: Any, **kw: Any) -> None:
        raise AssertionError("nothing failed")

    async def apply_reservation(
        self, server: Any, *, ip_address: str, mac_address: str, **kw: Any
    ) -> bool:
        self.res[mac_address.lower().replace(":", "-")] = ip_address
        return True

    async def remove_reservation(self, server: Any, *, mac_address: str, **kw: Any) -> None:
        self.res.pop(mac_address.lower().replace(":", "-"), None)


async def _setup(db: AsyncSession, monkeypatch: pytest.MonkeyPatch, held: str | None = OLD) -> Any:
    _srv, scope, subnet = await _fixture(db)
    token = await _token(db)
    server = _Windows({CLIENT_ID: held} if held else {})
    monkeypatch.setattr(wt, "get_driver", lambda _name: server)
    return scope, subnet, _auth(token), server


async def _known_row(db: AsyncSession, subnet_id: uuid.UUID, **over: Any) -> None:
    fields: dict[str, Any] = {
        "subnet_id": subnet_id,
        "address": OLD,
        "status": "static_dhcp",
        "mac_address": MAC,
    }
    db.add(IPAddress(**(fields | over)))
    await db.commit()


async def _row(db: AsyncSession, subnet_id: uuid.UUID, address: str) -> IPAddress:
    return (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == subnet_id, IPAddress.address == address)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


def _removed(text: str) -> bool:
    return f"reservation for this device at {OLD}; it was removed" in text


@pytest.mark.asyncio
async def test_creating_a_reservation_names_the_one_it_moved(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope, subnet, auth, server = await _setup(db_session, monkeypatch)
    await _known_row(db_session, subnet.id, hostname="printer")

    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": NEW, "mac_address": MAC},
        headers=auth,
    )

    assert resp.status_code == 201, resp.text
    (warning,) = [w for w in resp.json()["warnings"] if _removed(w)]
    assert "stored as allocated" in warning
    assert server.res == {CLIENT_ID: NEW}
    old = await _row(db_session, subnet.id, OLD)
    assert (old.status, old.hostname) == ("allocated", "printer")


@pytest.mark.asyncio
@pytest.mark.parametrize("held", [None, NEW])
async def test_nothing_is_said_when_nothing_moved(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    held: str | None,
) -> None:
    scope, _subnet, auth, _server = await _setup(db_session, monkeypatch, held=held)
    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": NEW, "mac_address": MAC},
        headers=auth,
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["warnings"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("held", "warned"), [(OLD, True), ("10.20.0.50", False)])
async def test_editing_the_address_names_only_a_reservation_it_did_not_know_of(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    held: str,
    warned: bool,
) -> None:
    scope, _subnet, auth, server = await _setup(db_session, monkeypatch, held=None)
    made = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": "10.20.0.50", "mac_address": MAC},
        headers=auth,
    )
    assert made.status_code == 201, made.text
    server.res = {CLIENT_ID: held}  # OLD: changed on Windows behind our back

    resp = await client.put(
        f"/api/v1/dhcp/statics/{made.json()['id']}", json={"ip_address": NEW}, headers=auth
    )

    assert resp.status_code == 200, resp.text
    assert any(_removed(w) for w in resp.json()["warnings"]) is warned
    assert server.res == {CLIENT_ID: NEW}


@pytest.mark.asyncio
async def test_an_address_save_says_it_too(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scope, subnet, auth, _server = await _setup(db_session, monkeypatch)
    await db_session.commit()

    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        json={"address": NEW, "status": "static_dhcp", "mac_address": MAC, "hostname": "p1"},
        headers=auth,
    )

    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert _removed(body["dhcp_static_warning"])
    assert body["dhcp_static_changed"] is True


@pytest.mark.asyncio
async def test_an_address_import_says_it_too(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope, subnet, auth, _server = await _setup(db_session, monkeypatch)
    await _known_row(db_session, subnet.id)

    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        data={"subnet_id": str(subnet.id), "strategy": "skip"},
        files={"file": ("a.csv", f"address,status,mac_address\n{NEW},static_dhcp,{MAC}\n")},
        headers=auth,
    )

    assert resp.status_code == 200, resp.text
    assert any(_removed(w) for w in resp.json()["dhcp_warnings"])
    assert (await _row(db_session, subnet.id, OLD)).status == "allocated"
    statics = await db_session.execute(
        select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope.id)
    )
    assert [str(s.ip_address) for s in statics.unique().scalars()] == [NEW]


@pytest.mark.asyncio
async def test_another_devices_address_is_left_alone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope, subnet, auth, _server = await _setup(db_session, monkeypatch)
    await _known_row(db_session, subnet.id, mac_address="02:00:00:00:00:99")

    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": NEW, "mac_address": MAC},
        headers=auth,
    )

    assert resp.status_code == 201, resp.text
    assert "stored as allocated" not in " ".join(resp.json()["warnings"])
    assert (await _row(db_session, subnet.id, OLD)).status == "static_dhcp"
