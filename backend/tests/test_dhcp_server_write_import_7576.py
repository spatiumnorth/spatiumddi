"""A DHCP import, and an applied option template, reach a Windows or FortiGate
server of the group (#7576). The assertions are on what the stand-ins hold."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.models.dhcp import DHCPOptionTemplate, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from tests._dhcp_standins import Forti, Windows, install
from tests.test_dhcp_windows_failover_manage import _auth, _token

SID = "10.20.0.0"
CIDR = "10.20.0.0/24"
SERVER = "dc-new"

CONF = """
subnet 10.20.0.0 netmask 255.255.255.0 {
  range 10.20.0.100 10.20.0.150;
  option domain-name-servers 10.20.0.2;
  host printer { hardware ethernet 02:00:00:00:75:01; fixed-address 10.20.0.10; }
}
"""
MAC = "02:00:00:00:75:01"


async def _group(db: AsyncSession, driver: str) -> DHCPServerGroup:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.20.0.0/16", name="blk")
    db.add(block)
    await db.flush()
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([group, Subnet(space_id=space.id, block_id=block.id, network=CIDR, name="s")])
    await db.flush()
    db.add(
        DHCPServer(
            name=SERVER if driver != "fortigate" else "fw",
            driver=driver,
            host="10.0.0.67",
            server_group_id=group.id,
            credentials_encrypted=encrypt_dict({"api_token": "t"}),
        )
    )
    await db.commit()
    return group


async def _import(
    client: AsyncClient, token: str, group: DHCPServerGroup, *, action: str | None = None
) -> dict[str, Any]:
    res = await client.post(
        "/api/v1/dhcp/import/isc/preview",
        headers=_auth(token),
        files={"file": ("dhcpd.conf", CONF.encode())},
        data={"target_group_id": str(group.id)},
    )
    assert res.status_code == 200, res.text
    body: dict[str, Any] = {"plan": res.json(), "target_group_id": str(group.id)}
    if action:
        body["conflict_actions"] = {CIDR: {"action": action}}
    res = await client.post("/api/v1/dhcp/import/isc/commit", headers=_auth(token), json=body)
    assert res.status_code == 200, res.text
    return res.json()


def _stands(monkeypatch: pytest.MonkeyPatch) -> tuple[Windows, Forti]:
    windows, forti = Windows(), Forti()
    install(monkeypatch, windows, forti)
    return windows, forti


async def _stored(db: AsyncSession, group: DHCPServerGroup) -> DHCPScope:
    stmt = (
        select(DHCPScope)
        .where(DHCPScope.group_id == group.id)
        .execution_options(populate_existing=True)
    )
    return (await db.execute(stmt)).scalar_one()


async def test_an_import_writes_the_scope_to_a_windows_server(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    windows, _ = _stands(monkeypatch)
    group = await _group(db_session, "windows_dhcp")

    out = await _import(client, await _token(db_session), group)

    assert out["scopes"][0]["error"] is None, out
    held = windows.scopes(SERVER)[SID]
    assert held["active"] is True
    assert held["reservations"] == {MAC: "10.20.0.10"}


async def test_an_import_writes_the_scope_to_a_fortigate(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, forti = _stands(monkeypatch)
    group = await _group(db_session, "fortigate")

    await _import(client, await _token(db_session), group)

    assert forti.enabled()
    assert forti.reservations() == {MAC: "10.20.0.10"}


async def test_an_overwrite_leaves_no_old_reservation_on_the_server(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    windows, _ = _stands(monkeypatch)
    group = await _group(db_session, "windows_dhcp")
    token = await _token(db_session)
    await _import(client, token, group)
    # Made since, on the address the file gives the printer, and on another.
    scope = await _stored(db_session, group)
    old = [("10.20.0.11", "02:00:00:00:75:02")]
    for ip, mac in old:
        res = await client.post(
            f"/api/v1/dhcp/scopes/{scope.id}/statics",
            headers=_auth(token),
            json={"ip_address": ip, "mac_address": mac, "force": True},
        )
        assert res.status_code == 201, res.text
    assert len(windows.scopes(SERVER)[SID]["reservations"]) == 2

    out = await _import(client, token, group, action="overwrite")

    assert out["scopes"][0]["error"] is None, out
    assert windows.scopes(SERVER)[SID]["reservations"] == {MAC: "10.20.0.10"}


@pytest.mark.parametrize(
    ("driver", "op"),
    [
        ("windows_dhcp", "apply_scope"),
        ("windows_dhcp", "apply_reservations"),
        ("fortigate", "post"),
    ],
)
async def test_a_scope_that_could_not_be_written_is_left_switched_off(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    op: str,
) -> None:
    windows, forti = _stands(monkeypatch)
    windows.fail.add((SERVER, op))
    forti.fail.add(op)
    group = await _group(db_session, driver)

    out = await _import(client, await _token(db_session), group)

    (scope_out,) = out["scopes"]
    assert scope_out["is_active"] is False
    assert "switched off" in scope_out["error"]
    assert any("switched off" in w for w in out["warnings"])
    assert (await _stored(db_session, group)).is_active is False
    assert SID not in windows.scopes(SERVER)
    assert not forti.enabled()


async def test_a_kea_group_is_not_called(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    windows, forti = _stands(monkeypatch)
    forti.fail |= {"get", "post", "put"}
    group = await _group(db_session, "kea")

    out = await _import(client, await _token(db_session), group)

    assert out["scopes"][0]["is_active"] is True
    assert windows.calls == []


@pytest.mark.parametrize("driver", ["windows_dhcp", "fortigate"])
async def test_an_applied_option_template_reaches_the_server(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
) -> None:
    windows, forti = _stands(monkeypatch)
    group = await _group(db_session, driver)
    token = await _token(db_session)
    await _import(client, token, group)
    template = DHCPOptionTemplate(
        group_id=group.id,
        name="dns",
        address_family="ipv4",
        options={"dns-servers": ["10.20.0.53"]},
    )
    db_session.add(template)
    await db_session.commit()
    scope = await _stored(db_session, group)

    res = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/apply-option-template",
        headers=_auth(token),
        json={"template_id": str(template.id)},
    )

    assert res.status_code == 200, res.text
    if driver == "windows_dhcp":
        assert windows.scopes(SERVER)[SID]["options"]["dns-servers"] == ["10.20.0.53"]
    else:
        (held,) = forti.dhcp.values()
        assert held["dns-server1"] == "10.20.0.53"
