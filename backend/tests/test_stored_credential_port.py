"""The port a stored credential is sent to is part of its destination.

Covers the WinRM port of Windows DNS / DHCP servers (a setting inside the
credential blob), the port of an LDAP / RADIUS / TACACS+ provider, and a
credential block sent for a driver the server does not have.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_dict
from tests.test_stored_credential_destinations_4134b import (
    NEW_HOST,
    _admin,
    _server,
    _server_url,
)

pytestmark = pytest.mark.asyncio

SERVERS = {
    "dns": ("windows_dns", "/api/v1/dns/test-windows-credentials"),
    "dhcp": ("windows_dhcp", "/api/v1/dhcp/servers/test-windows-credentials"),
}


def _blob(use_tls: bool, port: int | None) -> dict[str, Any]:
    blob: dict[str, Any] = {"username": "svc", "password": "pw-old", "use_tls": use_tls}
    if port is not None:
        blob["winrm_port"] = port
    return blob


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The credential blobs that reached the WinRM probe."""
    calls: list[dict[str, Any]] = []

    async def fake(host: str, creds: dict[str, Any]) -> tuple[bool, str]:
        calls.append(dict(creds))
        return True, "ok"

    monkeypatch.setattr("app.api.v1.dns.router.test_winrm_credentials", fake)
    monkeypatch.setattr("app.api.v1.dhcp.servers.test_winrm_credentials", fake)
    return calls


@pytest.mark.parametrize("use_tls,port,default", [(False, None, 5985), (True, 5986, 5986)])
@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_another_winrm_port_needs_the_password_again(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[dict[str, Any]],
    kind: str,
    use_tls: bool,
    port: int | None,
    default: int,
) -> None:
    driver, test_path = SERVERS[kind]
    stored = _blob(use_tls, port)
    h, server = await _server(db_session, kind, driver, stored)
    url = _server_url(kind, server)
    probe = {"server_id": str(server.id), "host": server.host}

    r = await client.post(test_path, headers=h, json={**probe, "credentials": {"winrm_port": 8099}})
    assert r.status_code == 422, r.text
    assert "winrm_port" in r.json()["detail"] and "password" in r.json()["detail"]
    assert probed == []
    for blank in ({}, {"password": ""}):
        r = await client.put(
            url, headers=h, json={"windows_credentials": {"winrm_port": 8099, **blank}}
        )
        assert r.status_code == 422, r.text
        assert "winrm_port" in r.json()["detail"]
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted) == stored

    # Spelling out the port in use is not a change, in a test or an edit.
    r = await client.post(
        test_path, headers=h, json={**probe, "credentials": {"winrm_port": default}}
    )
    assert r.status_code == 200, r.text
    assert probed[-1]["password"] == "pw-old"
    r = await client.put(url, headers=h, json={"windows_credentials": {"winrm_port": default}})
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=h, json={"name": f"renamed-{kind}"})
    assert r.status_code == 200, r.text
    # With the user name and password, the new port is accepted.
    login = {"username": "svc", "password": "new"}
    r = await client.put(
        url, headers=h, json={"windows_credentials": {"winrm_port": 8099, **login}}
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted)["winrm_port"] == 8099


@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_a_default_port_that_follows_use_tls_is_a_change(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    driver, _ = SERVERS[kind]
    h, server = await _server(db_session, kind, driver, _blob(False, None))
    r = await client.put(
        _server_url(kind, server), headers=h, json={"windows_credentials": {"use_tls": True}}
    )
    assert r.status_code == 422, r.text
    assert "winrm_port" in r.json()["detail"]


# The server's kind, its driver, what is stored, a credential block of another
# driver, and the stored secret a host move asks for.
FOREIGN = {
    "dns_windows_block_on_technitium": (
        "dns",
        "technitium_api",
        {"api_url": "https://dns.example.test:53443", "api_token": "tok-old"},
        {"windows_credentials": {"password": "x", "verify_tls": False}},
    ),
    "dhcp_cloud_block_on_windows": (
        "dhcp",
        "windows_dhcp",
        _blob(False, 5985),
        {"cloud_credentials": {"winrm_port": 8099, "api_token": "x"}},
    ),
    "dhcp_windows_block_on_fortigate": (
        "dhcp",
        "fortigate",
        {"api_token": "tok-old", "verify_tls": True},
        {"windows_credentials": {"password": "x", "verify_tls": False}},
    ),
}


@pytest.mark.parametrize("name", sorted(FOREIGN))
async def test_another_drivers_credential_block_changes_nothing(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    kind, driver, stored, block = FOREIGN[name]
    h, server = await _server(db_session, kind, driver, stored)
    url = _server_url(kind, server)
    r = await client.put(url, headers=h, json=block)
    assert r.status_code == 200, r.text
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted) == stored
    # Nor does it stand in for the stored credential when the host moves.
    r = await client.put(url, headers=h, json={"host": NEW_HOST, **block})
    assert r.status_code == 422, r.text


async def test_a_dns_driver_switch_drops_the_stored_credential(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, server = await _server(db_session, "dns", "windows_dns", _blob(False, 5985))
    r = await client.put(
        _server_url("dns", server),
        headers=h,
        json={
            "driver": "technitium_api",
            "cloud_credentials": {
                "api_url": "https://dns.example.test:53443",
                "api_token": "tok-new",
            },
        },
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted) == {
        "api_url": "https://dns.example.test:53443",
        "api_token": "tok-new",
    }


@pytest.mark.parametrize(
    "bad",
    [{"winrm_port": 70000}, {"winrm_port": "abc"}, {"transport": "kerberos"}],
    ids=["port_range", "port_text", "transport"],
)
@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_a_malformed_block_is_refused_not_counted_as_the_password(
    client: AsyncClient, db_session: AsyncSession, kind: str, bad: dict[str, Any]
) -> None:
    driver, _ = SERVERS[kind]
    stored = _blob(False, 5985)
    h, server = await _server(db_session, kind, driver, stored)
    old_host = server.host
    r = await client.put(
        _server_url(kind, server),
        headers=h,
        json={"host": NEW_HOST, "windows_credentials": {"password": "pw-typed", **bad}},
    )
    assert r.status_code == 422, r.text
    assert next(iter(bad)) in r.text
    assert "pw-typed" not in r.text
    await db_session.refresh(server)
    assert server.host == old_host
    assert decrypt_dict(server.credentials_encrypted) == stored


# type, config, stored secrets, the default port
PROVIDERS = {
    "ldaps": ("ldap", {"host": "dc.example.test"}, {"bind_password": "p"}, 636),
    "ldap": ("ldap", {"host": "dc.example.test", "use_ssl": False}, {"bind_password": "p"}, 389),
    "radius": ("radius", {"server": "aaa.example.test"}, {"secret": "p"}, 1812),
    "tacacs": ("tacacs", {"server": "aaa.example.test"}, {"secret": "p"}, 49),
}


@pytest.mark.parametrize("name", sorted(PROVIDERS))
async def test_another_provider_port_needs_the_secret_again(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    ptype, config, secrets, default = PROVIDERS[name]
    h = await _admin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/auth-providers",
        headers=h,
        json={
            "name": f"p-{uuid.uuid4().hex[:6]}",
            "type": ptype,
            "config": config,
            "secrets": secrets,
        },
    )
    assert r.status_code == 201, r.text
    url = f"/api/v1/auth-providers/{r.json()['id']}"
    r = await client.put(url, headers=h, json={"config": {**config, "port": 1234}})
    assert r.status_code == 422, r.text
    assert "port changed" in r.json()["detail"] and "secrets" in r.json()["detail"]
    # The default, spelled out or left out, is the same port.
    for cfg in ({**config, "port": default}, config, {**config, "port": None}):
        r = await client.put(url, headers=h, json={"config": cfg})
        assert r.status_code == 200, (cfg, r.text)
    moved = {**config, "port": 1234}
    r = await client.put(url, headers=h, json={"config": moved, "secrets": secrets})
    assert r.status_code == 200, r.text
    # An unchanged non-default port asks nothing; going back to the default does.
    r = await client.put(url, headers=h, json={"config": moved})
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=h, json={"config": config})
    assert r.status_code == 422, r.text
