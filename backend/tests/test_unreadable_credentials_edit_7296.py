"""#7296 — entering a server's credentials again when the stored ones cannot be
decrypted saves them instead of answering 500."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_dict
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer, DNSServerGroup

pytestmark = pytest.mark.asyncio

_UNREADABLE = b"encrypted under another key"
_LOGIN = {"username": "svc", "password": "s3cret"}


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _dns(db: AsyncSession, driver: str) -> tuple[DNSServer, str]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver=driver,
        host="192.0.2.10",
        credentials_encrypted=_UNREADABLE,
    )
    db.add(server)
    await db.commit()
    return server, f"/api/v1/dns/groups/{group.id}/servers/{server.id}"


async def _dhcp(db: AsyncSession, driver: str) -> tuple[DHCPServer, str]:
    server = DHCPServer(
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver=driver,
        host="192.0.2.20",
        port=443 if driver == "fortigate" else 0,
        credentials_encrypted=_UNREADABLE,
    )
    db.add(server)
    await db.commit()
    return server, f"/api/v1/dhcp/servers/{server.id}"


async def _blob(db: AsyncSession, server: Any) -> bytes:
    await db.refresh(server)
    return server.credentials_encrypted


@pytest.mark.parametrize("kind", ["dns", "dhcp"])
async def test_windows_credentials_entered_again(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    make = _dns if kind == "dns" else _dhcp
    server, url = await make(db_session, f"windows_{kind}")
    headers = await _headers(db_session)

    # Anything short of the whole login would have needed the stored one.
    for partial in ({"username": "svc"}, {"password": "s3cret"}, {"use_tls": True}):
        resp = await client.put(url, headers=headers, json={"windows_credentials": partial})
        assert resp.status_code == 422, resp.text
        assert "user name and the password" in resp.json()["detail"]
        assert await _blob(db_session, server) == _UNREADABLE

    resp = await client.put(url, headers=headers, json={"windows_credentials": _LOGIN})
    assert resp.status_code == 200, resp.text
    assert "s3cret" not in resp.text
    stored = decrypt_dict(await _blob(db_session, server))
    assert stored == {
        **_LOGIN,
        "transport": "ntlm",
        "use_tls": False,
        "verify_tls": False,
        "winrm_port": 5985,
    }


async def test_fortigate_edits(client: AsyncClient, db_session: AsyncSession) -> None:
    server, url = await _dhcp(db_session, "fortigate")
    headers = await _headers(db_session)
    form = {"vdom": "root", "verify_tls": True}

    # A rename: the dialog sends its two settings with every save.
    resp = await client.put(
        url, headers=headers, json={"name": "renamed-7296", "cloud_credentials": form}
    )
    assert resp.status_code == 200, resp.text
    assert await _blob(db_session, server) == _UNREADABLE

    # A setting of the operator's own needs the token with it.
    for partial in (
        {**form, "vdom": "edge"},
        {**form, "verify_tls": False},
        {"ca_bundle_pem": "x"},
    ):
        resp = await client.put(url, headers=headers, json={"cloud_credentials": partial})
        assert resp.status_code == 422, resp.text
        assert "API token" in resp.json()["detail"]
        assert await _blob(db_session, server) == _UNREADABLE

    resp = await client.put(
        url, headers=headers, json={"cloud_credentials": {**form, "api_token": "tok-7296"}}
    )
    assert resp.status_code == 200, resp.text
    assert "tok-7296" not in resp.text
    assert decrypt_dict(await _blob(db_session, server)) == {**form, "api_token": "tok-7296"}


async def test_cloud_dns_needs_every_field(client: AsyncClient, db_session: AsyncSession) -> None:
    server, url = await _dns(db_session, "route53")
    headers = await _headers(db_session)

    resp = await client.put(
        url, headers=headers, json={"cloud_credentials": {"access_key_id": "AKIA"}}
    )
    assert resp.status_code == 422, resp.text
    assert "secret_access_key" in resp.json()["detail"]
    assert await _blob(db_session, server) == _UNREADABLE

    both = {"access_key_id": "AKIA", "secret_access_key": "k"}
    resp = await client.put(url, headers=headers, json={"cloud_credentials": both})
    assert resp.status_code == 200, resp.text
    assert decrypt_dict(await _blob(db_session, server)) == both


@pytest.mark.parametrize(
    ("kind", "path", "credentials"),
    [
        ("windows_dns", "/api/v1/dns/test-windows-credentials", {"transport": "ntlm"}),
        ("windows_dns", "/api/v1/dns/test-windows-credentials", None),
        ("windows_dhcp", "/api/v1/dhcp/servers/test-windows-credentials", {"transport": "ntlm"}),
        ("windows_dhcp", "/api/v1/dhcp/servers/test-windows-credentials", None),
        ("fortigate", "/api/v1/dhcp/servers/test-fortigate-credentials", {"vdom": "root"}),
        ("fortigate", "/api/v1/dhcp/servers/test-fortigate-credentials", None),
    ],
)
async def test_connection_test_says_what_to_enter(
    client: AsyncClient,
    db_session: AsyncSession,
    kind: str,
    path: str,
    credentials: dict[str, Any] | None,
) -> None:
    make = _dns if kind == "windows_dns" else _dhcp
    server, _ = await make(db_session, kind)
    body: dict[str, Any] = {"server_id": str(server.id), "host": server.host}
    if credentials is not None:
        body["credentials"] = credentials

    resp = await client.post(path, headers=await _headers(db_session), json=body)

    assert resp.status_code == 422, resp.text
    assert "cannot be read" in resp.json()["detail"]
