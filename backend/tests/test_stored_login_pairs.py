"""A stored sign-in the API never returns is asked for whole when the address
it goes to changes: the WinRM user name with its password, and a BGP Looking
Glass peer's password with a new neighbor or collector."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_dict
from tests.test_looking_glass import _make_admin, _make_collector, _make_peer
from tests.test_stored_credential_destinations_4134b import NEW_HOST, _server, _server_url
from tests.test_stored_credential_port import SERVERS, probed  # noqa: F401

pytestmark = pytest.mark.asyncio

STORED = {"username": "svc", "password": "pw-old", "use_tls": True, "verify_tls": True}


@pytest.mark.parametrize(
    "server_change,blob_change",
    [
        ({"host": NEW_HOST}, {}),
        ({}, {"winrm_port": 8099}),
        ({}, {"verify_tls": False}),
    ],
    ids=["host", "winrm-port", "verify-tls"],
)
@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_the_password_alone_is_not_enough_for_a_new_address(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[dict[str, Any]],  # noqa: F811
    kind: str,
    server_change: dict[str, Any],
    blob_change: dict[str, Any],
) -> None:
    driver, test_path = SERVERS[kind]
    h, server = await _server(db_session, kind, driver, STORED)
    url = _server_url(kind, server)
    old_host = server.host
    probe = {"server_id": str(server.id), "host": server_change.get("host", old_host)}

    for half in ({"password": "typed"}, {"password": "typed", "username": ""}):
        creds = {**blob_change, **half}
        r = await client.post(test_path, headers=h, json={**probe, "credentials": creds})
        assert r.status_code == 422, r.text
        assert "username" in r.json()["detail"]
        r = await client.put(url, headers=h, json={**server_change, "windows_credentials": creds})
        assert r.status_code == 422, r.text
    assert probed == []
    await db_session.refresh(server)
    assert server.host == old_host
    assert decrypt_dict(server.credentials_encrypted) == STORED

    creds = {**blob_change, "username": "svc2", "password": "pw2"}
    r = await client.post(test_path, headers=h, json={**probe, "credentials": creds})
    assert r.status_code == 200, r.text
    assert probed[-1]["username"] == "svc2"
    r = await client.put(url, headers=h, json={**server_change, "windows_credentials": creds})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_one_refusal_names_every_missing_half(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[dict[str, Any]],  # noqa: F811
    kind: str,
) -> None:
    driver, test_path = SERVERS[kind]
    h, server = await _server(db_session, kind, driver, STORED)
    probe = {"server_id": str(server.id)}

    for body in (
        {**probe, "host": NEW_HOST, "credentials": {}},
        {**probe, "host": server.host, "credentials": {"winrm_port": 8099}},
    ):
        r = await client.post(test_path, headers=h, json=body)
        assert r.status_code == 422, r.text
        assert "re-enter password and username in" in r.json()["detail"]
    for change in ({"winrm_port": 8099}, {"verify_tls": False}):
        r = await client.put(
            _server_url(kind, server), headers=h, json={"windows_credentials": change}
        )
        assert r.status_code == 422, r.text
        assert "re-enter password and username in" in r.json()["detail"]
    assert probed == []


@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_a_new_password_at_the_same_address_keeps_the_user_name(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[dict[str, Any]],  # noqa: F811
    kind: str,
) -> None:
    driver, test_path = SERVERS[kind]
    h, server = await _server(db_session, kind, driver, STORED)
    creds = {"password": "rotated"}

    r = await client.post(
        test_path,
        headers=h,
        json={"server_id": str(server.id), "host": server.host, "credentials": creds},
    )
    assert r.status_code == 200, r.text
    assert probed[-1]["username"] == "svc"
    r = await client.put(
        _server_url(kind, server),
        headers=h,
        json={"host": server.host, "windows_credentials": creds},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted) == {**STORED, **creds}


async def test_a_moved_peer_asks_for_its_password(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_admin(db_session)
    col = await _make_collector(db_session)
    other = await _make_collector(db_session)
    peer = await _make_peer(db_session, col, md5_password_encrypted=b"stored")
    await db_session.commit()
    h = {"Authorization": f"Bearer {token}"}
    url = f"/api/v1/looking-glass/peers/{peer.id}"

    for body in (
        {"peer_address": "192.0.2.9"},
        {"peer_address": "192.0.2.9", "md5_password": None},
        {"collector_id": str(other.id)},
    ):
        r = await client.patch(url, headers=h, json=body)
        assert r.status_code == 422, r.text
        assert "re-enter md5_password" in r.json()["detail"]
    await db_session.refresh(peer)
    assert (str(peer.peer_address), peer.collector_id) == ("192.0.2.1", col.id)

    # An edit that keeps both asks for nothing, resent or not.
    r = await client.patch(
        url,
        headers=h,
        json={"peer_address": "192.0.2.1", "collector_id": str(col.id), "description": "x"},
    )
    assert r.status_code == 200, r.text
    for body in (
        {"peer_address": "192.0.2.9", "md5_password": "new"},
        {"collector_id": str(other.id), "md5_password": ""},
        # Nothing stored any more, so nothing to ask for.
        {"peer_address": "192.0.2.10"},
    ):
        r = await client.patch(url, headers=h, json=body)
        assert r.status_code == 200, r.text
    assert r.json()["md5_password_set"] is False
