"""FortiGate "Test Connection" with a newly typed token (#6300).

The dialog's blank CA bundle box means "keep the stored one", so the test uses
it. Nothing else comes out of the stored blob once a token is typed.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_stored_credential_destinations_4134b import NEW_HOST, _server

pytestmark = pytest.mark.asyncio

URL = "/api/v1/dhcp/servers/test-fortigate-credentials"
STORED = {
    "api_token": "stored-token",
    "vdom": "edge",
    "verify_tls": True,
    "ca_bundle_pem": "stored-bundle",
}


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int, dict[str, Any]]]:
    calls: list[tuple[str, int, dict[str, Any]]] = []

    async def fake(host: str, port: int, creds: dict[str, Any]) -> tuple[bool, str]:
        calls.append((host, port, dict(creds)))
        return True, "ok"

    monkeypatch.setattr("app.api.v1.dhcp.servers.test_fortigate_credentials", fake)
    return calls


@pytest.mark.parametrize("host", [None, NEW_HOST])
async def test_a_typed_token_is_tested_with_the_stored_ca_bundle(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[tuple[str, int, dict[str, Any]]],
    host: str | None,
) -> None:
    h, server = await _server(db_session, "dhcp", "fortigate", dict(STORED))
    r = await client.post(
        URL,
        headers=h,
        json={
            "server_id": str(server.id),
            "host": host or server.host,
            "port": 443,
            "credentials": {"api_token": "typed-token", "verify_tls": True},
        },
    )
    assert r.status_code == 200, r.text
    creds = probed[-1][2]
    assert creds["api_token"] == "typed-token"
    assert creds["ca_bundle_pem"] == "stored-bundle"
    # The stored VDOM is not taken over: the request's (default) one is used.
    assert creds["vdom"] == "root"


async def test_a_sent_ca_bundle_wins_over_the_stored_one(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[tuple[str, int, dict[str, Any]]],
) -> None:
    h, server = await _server(db_session, "dhcp", "fortigate", dict(STORED))
    for bundle in ("new-bundle", ""):
        r = await client.post(
            URL,
            headers=h,
            json={
                "server_id": str(server.id),
                "host": server.host,
                "credentials": {"api_token": "typed-token", "ca_bundle_pem": bundle},
            },
        )
        assert r.status_code == 200, r.text
        assert probed[-1][2]["ca_bundle_pem"] == bundle


async def test_without_a_typed_token_a_new_host_is_still_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[tuple[str, int, dict[str, Any]]],
) -> None:
    h, server = await _server(db_session, "dhcp", "fortigate", dict(STORED))
    for credentials in ({"vdom": "root"}, {"api_token": "", "vdom": "root"}):
        for moved in ({"host": NEW_HOST}, {"host": server.host, "port": 8443}):
            r = await client.post(
                URL,
                headers=h,
                json={"server_id": str(server.id), "credentials": credentials, **moved},
            )
            assert r.status_code == 422, r.text
    assert probed == []


async def test_a_new_ca_bundle_without_the_token_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    probed: list[tuple[str, int, dict[str, Any]]],
) -> None:
    # As on Save: another bundle changes which certificate the stored token is
    # sent to.
    h, server = await _server(db_session, "dhcp", "fortigate", dict(STORED))
    r = await client.post(
        URL,
        headers=h,
        json={
            "server_id": str(server.id),
            "host": server.host,
            "credentials": {"ca_bundle_pem": "new-bundle"},
        },
    )
    assert r.status_code == 422, r.text
    assert "ca_bundle_pem" in r.json()["detail"]
    assert probed == []
