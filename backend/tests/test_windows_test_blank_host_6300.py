"""A Windows connection test that names no host.

With a saved server it tests that server's host, as the FortiGate test does;
without one there is nothing to test. The host must never reach WinRM blank:
the URL built from it would name another host.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_stored_credential_destinations_4134b import _admin, _server
from tests.test_stored_credential_port import SERVERS

pytestmark = pytest.mark.asyncio


@pytest.fixture
def probed_hosts(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """The (host, password) pairs that reached the WinRM probe."""
    calls: list[tuple[str, str]] = []

    async def fake(host: str, creds: dict[str, Any]) -> tuple[bool, str]:
        calls.append((host, creds["password"]))
        return True, "ok"

    monkeypatch.setattr("app.api.v1.dns.router.test_winrm_credentials", fake)
    monkeypatch.setattr("app.api.v1.dhcp.servers.test_winrm_credentials", fake)
    return calls


@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_a_blank_host_tests_the_saved_one(
    client: AsyncClient,
    db_session: AsyncSession,
    probed_hosts: list[tuple[str, str]],
    kind: str,
) -> None:
    driver, path = SERVERS[kind]
    h, server = await _server(db_session, kind, driver, {"username": "svc", "password": "pw-old"})
    body = {"server_id": str(server.id), "host": ""}

    for extra in ({}, {"credentials": {}}, {"credentials": {"transport": "ntlm"}}):
        r = await client.post(path, headers=h, json={**body, **extra})
        assert r.status_code == 200, r.text
    assert probed_hosts == [(server.host, "pw-old")] * 3


@pytest.mark.parametrize("kind", sorted(SERVERS))
async def test_a_blank_host_with_typed_credentials_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    probed_hosts: list[tuple[str, str]],
    kind: str,
) -> None:
    h = await _admin(db_session)
    r = await client.post(
        SERVERS[kind][1],
        headers=h,
        json={"host": "", "credentials": {"username": "svc", "password": "typed"}},
    )
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == "host is required"
    assert probed_hosts == []
