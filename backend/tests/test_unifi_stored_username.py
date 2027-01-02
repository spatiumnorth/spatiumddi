"""The API never returns a UniFi controller's user name, so a moved address
asks for it as it does for the password (edit and connection test)."""

from __future__ import annotations

import importlib

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_credential_switch_5137 import _admin, _unifi

# The package re-exports the APIRouter under the module's name.
unifi_router = importlib.import_module("app.api.v1.unifi.router")

_TEST = "/api/v1/unifi/controllers/test"


@pytest.fixture
def probes(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, object]]:
    """Every sign-in the connection test would have made."""
    seen: list[dict[str, object]] = []

    async def _probe(**kw: object) -> object:
        seen.append(kw)
        return unifi_router.TestConnectionResponse(ok=False, message="refused")

    monkeypatch.setattr(unifi_router, "_probe", _probe)
    return seen


async def test_a_moved_address_asks_for_the_user_name(
    client: AsyncClient, db_session: AsyncSession, probes: list[dict[str, object]]
) -> None:
    h = await _admin(db_session)
    cid = await _unifi(client, db_session, h)
    url = f"/api/v1/unifi/controllers/{cid}"

    r = await client.post(
        _TEST, headers=h, json={"controller_id": cid, "port": 8443, "password": "other"}
    )
    assert r.status_code == 422, r.text
    assert r.json()["detail"].startswith("port changed: re-enter username")
    assert probes == []

    for body in (
        {"port": 8443, "password": "new"},
        {"port": 8443, "password": "n", "username": ""},
    ):
        r = await client.put(url, headers=h, json=body)
        assert r.status_code == 422, r.text
        assert "re-enter username" in r.json()["detail"]
    assert (await client.get(url, headers=h)).json()["port"] == 443

    r = await client.put(url, headers=h, json={"port": 8443})
    assert r.status_code == 422, r.text
    assert "re-enter username and password in" in r.json()["detail"]

    # With both halves of the login the move goes through, both ways.
    both = {"port": 8443, "username": "svc2", "password": "pw2"}
    r = await client.post(_TEST, headers=h, json={"controller_id": cid, **both})
    assert r.status_code == 200, r.text
    assert (probes[-1]["username"], probes[-1]["password"]) == ("svc2", "pw2")
    assert (await client.put(url, headers=h, json=both)).status_code == 200


async def test_the_same_destination_asks_for_nothing_more(
    client: AsyncClient, db_session: AsyncSession, probes: list[dict[str, object]]
) -> None:
    h = await _admin(db_session)
    cid = await _unifi(client, db_session, h)
    url = f"/api/v1/unifi/controllers/{cid}"

    r = await client.put(
        url, headers=h, json={"host": "198.51.100.5", "port": 443, "description": "x"}
    )
    assert r.status_code == 200, r.text
    r = await client.post(_TEST, headers=h, json={"controller_id": cid, "port": 443})
    assert r.status_code == 200, r.text
    assert (probes[-1]["username"], probes[-1]["password"]) == ("svc", "pw")

    # An API-key sign-in has no user name to ask for.
    r = await client.put(url, headers=h, json={"auth_kind": "api_key", "api_key": "k1"})
    assert r.status_code == 200, r.text
    r = await client.post(
        _TEST, headers=h, json={"controller_id": cid, "port": 8443, "api_key": "k2"}
    )
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=h, json={"port": 8443, "api_key": "k2"})
    assert r.status_code == 200, r.text
