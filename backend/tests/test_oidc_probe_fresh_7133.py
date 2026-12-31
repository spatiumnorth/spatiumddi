"""#7133 — OIDC discovery is asked anew by Test, and cached per address."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from unittest.mock import patch

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import oidc
from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.auth_provider import AuthProvider

pytestmark = pytest.mark.asyncio


class _Servers:
    """The identity providers on the network: host -> answers."""

    def __init__(self) -> None:
        self.up = {"first.example.com", "second.example.com"}
        self.asked: list[str] = []

    def answer(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        self.asked.append(f"{host}{path}")
        if host not in self.up:
            return httpx.Response(404)
        if path == "/keys":
            return httpx.Response(200, json={"keys": [], "from": host})
        return httpx.Response(
            200, json={"issuer": f"https://{host}", "jwks_uri": f"https://{host}/keys"}
        )


@pytest.fixture
def servers() -> Iterator[_Servers]:
    found = _Servers()
    real = httpx.AsyncClient

    def fake(**kwargs):
        return real(transport=httpx.MockTransport(found.answer), **kwargs)

    oidc._DISCOVERY_CACHE.clear()
    oidc._JWKS_CACHE.clear()
    with patch("app.core.auth.oidc.httpx.AsyncClient", fake):
        yield found
    oidc._DISCOVERY_CACHE.clear()
    oidc._JWKS_CACHE.clear()


def _url(host: str) -> str:
    return f"https://{host}/.well-known/openid-configuration"


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def test_an_unsaved_form_asks_its_own_address(
    client: AsyncClient, db_session: AsyncSession, servers: _Servers
) -> None:
    headers = await _admin(db_session)
    # The application's own client is an httpx one too: post outside the fake.
    answers = []
    for host in ("first.example.com", "second.example.com", "gone.example.com"):
        r = await client.post(
            "/api/v1/auth-providers/test",
            json={
                "type": "oidc",
                "config": {"discovery_url": _url(host), "client_id": "c"},
                "secrets": {"client_secret": "s"},
            },
            headers=headers,
        )
        answers.append((r.json()["ok"], r.json()["details"].get("issuer")))
    assert answers == [
        (True, "https://first.example.com"),
        (True, "https://second.example.com"),
        (False, None),
    ]


async def test_a_saved_provider_whose_server_is_gone_fails_the_test(
    client: AsyncClient, db_session: AsyncSession, servers: _Servers
) -> None:
    headers = await _admin(db_session)
    provider = AuthProvider(
        name="corp",
        type="oidc",
        config={"discovery_url": _url("first.example.com"), "client_id": "c"},
        secrets_encrypted=encrypt_dict({"client_secret": "s"}),
    )
    db_session.add(provider)
    await db_session.commit()
    url = f"/api/v1/auth-providers/{provider.id}/test"
    assert (await client.post(url, json={}, headers=headers)).json()["ok"]
    servers.up.clear()
    assert not (await client.post(url, json={}, headers=headers)).json()["ok"]


async def test_sign_in_keeps_its_cache_until_the_address_changes(servers: _Servers) -> None:
    def cfg(host: str) -> oidc.OIDCConfig:
        return oidc.OIDCConfig(_url(host), "c", "s", ["openid"], "u", "e", "n", "g")

    first = await oidc._fetch_discovery(cfg("first.example.com"), "p-7133")
    await oidc._fetch_jwks(first["jwks_uri"], "p-7133")
    servers.up.discard("first.example.com")
    assert await oidc._fetch_discovery(cfg("first.example.com"), "p-7133") == first
    await oidc._fetch_jwks(first["jwks_uri"], "p-7133")
    assert len(servers.asked) == 2

    # As seen by a process that did not take the save, so was never told.
    second = await oidc._fetch_discovery(cfg("second.example.com"), "p-7133")
    assert second["issuer"] == "https://second.example.com"
    keys = await oidc._fetch_jwks(second["jwks_uri"], "p-7133")
    assert keys["from"] == "second.example.com"
