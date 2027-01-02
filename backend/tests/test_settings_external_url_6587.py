"""#6587 — the External URL is a full web address or empty."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.web_url import is_absolute_web_url
from app.models.auth_provider import AuthProvider
from app.models.settings import PlatformSettings
from tests.test_settings_superadmin_only_fields import _superadmin

_BAD = [
    "ddi.example.com",
    "https:// ddi.example.com",
    "ddi example",
    "ftp://ddi.example.com",
    "https://",
    "https://ddi.example.com:port",
    "https://ddi.example.com/?a=1",
]


@pytest.mark.parametrize("value", _BAD)
async def test_save_refuses_an_address_no_link_can_be_built_from(
    client: AsyncClient, db_session: AsyncSession, value: str
) -> None:
    headers = await _superadmin(db_session)
    r = await client.put("/api/v1/settings", headers=headers, json={"app_base_url": value})
    assert r.status_code == 422, r.text
    assert "http://" in r.text


@pytest.mark.parametrize(
    "value",
    ["", "https://ddi.example.com", "http://192.0.2.10:8080", "https://[2001:db8::1]"],
)
async def test_save_takes_a_full_address_or_nothing(
    client: AsyncClient, db_session: AsyncSession, value: str
) -> None:
    assert value == "" or is_absolute_web_url(value)
    headers = await _superadmin(db_session)
    r = await client.put("/api/v1/settings", headers=headers, json={"app_base_url": value})
    assert r.status_code == 200, r.text
    assert r.json()["app_base_url"] == value


async def test_metadata_names_the_setting_for_a_value_stored_earlier(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    db_session.add(PlatformSettings(id=1, app_base_url="ddi.example.com"))
    provider = AuthProvider(name="saml-6587", type="saml", config={})
    db_session.add(provider)
    await db_session.commit()

    r = await client.get(f"/api/v1/auth/{provider.id}/metadata")

    assert r.status_code == 400, r.text
    assert "External URL" in r.json()["detail"]
