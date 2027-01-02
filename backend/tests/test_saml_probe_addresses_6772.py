"""#6772 — SAML "Test connection" names the addresses sign-in uses, or none."""

from __future__ import annotations

import re
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.auth_provider import AuthProvider
from app.models.settings import PlatformSettings
from tests.test_saml_acs import IDP_CERT

pytestmark = pytest.mark.asyncio

_HOST = "ddi.example.com"
_CONFIG = {
    "idp_entity_id": "https://idp.example.com/",
    "idp_sso_url": "https://idp.example.com/sso",
    "idp_x509_cert": IDP_CERT,
}


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}", "Host": _HOST}


async def _provider(db: AsyncSession) -> AuthProvider:
    p = AuthProvider(name=f"saml-{uuid.uuid4().hex[:8]}", type="saml", config=_CONFIG)
    db.add(p)
    await db.commit()
    return p


async def _external_url(db: AsyncSession, value: str) -> None:
    row = await db.get(PlatformSettings, 1)
    if row is None:
        row = PlatformSettings(id=1)
        db.add(row)
    row.app_base_url = value
    await db.commit()


@pytest.mark.parametrize(
    ("external_url", "base"),
    [("", f"http://{_HOST}"), ("https://ipam.example.org/", "https://ipam.example.org")],
    ids=["from-the-request", "external-url"],
)
async def test_the_test_names_what_metadata_names(
    client: AsyncClient, db_session: AsyncSession, external_url: str, base: str
) -> None:
    headers = await _admin(db_session)
    await _external_url(db_session, external_url)
    provider = await _provider(db_session)

    tested = await client.post(
        f"/api/v1/auth-providers/{provider.id}/test", json={}, headers=headers
    )
    assert tested.status_code == 200, tested.text
    details = tested.json()["details"]
    assert details["sp_acs_url"] == f"{base}/api/v1/auth/{provider.id}/callback"
    assert details["sp_entity_id"] == f"{base}/saml/{provider.id}"

    metadata = await client.get(f"/api/v1/auth/{provider.id}/metadata", headers=headers)
    assert metadata.status_code == 200, metadata.text
    assert re.findall(r'Location="([^"]+)"', metadata.text) == [details["sp_acs_url"]]
    assert re.findall(r'entityID="([^"]+)"', metadata.text) == [details["sp_entity_id"]]


async def test_a_forwarded_host_is_not_believed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    await _external_url(db_session, "")
    provider = await _provider(db_session)
    tested = await client.post(
        f"/api/v1/auth-providers/{provider.id}/test",
        json={},
        headers={**headers, "X-Forwarded-Host": "other.example.net"},
    )
    assert tested.json()["details"]["sp_acs_url"].startswith(f"http://{_HOST}/")


@pytest.mark.parametrize("entity_id", ["", "https://ddi.example.com/saml"])
async def test_an_unsaved_provider_is_given_no_address_of_its_own(
    client: AsyncClient, db_session: AsyncSession, entity_id: str
) -> None:
    headers = await _admin(db_session)
    await db_session.commit()
    tested = await client.post(
        "/api/v1/auth-providers/test",
        json={"type": "saml", "config": {**_CONFIG, "sp_entity_id": entity_id}},
        headers=headers,
    )
    body = tested.json()
    assert body["ok"], body
    assert "None" not in str(body["details"])
    assert "sp_acs_url" not in body["details"]
    assert body["details"].get("sp_entity_id", "") == entity_id
