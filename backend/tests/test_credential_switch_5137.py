"""A kind / flavor / auth / version switch drops the other variant's credential.

The dialogs draw a credential only under the variant that uses it, so one left
stored by a switch could be neither seen nor removed (#5137), and the
destination-move check asked for it anyway (#5136).
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.feature_module import FeatureModule
from app.models.ipam import IPSpace
from app.models.network import NetworkDevice
from app.models.wol_schedule import WolCalendar

pytestmark = pytest.mark.asyncio

AUDIT = "/api/v1/settings/audit-forward-targets"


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
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _audit_target(client: AsyncClient, h: dict[str, str], **extra: Any) -> dict[str, Any]:
    body = {
        "name": f"t-{uuid.uuid4().hex[:6]}",
        "enabled": False,
        "kind": "webhook",
        "webhook_flavor": "generic",
        "url": "https://hooks.example.test/a",
        "auth_header": "Bearer old",
        **extra,
    }
    r = await client.post(AUDIT, headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()


async def test_audit_webhook_flavor_switch_with_new_url_is_not_asked_for_header(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    t = await _audit_target(client, h)
    assert t["auth_header_set"] is True
    r = await client.put(
        f"{AUDIT}/{t['id']}",
        headers=h,
        json={"webhook_flavor": "slack", "url": "https://hooks.slack.test/x"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["auth_header_set"] is False
    assert r.json()["url_set"] is True


async def test_audit_webhook_to_generic_move_still_asks_for_header(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    t = await _audit_target(client, h)
    r = await client.put(f"{AUDIT}/{t['id']}", headers=h, json={"url": "https://other.test/a"})
    assert r.status_code == 422, r.text
    assert "auth_header" in r.json()["detail"]


async def test_audit_smtp_to_webhook_drops_smtp_password(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    r = await client.post(
        AUDIT,
        headers=h,
        json={
            "name": f"s-{uuid.uuid4().hex[:6]}",
            "enabled": False,
            "kind": "smtp",
            "smtp_host": "mail.example.test",
            "smtp_from_address": "a@example.test",
            "smtp_to_addresses": ["b@example.test"],
            "smtp_username": "u",
            "smtp_password": "pw",
        },
    )
    assert r.status_code == 201, r.text
    t = r.json()
    assert t["smtp_password_set"] is True
    r = await client.put(
        f"{AUDIT}/{t['id']}",
        headers=h,
        json={"kind": "webhook", "url": "https://hooks.example.test/a"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["smtp_password_set"] is False
    assert r.json()["url_set"] is True
    # and back: the webhook's URL and header go the same way
    r = await client.put(
        f"{AUDIT}/{t['id']}",
        headers=h,
        json={
            "kind": "smtp",
            "smtp_password": "pw2",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["url_set"] is False
    assert r.json()["auth_header_set"] is False
    assert r.json()["smtp_password_set"] is True


async def _unifi(client: AsyncClient, db: AsyncSession, h: dict[str, str]) -> str:
    db.add(FeatureModule(id="integrations.unifi", enabled=True))
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    await db.commit()
    r = await client.post(
        "/api/v1/unifi/controllers",
        headers=h,
        json={
            "name": f"u-{uuid.uuid4().hex[:6]}",
            "mode": "local",
            "host": "198.51.100.5",
            "auth_kind": "user_password",
            "username": "svc",
            "password": "pw",
            "ipam_space_id": str(space.id),
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def test_unifi_auth_kind_switch_drops_other_credentials_and_allows_move(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    cid = await _unifi(client, db_session, h)
    url = f"/api/v1/unifi/controllers/{cid}"
    r = await client.put(url, headers=h, json={"auth_kind": "api_key", "api_key": "k1"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["api_key_present"] is True
    assert j["username_present"] is False and j["password_present"] is False
    # Move with only the API key typed: no refusal for the password.
    r = await client.put(url, headers=h, json={"host": "203.0.113.9", "api_key": "k2"})
    assert r.status_code == 200, r.text
    # Back to username + password drops the key.
    r = await client.put(
        url,
        headers=h,
        json={"auth_kind": "user_password", "username": "svc", "password": "pw"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["api_key_present"] is False
    assert r.json()["password_present"] is True


async def test_wol_calendar_kind_switch_drops_password_and_allows_move(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    r = await client.post(
        "/api/v1/wake-scheduler/calendars",
        headers=h,
        json={
            "name": f"cal-{uuid.uuid4().hex[:6]}",
            "kind": "caldav",
            "url": "https://dav.example/cal/",
            "username": "svc",
            "password": "stored-pw",
            "refresh_interval_minutes": 360,
        },
    )
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    r = await client.patch(
        f"/api/v1/wake-scheduler/calendars/{cid}",
        headers=h,
        json={"kind": "ical_url", "url": "https://feeds.example/c.ics"},
    )
    assert r.status_code == 200, r.text
    row = await db_session.get(WolCalendar, uuid.UUID(cid))
    await db_session.refresh(row)
    assert row is not None and row.password_encrypted is None


async def test_network_device_snmp_version_switch_drops_community(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    await db_session.commit()
    r = await client.post(
        "/api/v1/network-devices",
        headers=h,
        json={
            "name": f"sw-{uuid.uuid4().hex[:6]}",
            "hostname": "192.0.2.10",
            "ip_address": "192.0.2.10",
            "device_type": "switch",
            "snmp_version": "v2c",
            "community": "public-secret",
            "ip_space_id": str(space.id),
        },
    )
    assert r.status_code == 201, r.text
    dev_id = r.json()["id"]
    r = await client.patch(
        f"/api/v1/network-devices/{dev_id}",
        headers=h,
        json={
            "snmp_version": "v3",
            "v3_security_name": "u",
            "v3_security_level": "authNoPriv",
            "v3_auth_protocol": "SHA",
            "v3_auth_key": "authkey-12345",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["has_community"] is False
    # Moving the address now asks for the v3 key only, not a community.
    r = await client.patch(
        f"/api/v1/network-devices/{dev_id}",
        headers=h,
        json={"ip_address": "192.0.2.99", "v3_auth_key": "authkey-12345"},
    )
    assert r.status_code == 200, r.text
    dev = await db_session.get(NetworkDevice, uuid.UUID(dev_id))
    await db_session.refresh(dev)
    assert dev is not None and dev.community_encrypted is None
