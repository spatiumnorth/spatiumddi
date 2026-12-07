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
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPServer
from app.models.feature_module import FeatureModule
from app.models.ipam import IPSpace
from app.models.network import NetworkDevice
from app.models.unifi import UnifiController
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


async def test_unifi_blank_switch_is_refused_and_keeps_the_credential(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A switch drops the old kind's credential, so one that brings none of
    the new kind's is refused rather than leaving no credential at all."""
    h = await _admin(db_session)
    cid = await _unifi(client, db_session, h)
    url = f"/api/v1/unifi/controllers/{cid}"
    r = await client.put(url, headers=h, json={"auth_kind": "api_key", "api_key": "k1"})
    assert r.status_code == 200, r.text
    # Back to username + password with both blank: refused, key kept.
    r = await client.put(url, headers=h, json={"auth_kind": "user_password"})
    assert r.status_code == 422, r.text
    assert "username and password" in r.text
    r = await client.get(url, headers=h)
    assert r.json()["auth_kind"] == "api_key"
    assert r.json()["api_key_present"] is True
    # Half the pair is refused too.
    r = await client.put(url, headers=h, json={"auth_kind": "user_password", "username": "svc"})
    assert r.status_code == 422, r.text
    assert "password required" in r.text
    # And a switch to API key with no key, from username + password.
    r = await client.put(
        url,
        headers=h,
        json={"auth_kind": "user_password", "username": "svc", "password": "pw"},
    )
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=h, json={"auth_kind": "api_key"})
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == "api_key required to switch to api_key auth"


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


# ── Validator additions ──────────────────────────────────────────────


async def _audit_rows(db: AsyncSession, resource_id: str) -> list[AuditLog]:
    res = await db.execute(
        select(AuditLog)
        .where(AuditLog.resource_id == resource_id, AuditLog.action.in_(["update", "arm_target"]))
        .order_by(AuditLog.seq)
    )
    return list(res.scalars().all())


async def test_audit_refused_switch_keeps_the_header(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Clearing happens only on a save: a refused switch leaves the row as it was."""
    h = await _admin(db_session)
    t = await _audit_target(client, h)
    r = await client.put(
        f"{AUDIT}/{t['id']}", headers=h, json={"webhook_flavor": "slack", "url": "  "}
    )
    assert r.status_code == 422, r.text
    listed = (await client.get(AUDIT, headers=h)).json()
    row = next(x for x in listed if x["id"] == t["id"])
    assert row["webhook_flavor"] == "generic" and row["auth_header_set"] is True


async def test_audit_flavor_switch_clear_is_audited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    t = await _audit_target(client, h)
    r = await client.put(f"{AUDIT}/{t['id']}", headers=h, json={"webhook_flavor": "discord"})
    assert r.status_code == 200, r.text
    rows = await _audit_rows(db_session, t["id"])
    assert rows[-1].old_value["auth_header_set"] is True
    assert rows[-1].new_value["auth_header_set"] is False


async def _syslog_with_stream(client: AsyncClient, h: dict[str, str]) -> dict[str, Any]:
    r = await client.post(
        AUDIT,
        headers=h,
        json={
            "name": f"l-{uuid.uuid4().hex[:6]}",
            "enabled": False,
            "kind": "syslog",
            "host": "192.0.2.30",
            "stream_dns_query_log": True,
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["stream_dns_query_log"] is True
    return r.json()


async def test_audit_kind_switch_turns_log_stream_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#5136 (comment): the webhook form has no stream control, so the switch
    itself turns the stream off instead of being refused for it."""
    h = await _admin(db_session)
    t = await _syslog_with_stream(client, h)
    r = await client.put(
        f"{AUDIT}/{t['id']}",
        headers=h,
        json={"kind": "webhook", "url": "https://hooks.example.test/x"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "webhook"
    assert r.json()["stream_dns_query_log"] is False
    rows = await _audit_rows(db_session, t["id"])
    assert rows[-1].new_value["stream_dns_query_log"] is False


async def test_audit_format_switch_turns_log_stream_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    t = await _syslog_with_stream(client, h)
    r = await client.put(f"{AUDIT}/{t['id']}", headers=h, json={"format": "rfc5424_cef"})
    assert r.status_code == 200, r.text
    assert r.json()["format"] == "rfc5424_cef"
    assert r.json()["stream_dns_query_log"] is False


async def test_audit_switch_that_asks_for_a_stream_is_still_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    t = await _syslog_with_stream(client, h)
    r = await client.put(
        f"{AUDIT}/{t['id']}",
        headers=h,
        json={"format": "rfc5424_leef", "stream_dns_query_log": True},
    )
    assert r.status_code == 422, r.text
    listed = (await client.get(AUDIT, headers=h)).json()
    row = next(x for x in listed if x["id"] == t["id"])
    assert row["format"] == "rfc5424_json" and row["stream_dns_query_log"] is True


async def test_unifi_refused_switch_keeps_credentials_and_clear_is_audited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    cid = await _unifi(client, db_session, h)
    url = f"/api/v1/unifi/controllers/{cid}"
    # A cloud controller on API key auth with no key: refused, nothing dropped.
    r = await client.put(
        url,
        headers=h,
        json={"auth_kind": "api_key", "mode": "cloud", "cloud_host_id": "h1", "host": None},
    )
    assert r.status_code == 422, r.text
    j = (await client.get(url, headers=h)).json()
    assert j["auth_kind"] == "user_password" and j["password_present"] is True
    r = await client.put(url, headers=h, json={"auth_kind": "api_key", "api_key": "k1"})
    assert r.status_code == 200, r.text
    rows = await _audit_rows(db_session, cid)
    assert "credentials_cleared" in (rows[-1].changed_fields or [])
    assert sorted(rows[-1].new_value["credentials_cleared"]) == ["password", "username"]


async def test_wol_explicit_null_kind_keeps_the_password(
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
        json={"kind": None, "name": "renamed"},
    )
    assert r.status_code == 200, r.text
    row = await db_session.get(WolCalendar, uuid.UUID(cid))
    await db_session.refresh(row)
    assert row is not None and row.kind == "caldav" and row.password_encrypted is not None


async def test_network_device_switch_clear_is_audited(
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
            "hostname": "192.0.2.11",
            "ip_address": "192.0.2.11",
            "device_type": "switch",
            "snmp_version": "v2c",
            "community": "c-secret",
            "ip_space_id": str(space.id),
        },
    )
    assert r.status_code == 201, r.text
    dev_id = r.json()["id"]
    r = await client.patch(
        f"/api/v1/network-devices/{dev_id}",
        headers=h,
        json={"snmp_version": "v3", "v3_security_name": "u", "v3_security_level": "noAuthNoPriv"},
    )
    assert r.status_code == 200, r.text
    rows = await _audit_rows(db_session, dev_id)
    assert "community_cleared" in (rows[-1].changed_fields or [])


async def test_docker_switch_to_unix_drops_the_client_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Same shape as #5136 / #5137: the Unix-socket form draws no client key."""
    h = await _admin(db_session)
    db_session.add(FeatureModule(id="integrations.docker", enabled=True))
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    await db_session.commit()
    r = await client.post(
        "/api/v1/docker/hosts",
        headers=h,
        json={
            "name": f"d-{uuid.uuid4().hex[:6]}",
            "connection_type": "tcp",
            "endpoint": "192.0.2.40:2376",
            "client_cert_pem": "CERT",
            "client_key_pem": "KEY",
            "ipam_space_id": str(space.id),
        },
    )
    assert r.status_code == 201, r.text
    hid = r.json()["id"]
    assert r.json()["client_key_present"] is True
    r = await client.put(
        f"/api/v1/docker/hosts/{hid}",
        headers=h,
        json={"connection_type": "unix", "endpoint": "/var/run/docker.sock"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["client_key_present"] is False
    rows = await _audit_rows(db_session, hid)
    assert "client_key_pem_cleared" in (rows[-1].changed_fields or [])


async def test_docker_tcp_move_still_asks_for_the_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    db_session.add(FeatureModule(id="integrations.docker", enabled=True))
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    await db_session.commit()
    r = await client.post(
        "/api/v1/docker/hosts",
        headers=h,
        json={
            "name": f"d-{uuid.uuid4().hex[:6]}",
            "connection_type": "tcp",
            "endpoint": "192.0.2.41:2376",
            "client_key_pem": "KEY",
            "ipam_space_id": str(space.id),
        },
    )
    assert r.status_code == 201, r.text
    r = await client.put(
        f"/api/v1/docker/hosts/{r.json()['id']}",
        headers=h,
        json={"endpoint": "192.0.2.42:2376"},
    )
    assert r.status_code == 422, r.text
    assert "client_key_pem" in r.json()["detail"]


async def test_dhcp_driver_switch_drops_credentials_and_allows_move(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A Windows DHCP server switched to Kea and moved is not asked for the
    WinRM login the Kea form does not draw."""
    h = await _admin(db_session)
    s = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="192.0.2.50",
        port=0,
        credentials_encrypted=encrypt_dict({"username": "u", "password": "p"}),
    )
    db_session.add(s)
    await db_session.flush()
    await db_session.commit()
    sid = str(s.id)
    r = await client.put(
        f"/api/v1/dhcp/servers/{sid}",
        headers=h,
        json={"driver": "kea", "host": "192.0.2.51", "port": 67},
    )
    assert r.status_code == 200, r.text
    assert r.json()["has_credentials"] is False
    res = await db_session.execute(
        select(AuditLog).where(AuditLog.resource_id == sid, AuditLog.action == "update")
    )
    row = res.scalars().one()
    assert row.new_value["credentials_cleared_on_driver_switch"] is True


async def test_dhcp_same_driver_move_still_asks_for_credentials(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    s = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="192.0.2.52",
        port=0,
        credentials_encrypted=encrypt_dict({"username": "u", "password": "p"}),
    )
    db_session.add(s)
    await db_session.flush()
    await db_session.commit()
    r = await client.put(f"/api/v1/dhcp/servers/{s.id}", headers=h, json={"host": "192.0.2.53"})
    assert r.status_code == 422, r.text


async def test_block_sync_unifi_auth_switch_drops_other_credentials(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    db_session.add(FeatureModule(id="security.block_sync", enabled=True))
    await db_session.commit()
    cid = await _unifi(client, db_session, h)
    url = f"/api/v1/block-sync/targets/unifi/{cid}"
    r = await client.put(
        url,
        headers=h,
        json={
            "block_sync_auth_kind": "user_password",
            "block_sync_username": "w",
            "block_sync_password": "wp",
        },
    )
    assert r.status_code == 200, r.text
    r = await client.put(
        url, headers=h, json={"block_sync_auth_kind": "api_key", "block_sync_api_key": "wk"}
    )
    assert r.status_code == 200, r.text
    c = await db_session.get(UnifiController, uuid.UUID(cid))
    await db_session.refresh(c)
    assert c is not None and c.block_sync_api_key_encrypted
    assert c.block_sync_username_encrypted == b"" and c.block_sync_password_encrypted == b""
    rows = await _audit_rows(db_session, cid)
    assert "block_sync_username_cleared" in (rows[-1].changed_fields or [])
