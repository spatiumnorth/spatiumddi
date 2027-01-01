"""A stored credential is only kept when its destination is unchanged.

Covers the cases the first destination rule missed: a blank credential field
that the handler reads as "keep the stored one", a destination held inside a
credential blob, block-sync write credentials that ride on the same host, and
a connection test that names a stored row but a different host.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_dict, decrypt_str, encrypt_dict, encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup, DNSServerOptions
from app.models.feature_module import FeatureModule
from app.models.ipam import IPSpace
from app.services import feature_modules

pytestmark = pytest.mark.asyncio

NEW_HOST = "203.0.113.77"

# module, base path, create body (minus ipam_space_id), secret field, moved
# destination field + value, id field a test request uses, test path, and the
# row attribute holding the encrypted secret.
CASES: dict[str, dict[str, Any]] = {
    "fortinet": dict(
        module="integrations.fortinet",
        path="/api/v1/fortinet/firewalls",
        body={"host": "198.51.100.5", "api_token": "tok-old"},
        secret="api_token",
        move=("host", NEW_HOST),
        test_path="/api/v1/fortinet/firewalls/test",
        test_id="firewall_id",
    ),
    "proxmox": dict(
        module="integrations.proxmox",
        path="/api/v1/proxmox/nodes",
        body={"host": "198.51.100.5", "token_id": "u@pam!t", "token_secret": "sec-old"},
        secret="token_secret",
        move=("host", NEW_HOST),
        test_path="/api/v1/proxmox/nodes/test",
        test_id="node_id",
    ),
    "vsphere": dict(
        module="integrations.vsphere",
        path="/api/v1/vsphere/targets",
        body={"host": "198.51.100.5", "username": "svc@vsphere.local", "password": "pw-old"},
        secret="password",
        move=("host", NEW_HOST),
        test_path="/api/v1/vsphere/targets/test",
        test_id="target_id",
    ),
    "kubernetes": dict(
        module="integrations.kubernetes",
        path="/api/v1/kubernetes/clusters",
        body={"api_server_url": "https://198.51.100.5:6443", "token": "tok-old"},
        secret="token",
        move=("api_server_url", "https://203.0.113.77:6443"),
        test_path="/api/v1/kubernetes/clusters/test",
        test_id="cluster_id",
    ),
    "docker": dict(
        module="integrations.docker",
        path="/api/v1/docker/hosts",
        body={
            "connection_type": "tcp",
            "endpoint": "tcp://198.51.100.5:2376",
            "client_cert_pem": "cert",
            "client_key_pem": "key-old",
        },
        secret="client_key_pem",
        move=("endpoint", "tcp://203.0.113.77:2376"),
        test_path="/api/v1/docker/hosts/test",
        test_id="host_id",
    ),
    "netbird": dict(
        module="integrations.netbird",
        path="/api/v1/netbird/instances",
        body={"api_url": "https://nb.example.test", "api_key": "key-old"},
        secret="api_key",
        move=("api_url", "https://nb2.example.test"),
        test_path="/api/v1/netbird/instances/test",
        test_id="instance_id",
    ),
    "opnsense": dict(
        module="integrations.opnsense",
        path="/api/v1/opnsense/routers",
        body={"host": "198.51.100.5", "api_key": "k", "api_secret": "sec-old"},
        secret="api_secret",
        move=("host", NEW_HOST),
        test_path="/api/v1/opnsense/routers/test",
        test_id="router_id",
    ),
    "panos": dict(
        module="integrations.paloalto",
        path="/api/v1/paloalto/firewalls",
        body={"host": "198.51.100.5", "api_key": "key-old"},
        secret="api_key",
        move=("host", NEW_HOST),
        test_path="/api/v1/paloalto/firewalls/test",
        test_id="firewall_id",
    ),
    "meraki": dict(
        module="integrations.meraki",
        path="/api/v1/meraki/orgs",
        body={"org_id": "123", "api_key": "key-old"},
        secret="api_key",
        move=("base_url", "https://n1.example.test/api/v1"),
        test_path="/api/v1/meraki/orgs/test",
        test_id="org_id_pk",
    ),
    "unifi": dict(
        module="integrations.unifi",
        path="/api/v1/unifi/controllers",
        body={"mode": "local", "host": "198.51.100.5", "api_key": "key-old"},
        secret="api_key",
        move=("host", NEW_HOST),
        test_path="/api/v1/unifi/controllers/test",
        test_id="controller_id",
    ),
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
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _create(
    client: AsyncClient, db: AsyncSession, name: str
) -> tuple[dict[str, str], str, dict[str, Any]]:
    case = CASES[name]
    db.add(FeatureModule(id=case["module"], enabled=True))
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    h = await _admin(db)
    await db.commit()
    feature_modules.invalidate_cache()
    r = await client.post(
        case["path"],
        headers=h,
        json={"name": f"t-{uuid.uuid4().hex[:6]}", "ipam_space_id": str(space.id), **case["body"]},
    )
    assert r.status_code == 201, r.text
    return h, r.json()["id"], case


async def _read(client: AsyncClient, h: dict[str, str], path: str, rid: str) -> dict[str, Any]:
    rows = (await client.get(path, headers=h)).json()
    return next(r for r in rows if r["id"] == rid)


@pytest.mark.parametrize("name", sorted(CASES))
async def test_blank_credential_does_not_carry_the_stored_one_to_a_new_destination(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    h, rid, case = await _create(client, db_session, name)
    field, value = case["move"]
    url = f"{case['path']}/{rid}"
    before = await _read(client, h, case["path"], rid)
    # A blank credential keeps the stored one, so it is not a re-entry.
    for body in (
        {field: value, case["secret"]: ""},
        {field: value},
    ):
        r = await client.put(url, headers=h, json=body)
        assert r.status_code == 422, (body, r.text)
        assert case["secret"] in r.json()["detail"]
    assert (await _read(client, h, case["path"], rid))[field] == before[field]
    # The destination unchanged: a blank credential still means "keep".
    r = await client.put(url, headers=h, json={field: before[field], case["secret"]: ""})
    assert r.status_code == 200, r.text
    # The credential sent again with the new destination goes through.
    r = await client.put(url, headers=h, json={field: value, case["secret"]: "fresh"})
    assert r.status_code == 200, r.text
    assert r.json()[field] == value


@pytest.mark.parametrize("name", sorted(CASES))
async def test_connection_test_of_a_stored_row_needs_its_own_credential_for_a_new_host(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    h, rid, case = await _create(client, db_session, name)
    field, value = case["move"]
    for extra in ({}, {case["secret"]: ""}):
        r = await client.post(
            case["test_path"], headers=h, json={case["test_id"]: rid, field: value, **extra}
        )
        assert r.status_code == 422, (extra, r.text)
        assert "re-enter" in r.json()["detail"] and case["secret"] in r.json()["detail"]


# ── block-sync write credentials follow the host ────────────────────────


def _model(name: str) -> Any:
    from app.models.meraki import MerakiOrg
    from app.models.opnsense import OPNsenseRouter
    from app.models.panos import PANOSFirewall
    from app.models.unifi import UnifiController

    return {
        "opnsense": OPNsenseRouter,
        "panos": PANOSFirewall,
        "meraki": MerakiOrg,
        "unifi": UnifiController,
    }[name]


WRITE = {
    "opnsense": {"block_sync_api_key": "wk", "block_sync_api_secret_encrypted": encrypt_str("ws")},
    "panos": {"block_sync_api_key_encrypted": encrypt_str("wk")},
    "meraki": {"block_sync_api_key_encrypted": encrypt_str("wk")},
    "unifi": {"block_sync_api_key_encrypted": encrypt_str("wk")},
}


@pytest.mark.parametrize("name", sorted(WRITE))
@pytest.mark.parametrize("armed", [False, True])
async def test_block_sync_write_credentials_do_not_follow_a_moved_host(
    client: AsyncClient, db_session: AsyncSession, name: str, armed: bool
) -> None:
    h, rid, case = await _create(client, db_session, name)
    row = await db_session.get(_model(name), uuid.UUID(rid))
    assert row is not None
    for col, val in WRITE[name].items():
        setattr(row, col, val)
    row.block_sync_enabled = armed
    await db_session.commit()
    field, value = case["move"]
    r = await client.put(
        f"{case['path']}/{rid}", headers=h, json={field: value, case["secret"]: "fresh"}
    )
    await db_session.refresh(row)
    if armed:
        assert r.status_code == 422 and "armed" in r.json()["detail"], r.text
        assert all(getattr(row, c) == v for c, v in WRITE[name].items())
        return
    assert r.status_code == 200, r.text
    for col, val in WRITE[name].items():
        assert not getattr(row, col), col
    # A host edit that does not move it leaves them alone.
    for col, val in WRITE[name].items():
        setattr(row, col, val)
    await db_session.commit()
    r = await client.put(f"{case['path']}/{rid}", headers=h, json={"description": "x"})
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert all(getattr(row, c) == v for c, v in WRITE[name].items())


# ── InfluxDB: a blank never clears, so it is not a re-entry ─────────────


async def test_influxdb_blank_secret_does_not_satisfy_a_url_change(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/settings/influxdb-targets",
        headers=h,
        json={
            "name": f"i-{uuid.uuid4().hex[:6]}",
            "version": "v2",
            "url": "https://influx.example.test:8086",
            "org": "o",
            "bucket": "b",
            "token": "tok-old",
        },
    )
    assert r.status_code in (200, 201), r.text
    tid = r.json()["id"]
    url = f"/api/v1/settings/influxdb-targets/{tid}"
    for body in ({"token": ""}, {}):
        r = await client.put(
            url, headers=h, json={"url": "https://influx2.example.test:8086", **body}
        )
        assert r.status_code == 422, (body, r.text)
    # The clear flag is the explicit way to drop it; that satisfies the rule.
    r = await client.put(
        url,
        headers=h,
        json={"url": "https://influx2.example.test:8086", "clear_token": True},
    )
    assert r.status_code in (200, 422), r.text
    assert "re-enter" not in r.text


# ── Technitium: the API URL lives in the credential blob ────────────────


async def _technitium(db: AsyncSession) -> tuple[dict[str, str], DNSServer]:
    h = await _admin(db)
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    db.add(DNSServerOptions(group_id=g.id))
    s = DNSServer(
        group_id=g.id,
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver="technitium_api",
        host="10.0.0.53",
        port=53,
        credentials_encrypted=encrypt_dict(
            {"api_url": "https://dns.example.test:53443", "api_token": "tok-old"}
        ),
    )
    db.add(s)
    await db.commit()
    return h, s


async def test_technitium_api_url_change_needs_the_token_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, s = await _technitium(db_session)
    url = f"/api/v1/dns/groups/{s.group_id}/servers/{s.id}"
    for creds in (
        {"api_url": "https://dns2.example.test:53443"},
        {"api_url": "https://dns2.example.test:53443", "api_token": ""},
    ):
        r = await client.put(url, headers=h, json={"cloud_credentials": creds})
        assert r.status_code == 422, (creds, r.text)
        assert "api_token" in r.json()["detail"]
    await db_session.refresh(s)
    assert decrypt_dict(s.credentials_encrypted)["api_url"] == "https://dns.example.test:53443"
    # Same URL (case / trailing slash aside), other settings: token kept.
    r = await client.put(
        url,
        headers=h,
        json={
            "cloud_credentials": {"api_url": "https://DNS.example.test:53443/", "verify_tls": True}
        },
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(s)
    assert decrypt_dict(s.credentials_encrypted)["api_token"] == "tok-old"
    # New URL with the token sent again.
    r = await client.put(
        url,
        headers=h,
        json={
            "cloud_credentials": {"api_url": "https://dns2.example.test:53443", "api_token": "n"}
        },
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(s)
    assert decrypt_dict(s.credentials_encrypted)["api_token"] == "n"


async def test_guard_blank_keeps_rule() -> None:
    from types import SimpleNamespace

    from fastapi import HTTPException

    from app.core.stored_secret_guard import require_secret_with_destination_change as guard

    row = SimpleNamespace(host="a")
    kw = dict(destination=("host",), secrets={"tok": b"x"})
    guard(row, {"host": "b", "tok": ""}, **kw)  # "" clears here
    with pytest.raises(HTTPException):
        guard(row, {"host": "b", "tok": ""}, blank_keeps=("tok",), **kw)
    guard(row, {"host": "b", "tok": "new"}, blank_keeps=("tok",), **kw)
    assert decrypt_str(encrypt_str("x")) == "x"


# ── a weaker TLS check needs the credential again ───────────────────────

CA_ONE = "-----BEGIN CERTIFICATE-----\nMIIBone\n-----END CERTIFICATE-----"
CA_TWO = "-----BEGIN CERTIFICATE-----\nMIIBtwo\n-----END CERTIFICATE-----"

DDI_MIRROR = dict(
    module="migration.ddi_mirror",
    path="/api/v1/migration/ddi-mirror/targets",
    body={"base_url": "https://198.51.100.5", "username": "svc", "password": "pw-old"},
    secret="password",
    test_path="/api/v1/migration/ddi-mirror/targets/test",
    test_id="target_id",
    no_space=True,
)

# Which TLS settings each integration has.
TLS_CASES: dict[str, tuple[str, ...]] = {
    "ddi_mirror": ("verify_tls", "ca_bundle_pem"),
    "docker": ("ca_bundle_pem",),
    "fortinet": ("verify_tls", "ca_bundle_pem"),
    "kubernetes": ("ca_bundle_pem",),
    "netbird": ("verify_tls",),
    "opnsense": ("verify_tls", "ca_bundle_pem"),
    "panos": ("verify_tls", "ca_bundle_pem"),
    "proxmox": ("verify_tls", "ca_bundle_pem"),
    "unifi": ("verify_tls", "ca_bundle_pem"),
    "vsphere": ("verify_tls", "ca_bundle_pem"),
}

# The table behind each case, to notice an integration nobody listed.
TLS_TABLES = {
    "ddi_mirror_target": "ddi_mirror",
    "docker_host": "docker",
    "fortinet_firewall": "fortinet",
    "kubernetes_cluster": "kubernetes",
    "netbird_instance": "netbird",
    "opnsense_router": "opnsense",
    "panos_firewall": "panos",
    "proxmox_node": "proxmox",
    "unifi_controller": "unifi",
    "vsphere_target": "vsphere",
    # no connection test names a stored row; see the InfluxDB test below
    "influxdb_target": "influxdb",
    # syslog over TLS sends no stored credential
    "audit_forward_target": None,
}


def test_every_table_with_a_tls_setting_is_listed() -> None:
    from app.models import Base

    found = {
        t.name
        for t in Base.metadata.tables.values()
        if {"verify_tls", "ca_bundle_pem", "ca_cert_pem"} & set(t.columns.keys())
    }
    assert found == set(TLS_TABLES)


async def _create_tls(
    client: AsyncClient, db: AsyncSession, name: str
) -> tuple[dict[str, str], str, dict[str, Any]]:
    if name != "ddi_mirror":
        return await _create(client, db, name)
    case = DDI_MIRROR
    db.add(FeatureModule(id=case["module"], enabled=True))
    h = await _admin(db)
    await db.commit()
    feature_modules.invalidate_cache()
    r = await client.post(
        case["path"], headers=h, json={"name": f"t-{uuid.uuid4().hex[:6]}", **case["body"]}
    )
    assert r.status_code == 201, r.text
    return h, r.json()["id"], case


@pytest.mark.parametrize("name", sorted(TLS_CASES))
async def test_a_weaker_tls_check_needs_the_credential_again(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    h, rid, case = await _create_tls(client, db_session, name)
    url = f"{case['path']}/{rid}"
    secret = case["secret"]
    fields = TLS_CASES[name]

    async def put(body: dict[str, Any], expected: int) -> None:
        r = await client.put(url, headers=h, json=body)
        assert r.status_code == expected, (body, r.text)
        if expected == 422:
            assert secret in r.json()["detail"] and "re-enter" in r.json()["detail"]

    weaker: list[dict[str, Any]] = []
    if "verify_tls" in fields:
        weaker.append({"verify_tls": False})
    if "ca_bundle_pem" in fields:
        weaker.append({"ca_bundle_pem": CA_ONE})  # added
    for change in weaker:
        await put(change, 422)
        await put({**change, secret: ""}, 422)

    if "ca_bundle_pem" in fields:
        await put({"ca_bundle_pem": CA_ONE, secret: "fresh"}, 200)
        await put({"ca_bundle_pem": CA_ONE}, 200)  # the same bundle again
        await put({"ca_bundle_pem": CA_TWO}, 422)  # replaced
        await put({"ca_bundle_pem": ""}, 422)  # removed
    if "verify_tls" in fields:
        row = await _read(client, h, case["path"], rid)
        assert row["verify_tls"] is True
        await put({"verify_tls": False, secret: "fresh"}, 200)
        # Nothing is verified now, so the bundle no longer matters, and
        # turning verification back on asks for nothing.
        if "ca_bundle_pem" in fields:
            await put({"ca_bundle_pem": CA_TWO}, 200)
        await put({"verify_tls": True}, 200)


@pytest.mark.parametrize("name", sorted(TLS_CASES))
async def test_connection_test_with_a_weaker_tls_check_needs_the_credential(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    h, rid, case = await _create_tls(client, db_session, name)
    overrides: list[dict[str, Any]] = []
    if "verify_tls" in TLS_CASES[name]:
        overrides.append({"verify_tls": False})
    if "ca_bundle_pem" in TLS_CASES[name]:
        overrides.append({"ca_bundle_pem": CA_ONE})
    for override in overrides:
        body = {case["test_id"]: rid, **override}
        if name == "netbird":
            # its test reads verify_tls only beside an api_url
            body["api_url"] = case["body"]["api_url"]
        r = await client.post(case["test_path"], headers=h, json=body)
        assert r.status_code == 422, (override, r.text)
        assert "re-enter" in r.json()["detail"] and case["secret"] in r.json()["detail"]


async def test_influxdb_turning_verification_off_needs_the_token(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/settings/influxdb-targets",
        headers=h,
        json={
            "name": f"i-{uuid.uuid4().hex[:6]}",
            "version": "v2",
            "url": "https://influx.example.test:8086",
            "org": "o",
            "bucket": "b",
            "token": "tok-old",
        },
    )
    assert r.status_code in (200, 201), r.text
    url = f"/api/v1/settings/influxdb-targets/{r.json()['id']}"
    r = await client.put(url, headers=h, json={"verify_tls": False})
    assert r.status_code == 422, r.text
    assert "token" in r.json()["detail"]
    r = await client.put(url, headers=h, json={"verify_tls": False, "token": "fresh"})
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=h, json={"verify_tls": True})
    assert r.status_code == 200, r.text


# ── credential blobs: WinRM, FortiGate, Technitium ──────────────────────


async def _server(
    db: AsyncSession, kind: str, driver: str, creds: dict[str, Any]
) -> tuple[dict[str, str], Any]:
    from app.models.dhcp import DHCPServer, DHCPServerGroup

    h = await _admin(db)
    blob = encrypt_dict(creds)
    name = f"s-{uuid.uuid4().hex[:6]}"
    common = {"name": name, "driver": driver, "host": "198.51.100.5"}
    if kind == "dns":
        group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
        db.add(group)
        await db.flush()
        db.add(DNSServerOptions(group_id=group.id))
        server: Any = DNSServer(group_id=group.id, port=53, credentials_encrypted=blob, **common)
    else:
        dhcp_group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
        db.add(dhcp_group)
        await db.flush()
        server = DHCPServer(
            server_group_id=dhcp_group.id, port=443, credentials_encrypted=blob, **common
        )
    db.add(server)
    await db.commit()
    return h, server


def _server_url(kind: str, server: Any) -> str:
    if kind == "dns":
        return f"/api/v1/dns/groups/{server.group_id}/servers/{server.id}"
    return f"/api/v1/dhcp/servers/{server.id}"


WINRM = {"username": "svc", "password": "pw-old", "use_tls": True, "verify_tls": True}
BLOBS: dict[str, tuple[str, str, str, dict[str, Any], str, list[dict[str, Any]]]] = {
    # kind, driver, request key, stored blob, secret, weaker changes
    "dns_winrm": (
        "dns",
        "windows_dns",
        "windows_credentials",
        WINRM,
        "password",
        [{"verify_tls": False}, {"use_tls": False}],
    ),
    "dhcp_winrm": (
        "dhcp",
        "windows_dhcp",
        "windows_credentials",
        WINRM,
        "password",
        [{"verify_tls": False}, {"use_tls": False}],
    ),
    "dhcp_fortigate": (
        "dhcp",
        "fortigate",
        "cloud_credentials",
        {"api_token": "tok-old", "verify_tls": True},
        "api_token",
        [{"verify_tls": False}, {"ca_bundle_pem": CA_ONE}],
    ),
    "dns_technitium": (
        "dns",
        "technitium_api",
        "cloud_credentials",
        {"api_url": "https://dns.example.test:53443", "api_token": "tok-old"},
        "api_token",
        [{"verify_tls": False}],
    ),
}


@pytest.mark.parametrize("name", sorted(BLOBS))
async def test_a_weaker_tls_check_in_a_server_credential_needs_it_again(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    kind, driver, key, stored, secret, weaker = BLOBS[name]
    h, server = await _server(db_session, kind, driver, stored)
    url = _server_url(kind, server)
    for change in weaker:
        r = await client.put(url, headers=h, json={key: change})
        assert r.status_code == 422, (change, r.text)
        assert secret in r.json()["detail"]
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted) == stored
    login = {"username": "svc"} if secret == "password" else {}  # a WinRM login is both
    r = await client.put(url, headers=h, json={key: {**weaker[0], **login, secret: "fresh"}})
    assert r.status_code == 200, r.text


TESTS = {
    "dns_winrm": "/api/v1/dns/test-windows-credentials",
    "dhcp_winrm": "/api/v1/dhcp/servers/test-windows-credentials",
    "dhcp_fortigate": "/api/v1/dhcp/servers/test-fortigate-credentials",
}


@pytest.mark.parametrize("name", sorted(TESTS))
async def test_stored_server_credential_is_not_tested_elsewhere_or_more_weakly(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    kind, driver, _key, stored, secret, weaker = BLOBS[name]
    h, server = await _server(db_session, kind, driver, stored)
    sid = str(server.id)
    bodies: list[dict[str, Any]] = [{"server_id": sid, "host": NEW_HOST}]
    for change in weaker:
        # the FortiGate test request has no CA bundle field to override
        if "ca_bundle_pem" not in change:
            bodies.append({"server_id": sid, "host": server.host, "credentials": change})
    for body in bodies:
        r = await client.post(TESTS[name], headers=h, json=body)
        assert r.status_code == 422, (body, r.text)
        assert "re-enter" in r.json()["detail"] and secret in r.json()["detail"]


async def test_ldap_turning_verification_off_needs_the_bind_password(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await db_session.commit()
    config = {"host": "ldap.example.test", "use_ssl": True}
    r = await client.post(
        "/api/v1/auth-providers",
        headers=h,
        json={
            "name": f"l-{uuid.uuid4().hex[:6]}",
            "type": "ldap",
            "config": config,
            "secrets": {"bind_password": "pw-old"},
        },
    )
    assert r.status_code == 201, r.text
    url = f"/api/v1/auth-providers/{r.json()['id']}"
    for change in (
        {"tls_insecure": True},
        {"use_ssl": False},
        {"tls_ca_cert_file": "/etc/ssl/other.pem"},
    ):
        r = await client.put(url, headers=h, json={"config": {**config, **change}})
        assert r.status_code == 422, (change, r.text)
        assert "secrets" in r.json()["detail"]
    r = await client.put(url, headers=h, json={"config": config})
    assert r.status_code == 200, r.text
    r = await client.put(
        url,
        headers=h,
        json={"config": {**config, "tls_insecure": True}, "secrets": {"bind_password": "n"}},
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("armed", [False, True])
@pytest.mark.parametrize("name", ["opnsense", "panos", "unifi"])
async def test_block_sync_write_credentials_do_not_follow_a_weaker_tls_check(
    client: AsyncClient, db_session: AsyncSession, name: str, armed: bool
) -> None:
    h, rid, case = await _create(client, db_session, name)
    row = await db_session.get(_model(name), uuid.UUID(rid))
    assert row is not None
    for col, val in WRITE[name].items():
        setattr(row, col, val)
    row.block_sync_enabled = armed
    await db_session.commit()
    url = f"{case['path']}/{rid}"
    r = await client.put(url, headers=h, json={"verify_tls": True})  # nothing weaker
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert all(getattr(row, c) == v for c, v in WRITE[name].items())
    r = await client.put(url, headers=h, json={"verify_tls": False, case["secret"]: "fresh"})
    await db_session.refresh(row)
    if armed:
        assert r.status_code == 422 and "armed" in r.json()["detail"], r.text
        assert "verify_tls" in r.json()["detail"]
        assert row.verify_tls is True
        assert all(getattr(row, c) == v for c, v in WRITE[name].items())
        return
    assert r.status_code == 200, r.text
    for col in WRITE[name]:
        assert not getattr(row, col), col


async def test_a_null_verify_tls_keeps_the_technitium_check_on(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _kind, driver, key, stored, _secret, _weaker = BLOBS["dns_technitium"]
    h, server = await _server(db_session, "dns", driver, {**stored, "verify_tls": True})
    r = await client.put(_server_url("dns", server), headers=h, json={key: {"verify_tls": None}})
    assert r.status_code == 200, r.text
    assert r.json()["verify_tls"] is True
    await db_session.refresh(server)
    assert decrypt_dict(server.credentials_encrypted)["verify_tls"] is True


async def test_a_technitium_server_shows_its_stored_certificate_check(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _kind, driver, key, stored, _secret, _weaker = BLOBS["dns_technitium"]
    h, server = await _server(db_session, "dns", driver, {**stored, "verify_tls": False})
    url = _server_url("dns", server)
    # Already off: sending it off again weakens nothing.
    r = await client.put(url, headers=h, json={key: {"verify_tls": False}})
    assert r.status_code == 200, r.text
    assert r.json()["verify_tls"] is False
    assert "tok-old" not in r.text


async def test_renaming_a_dhcp_server_with_unreadable_credentials_still_works(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, server = await _server(db_session, "dhcp", "windows_dhcp", WINRM)
    server.credentials_encrypted = b"not a fernet token"
    await db_session.commit()
    r = await client.put(_server_url("dhcp", server), headers=h, json={"name": "renamed"})
    assert r.status_code == 200, r.text


async def test_a_non_text_ca_bundle_in_a_credential_is_refused_not_an_error(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _kind, driver, key, stored, secret, _weaker = BLOBS["dhcp_fortigate"]
    h, server = await _server(db_session, "dhcp", driver, stored)
    r = await client.put(_server_url("dhcp", server), headers=h, json={key: {"ca_bundle_pem": 5}})
    assert r.status_code == 422 and secret in r.json()["detail"], r.text


async def test_the_ldap_refusal_names_the_config_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await db_session.commit()
    config = {"host": "ldap.example.test", "use_ssl": True}
    r = await client.post(
        "/api/v1/auth-providers",
        headers=h,
        json={
            "name": f"l-{uuid.uuid4().hex[:6]}",
            "type": "ldap",
            "config": config,
            "secrets": {"bind_password": "pw-old"},
        },
    )
    assert r.status_code == 201, r.text
    url = f"/api/v1/auth-providers/{r.json()['id']}"
    for change, named in (
        ({"tls_insecure": True}, "tls_insecure"),
        ({"use_ssl": False}, "use_ssl"),
        ({"tls_ca_cert_file": "/etc/ssl/other.pem"}, "tls_ca_cert_file"),
    ):
        r = await client.put(url, headers=h, json={"config": {**config, **change}})
        assert r.status_code == 422, (change, r.text)
        assert r.json()["detail"].startswith(named), r.text
        assert "/etc/ssl/other.pem" not in r.text
    # Keys spelled out at their defaults, or an empty CA path, change nothing.
    r = await client.put(
        url,
        headers=h,
        json={
            "config": {**config, "tls_insecure": False, "start_tls": False, "tls_ca_cert_file": ""}
        },
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("name", sorted(TLS_CASES))
async def test_an_edit_that_weakens_nothing_never_asks(
    client: AsyncClient, db_session: AsyncSession, name: str
) -> None:
    h, rid, case = await _create_tls(client, db_session, name)
    url = f"{case['path']}/{rid}"
    stored = await _read(client, h, case["path"], rid)
    bodies: list[dict[str, Any]] = [
        {"name": f"renamed-{uuid.uuid4().hex[:6]}"},
        {"description": "x", case["secret"]: ""},
    ]
    if "verify_tls" in TLS_CASES[name]:
        bodies.append({"verify_tls": stored["verify_tls"], case["secret"]: ""})
    if "ca_bundle_pem" in TLS_CASES[name]:
        bodies.append({"ca_bundle_pem": ""})  # none stored
    for body in bodies:
        r = await client.put(url, headers=h, json=body)
        assert r.status_code == 200, (body, r.text)
