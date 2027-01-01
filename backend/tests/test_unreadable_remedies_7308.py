"""#7308 / #7302 / #7295 — every remedy named for a stored value that cannot be
read is carried out here, through the route it names, on a value under another
key."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from cryptography.fernet import Fernet
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.admin.feature_modules import BREAK_GLASS_PHRASE
from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.acme_client import ACMEClientAccount
from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    CLUSTER_JOIN_STATE_JOINING,
    DESIRED_CLUSTER_ROLE_MEMBER,
    Appliance,
    ApplianceCertificate,
    PairingCode,
)
from app.models.auth import APIToken, User
from app.models.backup import BackupTarget
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup, DNSTSIGKey
from app.models.firewall_feed import FirewallFeed
from app.models.settings import PlatformSettings
from app.services.appliance.ca import generate_session_token
from app.services.encrypted_health import _FIELDS, scan_encrypted
from app.services.mfa import (
    UNREADABLE_SECOND_FACTOR,
    encrypt_recovery_codes,
    encrypt_secret,
    generate_recovery_codes,
    generate_secret,
)
from app.services.reauth import ReauthOutcome, reverify_operator

_WRONG = Fernet(Fernet.generate_key())
PASSWORD = "password123"


def _bad(value: str = "x") -> bytes:
    return _WRONG.encrypt(value.encode())


async def _user(
    db: AsyncSession, *, superadmin: bool = True, local: bool = True, **kw: object
) -> tuple[User, dict[str, str]]:
    name = f"u-{uuid.uuid4().hex[:8]}"
    user = User(
        username=name,
        email=f"{name}@example.com",
        display_name=name,
        auth_source="local" if local else "oidc",
        hashed_password=hash_password(PASSWORD) if local else None,
        is_superadmin=superadmin,
        **kw,  # type: ignore[arg-type]
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _unreadable(db: AsyncSession) -> list[str]:
    db.expire_all()
    return [str(c["column"]) for c in (await scan_encrypted(db)).columns]


def _ok(resp, *codes: int) -> None:
    assert resp.status_code in (codes or (200,)), resp.text


# ── #7295: the step-up of an account without a password ──────────────


async def test_the_step_up_says_the_factor_cannot_be_read_and_counts_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _user_row, headers = await _user(
        db_session,
        local=False,
        totp_enabled=True,
        totp_secret_encrypted=_bad(generate_secret()),
    )
    # More tries than the wrong-answer budget holds.
    for _ in range(7):
        resp = await client.post(
            "/api/v1/api-tokens",
            json={"name": "t", "stepup_totp_code": "123456"},
            headers=headers,
        )
        _ok(resp, 409)
        assert resp.json()["detail"] == UNREADABLE_SECOND_FACTOR


async def test_break_glass_answers_the_same(client: AsyncClient, db_session: AsyncSession) -> None:
    _u, headers = await _user(
        db_session, local=False, totp_enabled=True, totp_secret_encrypted=_bad()
    )
    resp = await client.post(
        "/api/v1/admin/feature-modules/break-glass",
        json={
            "kind": "unlock",
            "confirm_phrase": BREAK_GLASS_PHRASE,
            "totp_code": "123456",
        },
        headers=headers,
    )
    _ok(resp, 409)
    assert resp.json()["detail"] == UNREADABLE_SECOND_FACTOR


async def test_a_readable_factor_still_refuses_a_wrong_code(db_session: AsyncSession) -> None:
    secret = generate_secret()
    user, _ = await _user(
        db_session, local=False, totp_enabled=True, totp_secret_encrypted=encrypt_secret(secret)
    )
    assert reverify_operator(user, totp_code=pyotp.TOTP(secret).now()) is ReauthOutcome.OK
    assert reverify_operator(user, totp_code="abcdef") is ReauthOutcome.BAD_CREDENTIAL


# ── #7302: what the second-factor message names ──────────────────────


def test_the_message_names_only_resets() -> None:
    assert "previous" not in UNREADABLE_SECOND_FACTOR
    assert "Resetting a second factor on the host" in UNREADABLE_SECOND_FACTOR


@pytest.mark.parametrize("scope", ["read", "ipam:write", "dns:write", "dhcp:write"])
async def test_no_scoped_token_resets_a_second_factor(
    client: AsyncClient, db_session: AsyncSession, scope: str
) -> None:
    admin, _ = await _user(db_session)
    target, _ = await _user(
        db_session, superadmin=False, totp_enabled=True, totp_secret_encrypted=_bad()
    )
    url = f"/api/v1/users/{target.id}/reset-mfa"
    for scopes, expected in (([scope], 403), ([], 204)):
        raw, prefix, digest = generate_api_token()
        db_session.add(
            APIToken(
                name=uuid.uuid4().hex,
                token_hash=digest,
                prefix=prefix,
                scope="user",
                user_id=admin.id,
                created_by_user_id=admin.id,
                scopes=scopes,
                is_active=True,
            )
        )
        await db_session.commit()
        resp = await client.post(
            url,
            json={"stepup_password": PASSWORD},
            headers={"Authorization": f"Bearer {raw}"},
        )
        _ok(resp, expected)


# ── #7308: the remedies ──────────────────────────────────────────────


async def test_recovery_codes_are_made_again_under_account(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    secret = generate_secret()
    _u, headers = await _user(
        db_session,
        totp_enabled=True,
        totp_secret_encrypted=encrypt_secret(secret),
        recovery_codes_encrypted=_bad(),
    )
    resp = await client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=headers,
    )
    _ok(resp)
    assert await _unreadable(db_session) == []


async def test_reset_second_factor_when_neither_can_be_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _admin, headers = await _user(db_session)
    target, own = await _user(
        db_session,
        superadmin=False,
        totp_enabled=True,
        totp_secret_encrypted=_bad(),
        recovery_codes_encrypted=encrypt_recovery_codes(generate_recovery_codes()),
    )
    refused = await client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": "123456"},
        headers=own,
    )
    _ok(refused, 409)
    resp = await client.post(
        f"/api/v1/users/{target.id}/reset-mfa",
        json={"stepup_password": PASSWORD},
        headers=headers,
    )
    _ok(resp, 204)
    assert await _unreadable(db_session) == []


async def test_rotate_repairs_the_group_transfer_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session)
    group = DNSServerGroup(name="g", tsig_key_name="spatium-g", tsig_key_secret_encrypted=_bad("s"))
    db_session.add(group)
    await db_session.commit()
    remedy = _FIELDS[("dns_server_group", "tsig_key_secret_encrypted")][1]
    assert "under Group TSIG key, use Rotate" in remedy

    url = f"/api/v1/dns/groups/{group.id}/group-tsig-key/rotate"
    _ok(await client.post(url, headers=headers))
    assert await _unreadable(db_session) == []


async def test_a_tsig_key_is_rotated(client: AsyncClient, db_session: AsyncSession) -> None:
    _u, headers = await _user(db_session)
    group = DNSServerGroup(name="g")
    db_session.add(group)
    await db_session.flush()
    key = DNSTSIGKey(group_id=group.id, name="k.", algorithm="hmac-sha256", secret_encrypted=_bad())
    db_session.add(key)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/tsig-keys/{key.id}/rotate"
    _ok(await client.post(url, headers=headers))
    assert await _unreadable(db_session) == []


_CREDS = {"username": "svc", "password": "pw"}


@pytest.mark.parametrize("kind", ["windows_dns", "windows_dhcp", "fortigate"])
async def test_server_credentials_are_cleared_then_entered(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    _u, headers = await _user(db_session)
    field = "windows_credentials"
    creds: dict[str, str] = _CREDS
    if kind == "windows_dns":
        group = DNSServerGroup(name="g")
        db_session.add(group)
        await db_session.flush()
        server: DNSServer | DHCPServer = DNSServer(
            group_id=group.id,
            name="s",
            driver="windows_dns",
            host="192.0.2.1",
            credentials_encrypted=_bad(),
        )
        table = "dns_server"
    else:
        driver = "windows_dhcp" if kind == "windows_dhcp" else "fortigate"
        if kind == "fortigate":
            field, creds = "cloud_credentials", {"api_token": "tok"}
        dgroup = DHCPServerGroup(name="g")
        db_session.add(dgroup)
        await db_session.flush()
        server = DHCPServer(
            server_group_id=dgroup.id,
            name="s",
            driver=driver,
            host="192.0.2.1",
            credentials_encrypted=_bad(),
        )
        table = "dhcp_server"
    db_session.add(server)
    await db_session.commit()
    url = (
        f"/api/v1/dns/groups/{group.id}/servers/{server.id}"
        if kind == "windows_dns"
        else f"/api/v1/dhcp/servers/{server.id}"
    )
    assert "choose Clear and Save" in _FIELDS[(table, "credentials_encrypted")][1]

    _ok(await client.put(url, json={field: {}}, headers=headers))
    _ok(await client.put(url, json={field: creds}, headers=headers))
    assert await _unreadable(db_session) == []


@pytest.mark.parametrize("both", [True, False])
async def test_the_older_audit_webhook_is_removed_as_named(
    client: AsyncClient, db_session: AsyncSession, both: bool
) -> None:
    _u, headers = await _user(db_session)
    row = await db_session.get(PlatformSettings, 1)
    if row is None:
        row = PlatformSettings(id=1)
        db_session.add(row)
    row.audit_forward_webhook_url_encrypted = _bad() if both else None
    row.audit_forward_webhook_auth_header_encrypted = _bad()
    await db_session.commit()
    column = "url" if both else "auth_header"
    remedy = _FIELDS[("platform_settings", f"audit_forward_webhook_{column}_encrypted")][1]
    body = json.loads(re.search(r"\{.*\}", remedy).group(0))  # type: ignore[union-attr]

    _ok(await client.put("/api/v1/settings", json=body, headers=headers))
    assert await _unreadable(db_session) == []


async def test_a_waiting_join_token_is_cleared_in_fleet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session)
    der = os.urandom(32)
    row = Appliance(
        id=uuid.uuid4(),
        hostname="joiner",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        desired_cluster_role=DESIRED_CLUSTER_ROLE_MEMBER,
        cluster_join_state=CLUSTER_JOIN_STATE_JOINING,
        cluster_join_state_at=datetime.now(UTC) - timedelta(minutes=11),
        desired_k3s_join_token_encrypted=_bad(),
    )
    db_session.add(row)
    await db_session.commit()
    # Demote, the remedy named before, is refused for a node not yet a member.
    demote = await client.post(
        "/api/v1/appliance/fleet/control-plane/demote",
        json={"appliance_ids": [str(row.id)]},
        headers=headers,
    )
    _ok(demote, 409)

    url = f"/api/v1/appliance/fleet/control-plane/{row.id}/clear-cluster-state"
    _ok(await client.post(url, headers=headers))
    assert await _unreadable(db_session) == []


async def test_an_old_certificate_stays_listed_until_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session)
    cert = ApplianceCertificate(
        name="old", source="uploaded", subject_cn="old", key_encrypted=_bad()
    )
    db_session.add(cert)
    await db_session.commit()
    assert "Then delete this one" in _FIELDS[("appliance_certificate", "key_encrypted")][1]
    _ok(await client.delete(f"/api/v1/appliance/tls/{cert.id}", headers=headers), 204)
    assert await _unreadable(db_session) == []


async def test_an_acme_account_is_deleted_and_set_up_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session)
    db_session.add(
        ACMEClientAccount(
            directory_url="https://acme.example.com/directory",
            account_key_encrypted=_bad(),
            eab_kid="kid",
            eab_hmac_encrypted=_bad(),
        )
    )
    await db_session.commit()
    url = "/api/v1/appliance/acme/account"
    body = {"directory_url": "https://acme.example.com/directory", "eab_kid": "kid"}

    # The binding key alone: entered again.
    _ok(await client.put(url, json={**body, "eab_hmac_b64": "aGVsbG8"}, headers=headers))
    assert await _unreadable(db_session) == ["acme_client_account.account_key_encrypted"]
    _ok(await client.delete(url, headers=headers), 204)
    _ok(await client.put(url, json=body, headers=headers))
    assert await _unreadable(db_session) == []


async def test_the_ha_peer_credential_is_rotated(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session)
    group = DHCPServerGroup(name="g")
    db_session.add(group)
    await db_session.flush()
    group.ha_peer_credential_encrypted = _bad()
    await db_session.commit()
    url = f"/api/v1/dhcp/server-groups/{group.id}/ha-peer-credential/rotate"
    _ok(await client.post(url, headers=headers))
    assert await _unreadable(db_session) == []


async def test_a_feed_token_is_made_again(client: AsyncClient, db_session: AsyncSession) -> None:
    _u, headers = await _user(db_session)
    _ok(
        await client.patch(
            "/api/v1/admin/feature-modules/security.firewall_feeds",
            json={"enabled": True},
            headers=headers,
        )
    )
    feed = FirewallFeed(name="f", kind="ip", token_encrypted=_bad())
    db_session.add(feed)
    await db_session.commit()
    url = f"/api/v1/firewall-feeds/feeds/{feed.id}/rotate-token"
    _ok(await client.post(url, headers=headers))
    assert await _unreadable(db_session) == []


async def test_a_pairing_code_is_revoked(client: AsyncClient, db_session: AsyncSession) -> None:
    _u, headers = await _user(db_session)
    code = PairingCode(
        code_hash="c" * 64, code_last_two="12", persistent=True, code_encrypted=_bad()
    )
    db_session.add(code)
    await db_session.commit()
    _ok(await client.delete(f"/api/v1/appliance/pairing-codes/{code.id}", headers=headers), 204)
    assert await _unreadable(db_session) == []


async def test_a_backup_passphrase_is_entered_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session)
    target = BackupTarget(
        name="b",
        kind="local_volume",
        config={"path": "/var/lib/spatiumddi/backups"},
        passphrase_encrypted=_bad(),
    )
    db_session.add(target)
    await db_session.commit()
    resp = await client.patch(
        f"/api/v1/backup/targets/{target.id}",
        json={"passphrase": "a new passphrase 123", "stepup_password": PASSWORD},
        headers=headers,
    )
    _ok(resp)
    assert await _unreadable(db_session) == []


async def test_the_next_heartbeat_replaces_what_a_node_sent(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token, token_hash = generate_session_token()
    der = os.urandom(32)
    row = Appliance(
        id=uuid.uuid4(),
        hostname="seed",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        session_token_hash=token_hash,
        k3s_join_token_encrypted=_bad(),
        kubeconfig_encrypted=_bad(),
    )
    db_session.add(row)
    await db_session.commit()

    resp = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={
            "appliance_id": str(row.id),
            "session_token": token,
            "k3s_join_token": "K10abc::server:def",
            "kubeconfig": "apiVersion: v1\nkind: Config\n",
        },
    )
    _ok(resp)
    assert await _unreadable(db_session) == []
