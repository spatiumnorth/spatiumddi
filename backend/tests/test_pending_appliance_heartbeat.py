"""An appliance waiting for approval receives only its state.

Its heartbeat stores what the Fleet page shows about it and nothing else, and
is answered with the row's id and state: no host configuration, no role
assignment, no desired state. Once approved it gets the usual answer, and what
it keeps reporting (its installer's keys) is taken then.
"""

from __future__ import annotations

import asyncio
import base64
import os
import time
import uuid

from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.appliance import (
    APPLIANCE_STATE_PENDING_APPROVAL,
    CLUSTER_JOIN_STATE_EVICTING,
    Appliance,
    PairingCode,
)
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services.appliance.ca import generate_session_token
from tests.test_appliance_supervisor_register import (
    _enable_supervisor_registration,
    _make_pairing_code,
    _new_keypair,
)

_HEARTBEAT = "/api/v1/appliance/supervisor/heartbeat"
_SNMP_MARKER = "marker-community-7f3a"
_APT_MARKER = "marker-apt-password-91c2"
# Everything a supervisor needs from the answer while it waits.
_WAITING_KEYS = {"appliance_id", "state", "long_poll", "desired_console_mode"}


def _ssh_key(comment: str = "installer@node") -> str:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + os.urandom(32)
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


async def _settings(db: AsyncSession) -> PlatformSettings:
    s = await db.get(PlatformSettings, 1)
    if s is None:
        s = PlatformSettings(id=1)
        db.add(s)
    s.snmp_enabled = True
    s.snmp_version = "v2c"
    s.snmp_community_encrypted = encrypt_str(_SNMP_MARKER)
    s.apt_managed = True
    s.apt_auth = [
        {
            "machine": "mirror.example",
            "login": "bob",
            "password_enc": encrypt_str(_APT_MARKER).decode("ascii"),
        }
    ]
    await db.flush()
    return s


async def _pending(db: AsyncSession, hostname: str = "node-new") -> tuple[Appliance, str]:
    token, token_hash = generate_session_token()
    _, der, fingerprint, _ = _new_keypair()
    row = Appliance(
        id=uuid.uuid4(),
        hostname=hostname,
        public_key_der=der,
        public_key_fingerprint=fingerprint,
        state=APPLIANCE_STATE_PENDING_APPROVAL,
        session_token_hash=token_hash,
    )
    db.add(row)
    await db.flush()
    return row, token


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"sa-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("Password123!"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _everything(row_id: uuid.UUID, token: str, key: str) -> dict[str, object]:
    return {
        "appliance_id": str(row_id),
        "session_token": token,
        "ssh_install_keys": [key],
        "capabilities": {"cpu_count": 4, "supervisor_version": "9.9.9"},
        "deployment_kind": "appliance",
        "appliance_variant": "appliance",
        "installed_appliance_version": "2026.01.01-1",
        "current_slot": "slot_a",
        "slot_a_version": "2026.01.01-1",
        "cluster_health": {"network": {"mtu": 1400}, "kubeapi_ready": True},
        "kubeconfig": "apiVersion: v1\nclusters: []\n",
        "k3s_join_token": "K10-marker-join-token",
        "k3s_version": "v1.99.0+k3s1",
        "cluster_join_state": "ready",
        "evicted_node_names": ["node-dead"],
        "evict_pending": {"node-dead": "from a waiting node"},
        "lldp_neighbours": [{"interface": "eth0", "chassis_id": "aa", "port_id": "1"}],
        "role_switch_state": "ready",
        "ssh_key_count": 3,
    }


async def _audit_actions(db: AsyncSession) -> list[str]:
    return list((await db.execute(select(AuditLog.action))).scalars().all())


async def test_waiting_node_stores_inventory_only_and_gets_only_its_state(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _settings(db_session)
    row, token = await _pending(db_session)
    other, _ = await _pending(db_session, "node-dead")
    other.evict_requested = True
    other.cluster_join_state = CLUSTER_JOIN_STATE_EVICTING
    await db_session.commit()
    row_id, other_id = row.id, other.id

    r = await client.post(_HEARTBEAT, json=_everything(row_id, token, _ssh_key()))

    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == _WAITING_KEYS
    assert body["state"] == "pending_approval"
    assert _SNMP_MARKER not in r.text and _APT_MARKER not in r.text
    # The signature-form header every accepted heartbeat carries.
    assert r.headers["x-appliance-signature-versions"]

    settings = await db_session.get(PlatformSettings, 1, populate_existing=True)
    assert settings is not None
    assert not settings.ssh_authorized_keys
    assert await _audit_actions(db_session) == []

    stored = await db_session.get(Appliance, row_id, populate_existing=True)
    assert stored is not None
    assert stored.last_seen_at is not None
    assert stored.capabilities["cpu_count"] == 4
    assert stored.supervisor_version == "9.9.9"
    assert stored.installed_appliance_version == "2026.01.01-1"
    assert stored.cluster_health == {"network": {"mtu": 1400}}
    assert stored.kubeconfig_encrypted is None
    assert stored.k3s_join_token_encrypted is None
    assert stored.k3s_version is None
    assert stored.cluster_join_state is None
    assert stored.role_switch_state is None
    assert stored.ssh_key_count is None

    evicting = await db_session.get(Appliance, other_id, populate_existing=True)
    assert evicting is not None
    assert evicting.evict_requested is True
    assert evicting.cluster_join_state == CLUSTER_JOIN_STATE_EVICTING
    assert not evicting.cluster_join_reason


async def test_after_approval_the_next_heartbeat_imports_keys_and_configures(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    await _settings(db_session)
    row, token = await _pending(db_session)
    headers = await _superadmin(db_session)
    await db_session.commit()
    row_id = row.id
    key = _ssh_key()
    beat = {"appliance_id": str(row_id), "session_token": token, "ssh_install_keys": [key]}

    before = await client.post(_HEARTBEAT, json=beat)
    assert set(before.json()) == _WAITING_KEYS

    approved = await client.post(
        f"/api/v1/appliance/appliances/{row_id}/approve",
        headers=headers,
        json={"stepup_password": "Password123!"},
    )
    assert approved.status_code == 200, approved.text

    # No client certificate yet: the session token carries this one.
    r = await client.post(_HEARTBEAT, json=beat)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "approved"
    assert body["cert_pem"]
    assert key.split()[1] in body["ssh_settings"]["authorized_keys"]
    assert _SNMP_MARKER in body["snmp_settings"]["snmpd_conf"]
    assert _APT_MARKER in body["apt_settings"]["auth_conf"]

    audit = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "appliance.ssh_install_keys_imported")
        )
    ).scalar_one()
    assert audit.source_ip == "127.0.0.1"


async def test_the_first_appliance_gets_its_key_at_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A self-bootstrap code approves at registration, so nothing changes."""
    await _enable_supervisor_registration(db_session)
    code = await _make_pairing_code(db_session, code="71717171")
    code.auto_approve = True
    await db_session.commit()
    _, _, _, pubkey_b64 = _new_keypair()
    reg = await client.post(
        "/api/v1/appliance/supervisor/register",
        json={
            "pairing_code": "71717171",
            "hostname": "seed",
            "public_key_der_b64": pubkey_b64,
            "appliance_variant": "control-plane",
        },
    )
    assert reg.status_code == 200, reg.text
    assert (await db_session.execute(select(PairingCode))).scalars().all()
    key = _ssh_key()

    r = await client.post(
        _HEARTBEAT,
        json={
            "appliance_id": reg.json()["appliance_id"],
            "session_token": reg.json()["session_token"],
            "ssh_install_keys": [key],
        },
    )

    assert r.status_code == 200, r.text
    assert key.split()[1] in r.json()["ssh_settings"]["authorized_keys"]


async def _held_beat(client: AsyncClient, row_id: uuid.UUID, token: str) -> Response:
    return await client.post(
        _HEARTBEAT,
        json={"appliance_id": str(row_id), "session_token": token, "wait_seconds": 25},
    )


async def test_approval_wakes_a_held_waiting_heartbeat(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    row, token = await _pending(db_session)
    headers = await _superadmin(db_session)
    await db_session.commit()
    row_id = row.id

    started = time.monotonic()
    task = asyncio.create_task(_held_beat(client, row_id, token))
    await asyncio.sleep(2.0)
    assert not task.done()
    approved = await client.post(
        f"/api/v1/appliance/appliances/{row_id}/approve",
        headers=headers,
        json={"stepup_password": "Password123!"},
    )
    assert approved.status_code == 200, approved.text
    r = await task

    assert time.monotonic() - started < 15.0
    assert r.status_code == 200, r.text
    # Held, so the supervisor asks again at once and then gets its config.
    assert r.json()["long_poll"] is True
    assert set(r.json()) == _WAITING_KEYS


async def test_a_waiting_row_rejected_while_held_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    row, token = await _pending(db_session)
    await db_session.commit()
    row_id = row.id

    task = asyncio.create_task(
        client.post(
            _HEARTBEAT,
            json={"appliance_id": str(row_id), "session_token": token, "wait_seconds": 3},
        )
    )
    await asyncio.sleep(1.0)
    await db_session.delete(await db_session.get(Appliance, row_id))
    await db_session.commit()
    r = await task

    assert r.status_code == 403, r.text
    assert r.headers["x-spatium-revocation"] == "unknown"


async def test_a_rejected_state_row_gets_only_its_state(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _settings(db_session)
    row, token = await _pending(db_session)
    row.state = "rejected"
    await db_session.commit()
    row_id = row.id

    r = await client.post(
        _HEARTBEAT,
        json={
            "appliance_id": str(row_id),
            "session_token": token,
            "ssh_install_keys": [_ssh_key()],
        },
    )

    assert r.status_code == 200, r.text
    assert set(r.json()) == _WAITING_KEYS
    settings = await db_session.get(PlatformSettings, 1, populate_existing=True)
    assert settings is not None and not settings.ssh_authorized_keys
