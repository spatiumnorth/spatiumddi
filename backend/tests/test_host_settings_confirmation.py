"""Host settings that let someone onto the appliance hosts, or decide what they
install, ask for the operator's password or code. Everything else does not."""

from __future__ import annotations

import base64
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.settings.router import SettingsUpdate, _host_changes_needing_confirmation
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.settings import PlatformSettings

_PW = "Host-confirm-pw-1!"
_URL = "/api/v1/settings"
# The test client is outside the SSH allowed networks; accept that, so the
# lockdown guard does not answer first.
_FORCE = {"ssh_lockdown_force": True, "acknowledge_console_only": True}


def _key(seed: str) -> str:
    name = b"ssh-ed25519"
    blob = len(name).to_bytes(4, "big") + name + (32).to_bytes(4, "big") + seed.encode() * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


_HELD = {"name": "ops", "public_key": _key("a"), "comment": "c"}
_NEW = {"name": "new", "public_key": _key("b"), "comment": ""}
_SOURCE = {
    "name": "main",
    "uri": "https://deb.example.test/debian",
    "suites": "trixie",
    "components": "main",
    "signed_by_key_id": "",
    "enabled": True,
}
_STORED: dict[str, Any] = {
    "ssh_authorized_keys": [_HELD],
    "ssh_password_auth_enabled": False,
    "ssh_allow_root_login": False,
    "ssh_port": 22,
    "ssh_allowed_source_networks": ["10.0.0.0/16"],
    "ssh_lockdown": True,
    "apt_managed": True,
    "apt_sources": [_SOURCE],
    "apt_gpg_keys": [],
    "apt_proxy_http": "",
    "apt_proxy_https": "",
    "apt_proxy_no_proxy": "",
    "apt_auth": [],
    "apt_unattended_upgrades_enabled": True,
}

_ASKS: dict[str, dict[str, Any]] = {
    "key added": {"ssh_authorized_keys": [_HELD, _NEW]},
    "key replaced": {"ssh_authorized_keys": [{**_HELD, "public_key": _key("b")}]},
    "password sign-in on": {"ssh_password_auth_enabled": True},
    "root login on": {"ssh_allow_root_login": True},
    "lockdown off": {"ssh_lockdown": False},
    "sources widened": {"ssh_allowed_source_networks": ["10.0.0.0/8"]},
    "source added": {"ssh_allowed_source_networks": ["10.0.0.0/16", "192.0.2.0/24"]},
    "sources emptied": {"ssh_allowed_source_networks": [], "ssh_lockdown": False},
    "port changed": {"ssh_port": 2222},
    "apt unmanaged": {"apt_managed": False},
    "apt source changed": {"apt_sources": [{**_SOURCE, "uri": "https://other.example.test/d"}]},
    "apt source removed": {"apt_sources": []},
    "apt key added": {"apt_gpg_keys": [{"key_id": "k1", "armoured_text": "-----BEGIN"}]},
    "apt credential added": {"apt_auth": [{"machine": "m", "login": "l", "password": "p"}]},
    "apt proxy": {"apt_proxy_http": "http://proxy.example.test:3128"},
    "apt no-proxy": {"apt_proxy_no_proxy": "mirror.example.test"},
    "unattended origins": {"apt_unattended_origins": ["x:y"]},
    "small edit with a risky one": {
        "apt_unattended_upgrades_enabled": False,
        "apt_unattended_reboot_time": "04:30",
        "ssh_port": 2222,
    },
}

_DOES_NOT_ASK: dict[str, dict[str, Any]] = {
    "everything sent back": dict(_STORED),
    "key renamed": {"ssh_authorized_keys": [{**_HELD, "name": "renamed", "comment": "other"}]},
    "sources narrowed": {"ssh_allowed_source_networks": ["10.0.1.0/24"]},
    "another setting": {"app_title": "x"},
    "unattended off": {"apt_unattended_upgrades_enabled": False},
    "unattended reboot": {"apt_unattended_automatic_reboot": True},
    "unattended blocklist": {"apt_unattended_blocklist": ["linux-image"]},
    "unattended reboot time": {"apt_unattended_reboot_time": "04:30"},
}


async def _admin(db: AsyncSession) -> dict[str, str]:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.test",
        display_name="admin",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _stored(client: AsyncClient, headers: dict[str, str]) -> None:
    res = await client.put(
        _URL, headers=headers, json={**_STORED, **_FORCE, "stepup_password": _PW}
    )
    assert res.status_code == 200, res.text


async def _snapshot(db: AsyncSession) -> dict[str, Any]:
    row = await db.get(PlatformSettings, 1, populate_existing=True)
    assert row is not None
    return {name: getattr(row, name) for name in (*_STORED, "app_title")}


async def _denied(db: AsyncSession) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.action == "update_denied")
    return list((await db.execute(stmt)).scalars().all())


@pytest.mark.parametrize("case", list(_ASKS))
async def test_asks_before_anything_is_written(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object], case: str
) -> None:
    headers = await _admin(db_session)
    await _stored(client, headers)
    before = await _snapshot(db_session)
    body = {**_ASKS[case], **_FORCE, "app_title": "not written either"}

    res = await client.put(_URL, headers=headers, json=body)
    assert res.status_code == 403, res.text
    assert res.headers["X-Stepup-Required"] == "true"
    assert await _snapshot(db_session) == before
    assert len(await _denied(db_session)) == 1

    res = await client.put(_URL, headers=headers, json={**body, "stepup_password": "nope"})
    assert res.status_code == 403
    assert "X-Stepup-Required" not in res.headers
    assert await _snapshot(db_session) == before
    assert len(stepup_budget) == 1

    res = await client.put(_URL, headers=headers, json={**body, "stepup_password": _PW})
    assert res.status_code == 200, res.text
    assert await _snapshot(db_session) != before


@pytest.mark.parametrize("case", list(_DOES_NOT_ASK))
async def test_does_not_ask(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object], case: str
) -> None:
    headers = await _admin(db_session)
    await _stored(client, headers)
    res = await client.put(_URL, headers=headers, json={**_DOES_NOT_ASK[case], **_FORCE})
    assert res.status_code == 200, res.text
    assert await _denied(db_session) == []


_AUTH = {"machine": "mirror.example.test", "login": "apt", "password": "stored-pw"}
_PROXY = "http://apt:stored-pw@proxy.example.test:3128"


@pytest.mark.parametrize(
    "guess",
    [
        {"apt_auth": [_AUTH]},
        {"apt_proxy_http": _PROXY},
        {"apt_proxy_https": _PROXY},
        {"apt_sources": [{**_SOURCE, "uri": "https://apt:stored-pw@deb.example.test/debian"}]},
    ],
    ids=["apt password", "http proxy", "https proxy", "source uri"],
)
async def test_a_stored_credential_cannot_be_guessed_without_the_step_up(
    client: AsyncClient,
    db_session: AsyncSession,
    stepup_budget: list[object],
    guess: dict[str, Any],
) -> None:
    """Sending the stored credential in the clear is answered as a wrong one is."""
    headers = await _admin(db_session)
    await _stored(client, headers)
    res = await client.put(_URL, headers=headers, json={**guess, "stepup_password": _PW})
    assert res.status_code == 200, res.text

    res = await client.put(_URL, headers=headers, json=guess)
    assert res.status_code == 403, res.text
    assert res.headers["X-Stepup-Required"] == "true"


async def test_a_masked_credential_sent_back_does_not_ask(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    headers = await _admin(db_session)
    await _stored(client, headers)
    body = {"apt_proxy_http": _PROXY, "apt_auth": [_AUTH], "stepup_password": _PW}
    assert (await client.put(_URL, headers=headers, json=body)).status_code == 200
    shown = (await client.get(_URL, headers=headers)).json()
    assert "stored-pw" not in shown["apt_proxy_http"]

    kept = [{"machine": _AUTH["machine"], "login": _AUTH["login"]}]
    res = await client.put(
        _URL,
        headers=headers,
        json={"apt_proxy_http": shown["apt_proxy_http"], "apt_auth": kept},
    )
    assert res.status_code == 200, res.text
    assert await _denied(db_session) == []


async def test_removing_a_key_does_not_ask(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    headers = await _admin(db_session)
    both = {**_STORED, **_FORCE, "ssh_authorized_keys": [_HELD, _NEW], "stepup_password": _PW}
    res = await client.put(_URL, headers=headers, json=both)
    assert res.status_code == 200, res.text
    res = await client.put(_URL, headers=headers, json={"ssh_authorized_keys": [_NEW], **_FORCE})
    assert res.status_code == 200, res.text
    assert await _denied(db_session) == []


async def test_replacing_snmp_credentials_does_not_ask(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    headers = await _admin(db_session)
    res = await client.put(_URL, headers=headers, json={"snmp_community": "other-community"})
    assert res.status_code == 200, res.text


async def test_the_answer_is_audited_and_not_stored(
    client: AsyncClient, db_session: AsyncSession, stepup_budget: list[object]
) -> None:
    headers = await _admin(db_session)
    await _stored(client, headers)
    rows = (await db_session.execute(select(AuditLog))).scalars().all()
    host = [r for r in rows if r.resource_id in ("ssh", "apt")]
    assert [r.new_value["stepup_method"] for r in host] == ["password", "password"]
    for r in rows:
        assert _PW not in f"{r.new_value}{r.old_value}{r.changed_fields}"


def test_a_host_field_added_later_asks() -> None:
    body = SettingsUpdate()
    changes = {"apt_added_later": True, "ssh_added_later": "", "app_title": "x"}
    asked = _host_changes_needing_confirmation(PlatformSettings(), body, changes)
    assert asked == ["apt_added_later", "ssh_added_later"]
