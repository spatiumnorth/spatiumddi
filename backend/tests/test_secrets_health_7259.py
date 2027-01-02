"""#7259 — stored secrets this install's key cannot open are named to a
superadmin and warned about before an upgrade, without showing a value."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.fernet import Fernet
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.appliance import ApplianceCA, PairingCode
from app.models.auth import User
from app.models.backup import BackupTarget
from app.models.ipam import IPSpace
from app.models.proxmox import ProxmoxNode
from app.models.settings import PlatformSettings
from app.services import secrets_health
from app.services.ai.tools.base import REGISTRY
from app.services.appliance.ca import ensure_ca
from app.services.encrypted_health import scan_encrypted
from app.services.upgrades import preflight

_URL = "/api/v1/diagnostics/secrets-health"
_WRONG = Fernet(Fernet.generate_key())


class _FakeRedis:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    async def get(self, key: str) -> str | None:
        return self.data.get(key)

    async def set(self, key: str, value: str) -> None:
        self.data[key] = value

    async def aclose(self) -> None:
        pass


@pytest.fixture(autouse=True)
def redis(monkeypatch: pytest.MonkeyPatch) -> _FakeRedis:
    fake = _FakeRedis()
    monkeypatch.setattr(secrets_health, "make_async_redis", lambda *a, **k: fake)
    return fake


async def _headers(db: AsyncSession, *, superadmin: bool = True) -> dict[str, str]:
    name = f"u-{uuid.uuid4().hex[:6]}"
    user = User(
        username=name,
        email=f"{name}@example.com",
        display_name=name,
        hashed_password=hash_password("password123"),
        auth_source="local",
        is_superadmin=superadmin,
    )
    user.groups = []
    db.add(user)
    await db.flush()
    token = create_access_token(str(user.id))
    await db.commit()
    return {"Authorization": f"Bearer {token}"}


async def _proxmox(db: AsyncSession, name: str, secret: bytes) -> ProxmoxNode:
    space = IPSpace(name=f"space-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    row = ProxmoxNode(
        name=name,
        host="pve.example.com",
        token_id="u@pam!t",
        token_secret_encrypted=secret,
        ipam_space_id=space.id,
    )
    db.add(row)
    await db.commit()
    return row


async def test_a_value_under_another_key_is_named_and_never_shown(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    bad = _WRONG.encrypt(b"hunter2-secret")
    await _proxmox(db_session, "pve", bad)
    await _proxmox(db_session, "fine", encrypt_str("readable-secret"))

    resp = await client.get(_URL, headers=headers)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["state"] == "affected"
    assert body["affected"] == 1
    assert [(i["kind"], i["name"], i["field"]) for i in body["items"]] == [
        ("Proxmox connection", "pve", "token secret")
    ]
    assert body["items"][0]["remedy"]
    for leak in ("hunter2", "readable-secret", bad.decode()):
        assert leak not in resp.text


async def test_the_result_is_stored_until_checked_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    row = await _proxmox(db_session, "pve", _WRONG.encrypt(b"x"))
    assert (await client.get(_URL, headers=headers)).json()["state"] == "affected"

    row.token_secret_encrypted = encrypt_str("entered again")
    await db_session.commit()

    # A page load reads the stored result; it does not decrypt again.
    assert (await client.get(_URL, headers=headers)).json()["state"] == "affected"
    checked = await client.post(f"{_URL}/check", headers=headers)
    assert checked.json()["state"] == "ok", checked.text
    assert (await client.get(_URL, headers=headers)).json()["items"] == []


async def test_password_history_alone_raises_no_warning(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    user = User(
        username="old",
        email="old@example.com",
        display_name="old",
        hashed_password=hash_password("password123"),
        auth_source="local",
        password_history_encrypted=_WRONG.encrypt(b"[]"),
    )
    db_session.add(user)
    await db_session.commit()

    body = (await client.get(_URL, headers=headers)).json()

    assert body["state"] == "ok"
    assert body["items"] == []
    # The diagnostic route still counts it.
    assert any(
        c["column"] == "user.password_history_encrypted"
        for c in (await scan_encrypted(db_session)).columns
    )


async def test_the_appliance_ca_comes_first_and_jsonb_secrets_are_named(
    db_session: AsyncSession,
) -> None:
    await _proxmox(db_session, "pve", _WRONG.encrypt(b"x"))
    ca: ApplianceCA = await ensure_ca(db_session)
    ca.key_encrypted = _WRONG.encrypt(b"x")
    bad = _WRONG.encrypt(b"x").decode()
    db_session.add(
        BackupTarget(
            name="offsite",
            kind="s3",
            config={"secret_access_key": f"__enc__:{bad}", "bucket": "b"},
            passphrase_encrypted=encrypt_str("p"),
        )
    )
    settings_row = await db_session.get(PlatformSettings, 1)
    if settings_row is None:
        settings_row = PlatformSettings(id=1)
        db_session.add(settings_row)
    settings_row.snmp_v3_users = [{"username": "poller", "auth_pass_enc": bad}]
    await db_session.commit()

    report = await secrets_health.run_check(db_session)

    assert report.appliance_ca is True
    assert report.items[0].kind == "Appliance CA"
    named = {(i.kind, i.name, i.field) for i in report.items}
    assert ("Backup target", "offsite", "secret access key") in named
    assert ("SNMP v3 user", "poller", "authentication passphrase") in named
    assert report.affected == 4


async def test_a_revoked_pairing_code_is_left_out(db_session: AsyncSession) -> None:
    db_session.add(
        PairingCode(
            code_hash="0" * 64,
            code_last_two="42",
            persistent=True,
            code_encrypted=_WRONG.encrypt(b"x"),
            revoked_at=datetime.now(UTC),
        )
    )
    await db_session.commit()
    assert (await secrets_health.run_check(db_session)).state == "ok"


async def test_a_partial_check_says_so(db_session: AsyncSession) -> None:
    for name in ("a", "b"):
        await _proxmox(db_session, name, encrypt_str("x"))
    scan = await scan_encrypted(db_session, limit=1)
    assert scan.truncated == ["proxmox_node.token_secret_encrypted"]


async def test_only_a_superadmin_may_ask(client: AsyncClient, db_session: AsyncSession) -> None:
    headers = await _headers(db_session, superadmin=False)
    assert (await client.get(_URL, headers=headers)).status_code == 403
    assert (await client.post(f"{_URL}/check", headers=headers)).status_code == 403


async def test_a_check_that_cannot_run_is_not_ok(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _proxmox(db_session, "pve", _WRONG.encrypt(b"x"))
    assert (await secrets_health.run_check(db_session)).state == "affected"

    async def boom(*_: object, **__: object) -> None:
        raise RuntimeError("database gone")

    monkeypatch.setattr(secrets_health, "scan_encrypted", boom)
    report = await secrets_health.run_check(db_session)

    assert report.state == "failed"
    # What was known stays, so the warning does not disappear.
    assert [i.name for i in report.items] == ["pve"]
    row = await preflight.check_stored_secrets()
    assert row.level == "warn"
    assert "Could not check" in row.message


async def test_an_old_result_or_unreadable_store_is_not_ok(
    db_session: AsyncSession, redis: _FakeRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = secrets_health.SecretsHealth(
        state="ok", checked_at=datetime.now(UTC) - timedelta(hours=2)
    )
    redis.data[secrets_health.REDIS_KEY] = old.model_dump_json()
    assert (await secrets_health.current(db_session)).state == "failed"

    async def down(_: str) -> None:
        raise ConnectionError("redis down")

    monkeypatch.setattr(redis, "get", down)
    assert (await secrets_health.current(db_session)).state == "failed"


async def test_preflight_warns_and_never_names_or_blocks(db_session: AsyncSession) -> None:
    assert (await preflight.check_stored_secrets()).level == "ok"
    await _proxmox(db_session, "pve-private", _WRONG.encrypt(b"x"))
    row = await preflight.check_stored_secrets()
    assert row.level == "warn"
    assert "APPLIANCE CA" not in row.message
    assert "pve-private" not in f"{row.message}{row.detail}"

    ca = await ensure_ca(db_session)
    ca.key_encrypted = _WRONG.encrypt(b"x")
    await db_session.commit()
    row = await preflight.check_stored_secrets()
    assert row.level == "warn"
    assert row.message.startswith("THE APPLIANCE CA KEY CANNOT BE READ")
    report = await preflight.run_all(target_version="999.0.0")
    assert [r.level for r in report.results if r.name == "stored_secrets"] == ["warn"]


def test_the_copilot_tool_is_off_by_default() -> None:
    tool = REGISTRY.get("find_unreadable_secrets")
    assert tool is not None
    assert tool.default_enabled is False
    assert tool.writes is False


def test_remedies_name_an_action_that_exists() -> None:
    """A TSIG key's secret is refused on edit and an ACME account keeps its
    key when saved again, so "enter it again" would be wrong for both."""
    from app.services.encrypted_health import _FIELDS

    assert "Rotate" in _FIELDS[("dns_tsig_key", "secret_encrypted")][1]
    assert "Delete" in _FIELDS[("acme_client_account", "account_key_encrypted")][1]
