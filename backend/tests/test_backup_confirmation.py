"""The backup actions that hand out or load the whole install ask the operator
again: a full download, a restore, reading a stored archive, and adding or
changing a destination. A backup without secrets and a scheduled run do not."""

from __future__ import annotations

import importlib
import io
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyotp
import pytest
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import UploadFile

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import APIToken, User
from app.models.backup import BackupTarget
from app.services.backup.runner import run_backup_for_target
from app.services.backup.targets import get_destination
from app.services.backup.targets.secrets_config import encrypt_config_secrets
from app.services.mfa import encrypt_secret, generate_secret
from app.services.reauth import ReauthOutcome, reverify_operator

# The package's own ``router`` attribute shadows the submodule of that name.
backup_router = importlib.import_module("app.api.v1.backup.router")
targets_router = importlib.import_module("app.api.v1.backup.targets")

_PW = "Backup-confirm-pw-1!"
_NAME = "spatiumddi-backup-host-20260101-000000.zip"


@pytest.fixture(autouse=True)
def _budget(stepup_budget: list[object]) -> list[object]:
    return stepup_budget


@pytest.fixture
def built(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Records the archives the download route builds."""
    calls: list[dict[str, Any]] = []

    async def _build(_db: object, **kwargs: Any) -> tuple[bytes, str]:
        calls.append(kwargs)
        return b"zip-bytes", _NAME

    monkeypatch.setattr(backup_router, "build_backup_archive", _build)
    return calls


class _Loaded:
    """Records the restores that reached the replay, and stops them there."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, _db: object, **_kwargs: Any) -> Any:
        from app.services.backup import BackupRestoreError

        self.calls += 1
        raise BackupRestoreError("replay reached")


@pytest.fixture
def loaded(monkeypatch: pytest.MonkeyPatch) -> _Loaded:
    fake = _Loaded()
    monkeypatch.setattr(backup_router, "apply_backup_restore", fake)
    monkeypatch.setattr("app.services.backup.apply_backup_restore", fake)
    return fake


async def _admin(db: AsyncSession, **kwargs: Any) -> tuple[User, dict[str, str]]:
    values: dict[str, Any] = {
        "hashed_password": hash_password(_PW),
        "auth_source": "local",
        **kwargs,
    }
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.test",
        display_name="admin",
        is_superadmin=True,
        **values,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _target(db: AsyncSession, path: Path) -> BackupTarget:
    (path / _NAME).write_bytes(_archive())
    row = BackupTarget(
        name="dest",
        description="d",
        kind="local_volume",
        enabled=True,
        config={"path": str(path)},
        passphrase_encrypted=encrypt_str("a-passphrase-long-enough"),
        passphrase_hint="",
    )
    db.add(row)
    await db.commit()
    return row


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", "{}")
    return buf.getvalue()


async def _rows(db: AsyncSession, action: str, result: str) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.action == action, AuditLog.result == result)
    return list((await db.execute(stmt)).scalars().all())


# One entry per route that asks: (name, audit action, request builder). The
# builder takes the client, headers, target and the answer fields to send.


async def _create_download(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    data = {"passphrase": "a-passphrase-long-enough", **a}
    return await c.post("/api/v1/backup/create-and-download", data=data, headers=h)


async def _restore_upload(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    data = {
        "passphrase": "a-passphrase-long-enough",
        "confirmation_phrase": "RESTORE-FROM-BACKUP",
        **a,
    }
    files = {"archive": ("x.zip", _archive(), "application/zip")}
    return await c.post("/api/v1/backup/restore", data=data, files=files, headers=h)


async def _restore_selective(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    return await _restore_upload(c, h, t, {**a, "sections": "ipam"})


async def _preflight(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    return await c.post("/api/v1/backup/restore/preflight", json=a, headers=h)


async def _restore_stored(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    body = {
        "filename": _NAME,
        "passphrase": "a-passphrase-long-enough",
        "confirmation_phrase": "RESTORE-FROM-BACKUP",
        **a,
    }
    url = f"/api/v1/backup/targets/{t.id}/archives/restore"
    return await c.post(url, json=body, headers=h)


async def _download_named(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    url = f"/api/v1/backup/targets/{t.id}/archives/{_NAME}/download"
    return await c.post(url, json=a, headers=h)


async def _download_latest(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    url = f"/api/v1/backup/targets/{t.id}/archives/latest/download"
    return await c.post(url, json=a, headers=h)


async def _add(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    body = {
        "name": "second",
        "kind": "local_volume",
        "config": dict(t.config),
        "passphrase": "a-passphrase-long-enough",
        **a,
    }
    return await c.post("/api/v1/backup/targets", json=body, headers=h)


async def _change(c: AsyncClient, h: dict, t: BackupTarget, a: dict) -> Response:
    body = {"passphrase_hint": "changed", **a}
    return await c.patch(f"/api/v1/backup/targets/{t.id}", json=body, headers=h)


ROUTES = [
    pytest.param("backup_created", _create_download, 200, id="create-and-download"),
    pytest.param("backup_restored", _restore_upload, 400, id="restore"),
    pytest.param("backup_restored", _restore_selective, 400, id="restore-selective"),
    pytest.param("backup_restored", _preflight, 204, id="restore-preflight"),
    pytest.param("backup_restored", _restore_stored, 400, id="restore-stored"),
    pytest.param("backup_archive_downloaded", _download_named, 200, id="download-named"),
    pytest.param("backup_archive_downloaded", _download_latest, 200, id="download-latest"),
    pytest.param("create", _add, 201, id="add-destination"),
    pytest.param("update", _change, 200, id="change-destination"),
]


async def _assert_nothing_done(
    db: AsyncSession, built: list, loaded: _Loaded, target: BackupTarget, action: str
) -> None:
    assert built == []
    assert loaded.calls == 0
    assert await _rows(db, action, "success") == []
    rows = (await db.execute(select(BackupTarget))).scalars().all()
    assert [r.name for r in rows] == ["dest"]
    await db.refresh(target)
    assert target.passphrase_hint == ""


@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "send", "_ok"), ROUTES)
async def test_without_an_answer_nothing_happens(
    action: str,
    send: Any,
    _ok: int,
    client: AsyncClient,
    db_session: AsyncSession,
    built: list,
    loaded: _Loaded,
    tmp_path: Path,
    _budget: list,
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)

    res = await send(client, headers, target, {})

    assert res.status_code == 403, res.text
    assert res.headers["X-Stepup-Required"] == "true"
    assert b"PK" not in res.content
    [row] = await _rows(db_session, action, "denied")
    assert row.error_detail == "stepup_missing"
    assert _budget == []
    await _assert_nothing_done(db_session, built, loaded, target, action)


@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "send", "_ok"), ROUTES)
async def test_a_wrong_answer_is_refused_and_counted(
    action: str,
    send: Any,
    _ok: int,
    client: AsyncClient,
    db_session: AsyncSession,
    built: list,
    loaded: _Loaded,
    tmp_path: Path,
    _budget: list,
) -> None:
    user, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)

    res = await send(client, headers, target, {"stepup_password": "nope"})

    assert res.status_code == 403, res.text
    assert "incorrect" in res.json()["detail"]
    assert "X-Stepup-Required" not in res.headers
    [row] = await _rows(db_session, action, "denied")
    assert row.error_detail == "bad_credential"
    assert _budget == [user.id]
    await _assert_nothing_done(db_session, built, loaded, target, action)


@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "send", "ok"), ROUTES)
async def test_the_right_answer_goes_through(
    action: str,
    send: Any,
    ok: int,
    client: AsyncClient,
    db_session: AsyncSession,
    built: list,
    loaded: _Loaded,
    tmp_path: Path,
    _budget: list,
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)

    res = await send(client, headers, target, {"stepup_password": _PW})

    # 400 is the stubbed replay: the restore got past the question.
    assert res.status_code == ok, res.text
    assert _budget == []
    assert await _rows(db_session, action, "denied") == []
    if ok == 400:
        assert loaded.calls == 1
    elif send is not _preflight:
        [row] = await _rows(db_session, action, "success")
        assert row.new_value["stepup_method"] == "password"


@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "send", "ok"), ROUTES)
async def test_an_api_token_sends_its_owners_password(
    action: str,
    send: Any,
    ok: int,
    client: AsyncClient,
    db_session: AsyncSession,
    built: list,
    loaded: _Loaded,
    tmp_path: Path,
) -> None:
    user, _ = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    raw, _prefix, token_hash = generate_api_token()
    db_session.add(
        APIToken(
            name="script",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            user_id=user.id,
            created_by_user_id=user.id,
            is_active=True,
        )
    )
    await db_session.commit()
    headers = {"Authorization": f"Bearer {raw}"}

    refused = await send(client, headers, target, {})
    assert refused.status_code == 403, refused.text
    assert refused.headers["X-Stepup-Required"] == "true"
    res = await send(client, headers, target, {"stepup_password": _PW})
    assert res.status_code == ok, res.text


@pytest.mark.asyncio
@pytest.mark.parametrize("which", [_NAME, "latest"])
async def test_a_get_of_a_stored_archive_is_refused(
    which: str, client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)

    url = f"/api/v1/backup/targets/{target.id}/archives/{which}/download"
    res = await client.get(url, headers={**headers, "If-None-Match": "*"})

    assert res.status_code == 403, res.text
    assert res.headers["X-Stepup-Required"] == "true"
    assert "POST" in res.json()["detail"]
    assert b"PK" not in res.content
    [row] = await _rows(db_session, "backup_archive_downloaded", "denied")
    assert row.error_detail == "stepup_missing"


@pytest.mark.asyncio
async def test_a_confirmed_download_returns_the_archive_and_is_conditional(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    url = f"/api/v1/backup/targets/{target.id}/archives/latest/download"
    body = {"stepup_password": _PW}

    res = await client.post(url, json=body, headers=headers)
    assert res.content == (tmp_path / _NAME).read_bytes()
    again = await client.post(
        url, json=body, headers={**headers, "If-None-Match": res.headers["ETag"]}
    )
    assert again.status_code == 304


@pytest.mark.asyncio
async def test_an_archive_without_secrets_does_not_ask(
    client: AsyncClient, db_session: AsyncSession, built: list
) -> None:
    _, headers = await _admin(db_session)

    data = {"passphrase": "a-passphrase-long-enough", "exclude_secrets": "true"}
    res = await client.post("/api/v1/backup/create-and-download", data=data, headers=headers)

    assert res.status_code == 200, res.text
    assert built[0]["exclude_secrets"] is True


@pytest.mark.asyncio
async def test_a_scheduled_run_does_not_ask(db_session: AsyncSession, tmp_path: Path) -> None:
    target = await _target(db_session, tmp_path)
    (tmp_path / _NAME).unlink()

    result = await run_backup_for_target(db_session, target=target, triggered_by="schedule")

    assert result["success"] is True, result
    assert (tmp_path / result["filename"]).exists()


@pytest.mark.asyncio
async def test_a_change_of_only_the_drill_schedule_does_not_ask(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    url = f"/api/v1/backup/targets/{target.id}"

    drill = {"drill_enabled": True, "drill_cron": "0 3 * * 0"}
    res = await client.patch(url, json=drill, headers=headers)
    assert res.status_code == 200, res.text
    # Mixed with a risky change, it asks, and applies neither.
    mixed = await client.patch(
        url, json={"drill_enabled": False, "passphrase_hint": "h"}, headers=headers
    )
    assert mixed.status_code == 403, mixed.text
    await db_session.refresh(target)
    assert target.passphrase_hint == "" and target.drill_enabled


_SMALL_EDITS: dict[str, dict[str, Any]] = {
    "name": {"name": "renamed"},
    "description": {"description": "changed"},
    "schedule": {"schedule_cron": "0 2 * * *"},
    "keep last n": {"retention_keep_last_n": 3},
    "keep days": {"retention_keep_days": 30},
    "turned off": {"enabled": False},
    "stored values sent back": {
        "enabled": True,
        "write_only": False,
        "passphrase_hint": "",
    },
    "nulls": {"enabled": None, "write_only": None, "config": None, "passphrase": None},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", list(_SMALL_EDITS))
async def test_a_small_edit_of_a_destination_does_not_ask(
    case: str, client: AsyncClient, db_session: AsyncSession, tmp_path: Path, _budget: list
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    stored = (dict(target.config), target.passphrase_encrypted)
    body = {**_SMALL_EDITS[case], "config": {"path": str(tmp_path)}}

    res = await client.patch(f"/api/v1/backup/targets/{target.id}", json=body, headers=headers)

    assert res.status_code == 200, res.text
    assert _budget == []
    assert await _rows(db_session, "update", "denied") == []
    await db_session.refresh(target)
    assert (target.config, target.passphrase_encrypted) == stored
    for row in await _rows(db_session, "update", "success"):
        assert "stepup_method" not in row.new_value


_RISKY_EDITS: dict[str, dict[str, Any]] = {
    "path": {"config": {"path": "/tmp/elsewhere"}},
    "passphrase": {"passphrase": "another-passphrase-entirely"},
    "hint": {"passphrase_hint": "h"},
    "write only": {"write_only": True},
    "with small edits": {"name": "renamed", "enabled": False, "config": {"path": "/tmp/x"}},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", [*_RISKY_EDITS, "turned on"])
async def test_a_risky_edit_of_a_destination_asks(
    case: str, client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    if case == "turned on":
        target.enabled = False
        await db_session.commit()
    body = _RISKY_EDITS.get(case, {"enabled": True, "name": "renamed"})
    url = f"/api/v1/backup/targets/{target.id}"

    res = await client.patch(url, json=body, headers=headers)

    assert res.status_code == 403, res.text
    assert res.headers["X-Stepup-Required"] == "true"
    await db_session.refresh(target)
    assert target.name == "dest" and target.config == {"path": str(tmp_path)}
    res = await client.patch(url, json={**body, "stepup_password": _PW}, headers=headers)
    assert res.status_code == 200, res.text


@pytest.mark.asyncio
async def test_a_stored_passphrase_cannot_be_guessed_without_the_step_up(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    """A right guess answers as a wrong one does, so a session that has not
    confirmed cannot learn the passphrase by trying."""
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    url = f"/api/v1/backup/targets/{target.id}"

    for guess in ("a-passphrase-long-enough", "another-passphrase-entirely"):
        res = await client.patch(url, json={"passphrase": guess}, headers=headers)
        assert res.status_code == 403, res.text
        assert res.headers["X-Stepup-Required"] == "true"


def test_a_secret_sent_in_the_config_asks_whether_or_not_it_is_the_stored_one() -> None:
    driver = get_destination("s3")
    stored = encrypt_config_secrets(driver, {"bucket": "b", "secret_access_key": "stored-secret"})
    row = BackupTarget(kind="s3", config=stored, enabled=True, write_only=False)

    def asks(config: dict[str, Any]) -> bool:
        return targets_router._update_needs_stepup(row, driver, {"config": config})

    assert asks({"secret_access_key": "stored-secret"})
    assert asks({"secret_access_key": "a-wrong-guess"})
    # What the console and a read-back send: the secret left as it is.
    assert not asks({"bucket": "b", "secret_access_key": ""})
    assert not asks({"bucket": "b", "secret_access_key": "<set>"})


def test_an_update_field_added_later_asks(tmp_path: Path) -> None:
    row = BackupTarget(kind="local_volume", config={}, enabled=True, write_only=False)
    driver = get_destination("local_volume")
    assert targets_router._update_needs_stepup(row, driver, {"added_later": None})
    assert targets_router._update_needs_stepup(row, driver, {"added_later": False})


@pytest.mark.asyncio
async def test_listing_testing_and_deleting_do_not_ask(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _admin(db_session)
    target = await _target(db_session, tmp_path)
    url = f"/api/v1/backup/targets/{target.id}"

    assert (await client.get(f"{url}/archives", headers=headers)).status_code == 200
    assert (await client.post(f"{url}/test", headers=headers)).json()["ok"] is True
    res = await client.delete(f"{url}/archives/{_NAME}", headers=headers)
    assert res.status_code == 204, res.text
    assert (await client.delete(url, headers=headers)).status_code == 204


@pytest.mark.asyncio
async def test_a_refused_restore_closes_the_upload_unread(
    client: AsyncClient,
    db_session: AsyncSession,
    loaded: _Loaded,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, headers = await _admin(db_session)
    read: list[str] = []
    closed: list[str] = []
    real_read, real_close = UploadFile.read, UploadFile.close

    async def _read(self: UploadFile, size: int = -1) -> bytes:
        read.append(str(self.filename))
        return await real_read(self, size)

    async def _close(self: UploadFile) -> None:
        closed.append(str(self.filename))
        await real_close(self)

    monkeypatch.setattr(UploadFile, "read", _read)
    monkeypatch.setattr(UploadFile, "close", _close)

    data = {"passphrase": "a-passphrase-long-enough", "confirmation_phrase": "x"}
    # Past the multipart spool limit, so it is a real temporary file.
    files = {"archive": ("big.zip", b"0" * (2 * 1024 * 1024), "application/zip")}
    res = await client.post("/api/v1/backup/restore", data=data, files=files, headers=headers)

    assert res.status_code == 403, res.text
    assert read == []
    assert closed == ["big.zip"]
    assert loaded.calls == 0


def test_a_code_is_judged_when_the_upload_began() -> None:
    secret = generate_secret()
    user = User(
        username="sso",
        auth_source="oidc",
        totp_enabled=True,
        totp_secret_encrypted=encrypt_secret(secret),
    )
    began = datetime.now(UTC) - timedelta(minutes=5)
    code = pyotp.TOTP(secret).at(began)

    assert reverify_operator(user, totp_code=code) is ReauthOutcome.BAD_CREDENTIAL
    assert reverify_operator(user, totp_code=code, totp_at=began) is ReauthOutcome.OK


@pytest.mark.asyncio
async def test_the_restore_passes_the_arrival_time(
    client: AsyncClient,
    db_session: AsyncSession,
    loaded: _Loaded,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = generate_secret()
    _, headers = await _admin(
        db_session,
        auth_source="oidc",
        hashed_password=None,
        totp_enabled=True,
        totp_secret_encrypted=encrypt_secret(secret),
    )
    target = await _target(db_session, tmp_path)
    seen: list[datetime | None] = []
    import app.api.stepup as stepup

    real = stepup.reverify_operator

    def _spy(user: User, **kwargs: Any) -> ReauthOutcome:
        seen.append(kwargs.get("totp_at"))
        return real(user, **kwargs)

    monkeypatch.setattr(stepup, "reverify_operator", _spy)
    before = datetime.now(UTC)

    res = await _restore_upload(
        client, headers, target, {"stepup_totp_code": pyotp.TOTP(secret).now()}
    )

    assert res.status_code == 400, res.text
    assert loaded.calls == 1
    assert seen[0] is not None and seen[0] >= before


@pytest.mark.asyncio
async def test_an_account_with_no_password_and_no_code_is_told_to_enrol(
    client: AsyncClient, db_session: AsyncSession, built: list
) -> None:
    _, headers = await _admin(db_session, auth_source="ldap", hashed_password=None)

    res = await client.post(
        "/api/v1/backup/create-and-download",
        data={"passphrase": "a-passphrase-long-enough"},
        headers=headers,
    )

    assert res.status_code == 403, res.text
    assert "enrol two-factor" in res.json()["detail"]
    assert built == []
