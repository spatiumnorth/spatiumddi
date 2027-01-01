"""``python -m app.core.recover_admin`` (#7373).

Each test runs the command's real entry function, ``main``, against the test
database and then signs in through the API.
"""

from __future__ import annotations

import asyncio
import io
import os
import pty
import select as io_select
import signal
import subprocess
import sys
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core import recover_admin
from app.core.schema_check import expected_alembic_head
from app.core.security import SCRUBBED_DIGEST_PREFIX, hash_password, verify_password
from app.models.audit import AuditLog
from app.models.auth import APIToken, User, UserSession
from app.models.settings import PlatformSettings
from app.services.audit_chain import verify_chain
from app.services.password_policy import PasswordPolicy, push_history, validate

_OLD = "Old-Passw0rd!x"
_NEW = "Brand-New-Passw0rd!"


@pytest_asyncio.fixture(autouse=True)
async def _migrated(db_session: AsyncSession) -> AsyncGenerator[None, None]:
    """The test schema comes from ``create_all``; the command asks what
    revision the database is at."""
    head, error = expected_alembic_head()
    assert head, error
    await db_session.execute(
        text("CREATE TABLE IF NOT EXISTS alembic_version (version_num varchar(64))")
    )
    await db_session.execute(text("DELETE FROM alembic_version"))
    await db_session.execute(text("INSERT INTO alembic_version VALUES (:v)"), {"v": head})
    await db_session.commit()
    yield
    await db_session.rollback()
    await db_session.execute(text("DROP TABLE IF EXISTS alembic_version"))
    await db_session.commit()


class _Stdin(io.StringIO):
    def __init__(self, value: str, tty: bool = False) -> None:
        super().__init__(value)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


async def _run(
    monkeypatch: pytest.MonkeyPatch, *argv: str, stdin: str = f"{_NEW}\n", tty: bool = False
) -> int:
    monkeypatch.setattr("sys.stdin", _Stdin(stdin, tty))
    return await asyncio.to_thread(recover_admin.main, list(argv))


async def _user(db: AsyncSession, username: str = "admin", **fields: object) -> User:
    values: dict[str, object] = {
        "email": f"{uuid.uuid4().hex[:8]}@example.test",
        "display_name": username,
        "hashed_password": hash_password(_OLD),
        "auth_source": "local",
        "is_superadmin": True,
        "is_active": True,
        **fields,
    }
    user = User(username=username, **values)
    db.add(user)
    await db.commit()
    return user


async def _reload(db: AsyncSession, username: str = "admin") -> User:
    db.expire_all()
    return (await db.execute(select(User).where(User.username == username))).scalar_one()


async def _login(client: AsyncClient, username: str, password: str) -> tuple[int, dict]:
    response = await client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    return response.status_code, response.json()


async def _audit_rows(db: AsyncSession) -> list[AuditLog]:
    rows = await db.execute(select(AuditLog).where(AuditLog.action == "user.recovered"))
    return list(rows.scalars())


async def test_a_broken_account_signs_in_again(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A second factor under a key this install no longer has, and everything
    # else that can keep an account out.
    lost = Fernet(Fernet.generate_key()).encrypt(b"JBSWY3DPEHPK3PXP")
    user = await _user(
        db_session,
        is_active=False,
        is_superadmin=False,
        totp_enabled=True,
        totp_secret_encrypted=lost,
        recovery_codes_encrypted=lost,
        failed_login_count=5,
        failed_login_locked_until=datetime.now(UTC) + timedelta(hours=1),
        mfa_failed_count=5,
        mfa_last_failed_at=datetime.now(UTC),
    )
    now = datetime.now(UTC)
    db_session.add(
        UserSession(
            user_id=user.id,
            refresh_token_hash="h",
            created_at=now,
            expires_at=now + timedelta(days=1),
        )
    )
    db_session.add(
        APIToken(
            name="t",
            token_hash="th",
            prefix="sddi_abc",
            user_id=user.id,
            created_by_user_id=user.id,
        )
    )
    await db_session.commit()

    assert await _run(monkeypatch, "--username", "admin", "--password-stdin") == 0
    out = capsys.readouterr()
    assert _NEW not in out.out + out.err

    user = await _reload(db_session)
    assert user.is_active and user.is_superadmin and user.force_password_change
    assert user.totp_secret_encrypted is None and user.recovery_codes_encrypted is None
    assert not user.totp_enabled
    assert user.failed_login_count == 0 and user.failed_login_locked_until is None
    assert user.mfa_failed_count == 0
    assert (await db_session.execute(select(UserSession.revoked))).scalars().all() == [True]
    # Disabled before, so its tokens do not come back with it.
    assert (await db_session.execute(select(APIToken.is_active))).scalars().all() == [False]

    (row,) = await _audit_rows(db_session)
    assert row.resource_display == "admin" and row.auth_source == "system"
    assert row.new_value["second_factor_removed"] is True
    assert row.new_value["sessions_revoked"] == 1
    assert _NEW not in str(row.new_value)
    assert (await verify_chain(db_session)).ok

    status, body = await _login(client, "admin", _NEW)
    assert status == 200, body
    assert body["access_token"] and body["force_password_change"] is True
    assert (await _login(client, "admin", _OLD))[0] == 401


async def test_api_tokens_of_an_active_account_are_kept_unless_asked(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    user = await _user(db_session)
    db_session.add(
        APIToken(
            name="t",
            token_hash="th",
            prefix="sddi_abc",
            user_id=user.id,
            created_by_user_id=user.id,
        )
    )
    await db_session.commit()

    assert await _run(monkeypatch, "--username", "admin", "--password-stdin") == 0
    assert "1 API token(s) of this account work again once" in capsys.readouterr().out
    db_session.expire_all()
    assert (await db_session.execute(select(APIToken.is_active))).scalars().all() == [True]

    args = ("--username", "admin", "--password-stdin", "--revoke-api-tokens")
    assert await _run(monkeypatch, *args) == 0
    db_session.expire_all()
    assert (await db_session.execute(select(APIToken.is_active))).scalars().all() == [False]


async def test_a_token_that_a_restore_cleared_is_not_said_to_work_again(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """This command is the way back in after the restore of an "Exclude
    secrets" archive, and no token matches what such an archive holds (#6782)."""
    user = await _user(db_session, hashed_password=None)
    db_session.add(
        APIToken(
            name="t",
            token_hash=f"{SCRUBBED_DIGEST_PREFIX}{uuid.uuid4().hex}",
            prefix="sddi_abc",
            user_id=user.id,
            created_by_user_id=user.id,
        )
    )
    await db_session.commit()

    assert await _run(monkeypatch, "--username", "admin", "--password-stdin") == 0
    assert "API token" not in capsys.readouterr().out


async def test_a_deleted_admin_is_created_only_with_the_flag(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await _user(db_session, "carol")
    assert await _run(monkeypatch, "--username", "admin", "--password-stdin") == 2
    err = capsys.readouterr().err
    assert "--create" in err and "'carol'" in err
    assert await _audit_rows(db_session) == []

    args = ("--username", "admin", "--create", "--generate-password")
    assert await _run(monkeypatch, *args, stdin="") == 0
    out = capsys.readouterr().out
    (line,) = [x for x in out.splitlines() if x.startswith("Password (shown only now): ")]
    password = line.split(": ", 1)[1]

    status, body = await _login(client, "admin", password)
    assert status == 200, body
    assert body["force_password_change"] is True
    assert (await _reload(db_session)).is_superadmin
    (row,) = await _audit_rows(db_session)
    assert row.new_value == {"created": True}


async def test_without_a_name_it_lists_the_local_superadmins(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await _user(db_session, "carol", is_active=False)
    await _user(db_session, "dave", is_superadmin=False)
    await _user(db_session, "erin", auth_source="ldap", hashed_password=None)

    assert await _run(monkeypatch, "--generate-password") == 2
    err = capsys.readouterr().err
    assert "'carol'  (disabled)" in err
    assert "dave" not in err and "erin" not in err


@pytest.mark.parametrize("extra", [(), ("--create",)])
async def test_a_directory_account_is_refused(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: tuple[str, ...],
) -> None:
    await _user(db_session, "erin", auth_source="ldap", hashed_password=None, is_active=False)

    assert await _run(monkeypatch, "--username", "erin", "--password-stdin", *extra) == 2
    assert "directory account (ldap)" in capsys.readouterr().err
    user = await _reload(db_session, "erin")
    assert user.hashed_password is None and not user.is_active


@pytest.mark.parametrize(("stored", "asked"), [("Admin", "admin"), ("admin ", "admin")])
async def test_a_near_miss_is_named_and_no_twin_is_made(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stored: str,
    asked: str,
) -> None:
    await _user(db_session, stored)

    assert await _run(monkeypatch, "--username", asked, "--create", "--password-stdin") == 2
    assert repr(stored) in capsys.readouterr().err
    assert (await db_session.execute(select(User.username))).scalars().all() == [stored]
    # The exact name is taken as it is.
    assert await _run(monkeypatch, "--username", stored, "--password-stdin") == 0


@pytest.mark.parametrize(
    "argv",
    [
        ("--password", _NEW),
        (f"--password={_NEW}",),
        (f"--password-stdin={_NEW}",),
        (_NEW,),
    ],
)
async def test_a_password_argument_is_refused_and_not_echoed(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: tuple[str, ...],
) -> None:
    await _user(db_session)

    assert await _run(monkeypatch, "--username", "admin", *argv) == 2
    out = capsys.readouterr()
    assert _NEW not in out.out + out.err
    assert verify_password(_OLD, (await _reload(db_session)).hashed_password or "")


async def test_the_policy_applies_and_a_weak_password_changes_nothing(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await _user(db_session, failed_login_count=3)

    assert await _run(monkeypatch, "--username", "admin", "--password-stdin", stdin="abc\n") == 2
    assert "does not meet the policy" in capsys.readouterr().err
    user = await _reload(db_session)
    assert user.failed_login_count == 3
    assert verify_password(_OLD, user.hashed_password or "")


async def test_password_history_and_a_strict_policy(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_session.add(
        PlatformSettings(
            id=1,
            password_min_length=40,
            password_require_symbol=True,
            password_history_count=3,
        )
    )
    old = hash_password(_OLD)
    await _user(db_session, password_history_encrypted=push_history(old, None, 3))

    assert await _run(monkeypatch, "--username", "admin", "--generate-password", stdin="") == 0
    password = capsys.readouterr().out.split("shown only now): ")[1].splitlines()[0]
    row = await db_session.get(PlatformSettings, 1)
    assert validate(password, PasswordPolicy.from_row(row)).ok
    assert (await _login(client, "admin", password))[0] == 200


async def test_in_a_terminal_it_asks_twice(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _user(db_session)
    answers = iter([_NEW, _NEW + "x", _NEW, _NEW])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))

    assert await _run(monkeypatch, "--username", "admin", stdin="", tty=True) == 2
    assert await _run(monkeypatch, "--username", "admin", stdin="", tty=True) == 0
    assert (await _login(client, "admin", _NEW))[0] == 200


def _ctrl_c_at(prompt: str, answers: int) -> tuple[int, str, str]:
    """Run the command as an operator does, in a terminal, and interrupt it
    once at ``prompt``, after ``answers`` passwords typed."""
    ours, theirs = pty.openpty()
    child = subprocess.Popen(
        [sys.executable, "-m", "app.core.recover_admin", "--username", "admin"],
        stdin=theirs,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "DATABASE_URL": settings.database_url},
        start_new_session=True,
    )
    os.close(theirs)
    assert child.stderr is not None and child.stdout is not None
    said = ""
    try:
        for _ in range(answers):
            said += _until(child.stderr.fileno(), "New password: ")
            os.write(ours, f"{_NEW}\n".encode())
        said += _until(child.stderr.fileno(), prompt)
        child.send_signal(signal.SIGINT)
        out, err = child.communicate(timeout=30)
        return child.returncode, out.decode(), said + err.decode()
    finally:
        child.kill()
        child.wait()
        os.close(ours)


def _until(fd: int, wanted: str) -> str:
    seen = b""
    while wanted.encode() not in seen:
        ready, _, _ = io_select.select([fd], [], [], 60)
        assert ready, f"no {wanted!r} within a minute: {seen!r}"
        more = os.read(fd, 4096)
        assert more, f"ended before {wanted!r}: {seen!r}"
        seen += more
    return seen.decode()


@pytest.mark.parametrize(("prompt", "answers"), [("New password: ", 0), ("Again: ", 1)])
async def test_one_ctrl_c_cancels(db_session: AsyncSession, prompt: str, answers: int) -> None:
    await _user(db_session)

    code, out, err = await asyncio.to_thread(_ctrl_c_at, prompt, answers)

    assert (code, out) == (2, "")
    assert "Cancelled. Nothing was changed." in err
    assert "Traceback" not in err
    assert verify_password(_OLD, (await _reload(db_session)).hashed_password or "")


async def test_a_generated_password_is_not_among_log_lines(db_session: AsyncSession) -> None:
    await _user(db_session)
    done = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "app.core.recover_admin"]
        + ["--username", "admin", "--generate-password"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={**os.environ, "DATABASE_URL": settings.database_url},
    )
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[0] == "Recovered 'admin':"
    assert lines[-1].startswith("Password (shown only now): ")
    assert all(line.startswith("  ") for line in lines[1:-1]), done.stdout


async def test_without_a_terminal_it_must_be_told_where_the_password_is(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await _user(db_session)

    assert await _run(monkeypatch, "--username", "admin") == 2
    assert "--password-stdin or --generate-password" in capsys.readouterr().err
    assert await _run(monkeypatch, "--username", "admin", "--password-stdin", tty=True) == 2


async def test_a_schema_that_does_not_match_is_refused(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await _user(db_session)
    await db_session.execute(text("UPDATE alembic_version SET version_num = 'ffffffffffff'"))
    await db_session.commit()

    assert await _run(monkeypatch, "--username", "admin", "--password-stdin") == 1
    assert "schema does not match" in capsys.readouterr().err
    assert verify_password(_OLD, (await _reload(db_session)).hashed_password or "")


async def test_an_unreachable_database_is_said_plainly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(settings, "database_url", "postgresql+asyncpg://u:p@127.0.0.1:1/x")

    assert await _run(monkeypatch, "--username", "admin", "--password-stdin") == 1
    assert "database cannot be reached" in capsys.readouterr().err


def test_it_imports_on_its_own() -> None:
    """The suite has the whole app imported; a fresh interpreter does not."""
    done = subprocess.run(
        [sys.executable, "-m", "app.core.recover_admin", "--help"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert "--password-stdin" in done.stdout
