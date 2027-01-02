"""#7467 — an audit row says how the person who made the change signs in.

``AuditLog.auth_source`` defaults to ``local``, so a row that leaves it out
records a directory administrator as a local account, in the log and in what
is forwarded from it. The first test reads the source of every ``AuditLog``;
the others drive a few routes as an LDAP user.
"""

from __future__ import annotations

import ast
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pyotp
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.backup import BackupTarget
from app.services.backup import drill, restore_audit, runner
from app.services.mfa import (
    encrypt_recovery_codes,
    encrypt_secret,
    generate_recovery_codes,
    generate_secret,
)
from tests.conftest import _TestSessionLocal

APP = Path(__file__).resolve().parents[1] / "app"

# (file, function): why the row may name no source, or say "local".
ALLOWED = {
    # A code for a local account's second factor: only local accounts have one.
    ("api/v1/auth/router.py", "login_mfa"),
    # The verify job writes it, as "system"; nobody is signed in there.
    ("tasks/wol_scheduler.py", "_finalise_verify"),
    # The fields are built by run_backup_for_target, which sets the source;
    # the dict test below reads it there.
    ("services/backup/runner.py", "run_backup_for_target"),
    ("services/backup/runner.py", "_stamp_end_on_fresh_session"),
}


def _is_local(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value == "local"


def _offence(node: ast.AST) -> bool:
    """An ``AuditLog(...)``, or a dict of its fields, that names an actor and
    leaves the source to the column default or writes ``"local"``."""
    if isinstance(node, ast.Call):
        if getattr(node.func, "id", getattr(node.func, "attr", None)) != "AuditLog":
            return False
        fields = {k.arg: k.value for k in node.keywords}
        if "auth_source" in fields:
            return _is_local(fields["auth_source"])
        if None in fields:  # **kwargs: nothing to read here
            return True
        uid = fields.get("user_id")
        return uid is not None and not (isinstance(uid, ast.Constant) and uid.value is None)
    if isinstance(node, ast.Dict):
        fields = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
        if "user_display_name" not in fields or "user_id" not in fields:
            return False
        return "auth_source" not in fields or _is_local(fields["auth_source"])
    return False


def _offences(tree: ast.AST) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []

    def walk(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if _offence(node):
            found.append((function, node.lineno))  # type: ignore[attr-defined]
        for child in ast.iter_child_nodes(node):
            walk(child, function)

    walk(tree, "<module>")
    return found


def test_no_audit_row_of_a_person_is_left_as_local() -> None:
    bad, used = [], set()
    for path in sorted(APP.rglob("*.py")):
        name = path.relative_to(APP).as_posix()
        for function, line in _offences(ast.parse(path.read_text())):
            if (name, function) in ALLOWED:
                used.add((name, function))
            else:
                bad.append(f"app/{name}:{line} ({function})")
    assert not bad, "pass auth_source=<the acting user>.auth_source:\n" + "\n".join(bad)
    assert used == ALLOWED, f"no longer needed: {ALLOWED - used}"


@pytest.mark.parametrize(
    "source, expected",
    [
        ("AuditLog(user_id=u.id, action='x')", True),
        ("AuditLog(user_id=u.id, auth_source='local')", True),
        ("AuditLog(**fields)", True),
        ("AuditLog(user_id=u.id, auth_source=u.auth_source)", False),
        ("AuditLog(user_id=None, user_display_name='system')", False),
        ("{'user_id': a, 'user_display_name': b}", True),
    ],
)
def test_the_guard_sees_what_it_should(source: str, expected: bool) -> None:
    assert bool(_offences(ast.parse(source))) is expected


# ── as an LDAP administrator ─────────────────────────────────────


async def _ldap_admin(db: AsyncSession) -> tuple[User, dict[str, str], str]:
    user = User(
        username=f"dana-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Dana",
        hashed_password=None,
        is_superadmin=True,
        auth_source="ldap",
    )
    # Making an account or a destination is confirmed with a code (step-up).
    secret = generate_secret()
    user.totp_enabled = True
    user.totp_secret_encrypted = encrypt_secret(secret)
    user.recovery_codes_encrypted = encrypt_recovery_codes(generate_recovery_codes())
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}, secret


async def _sources(db: AsyncSession, user: User) -> dict[str, set[str]]:
    rows = await db.execute(
        select(AuditLog.action, AuditLog.resource_type, AuditLog.auth_source).where(
            AuditLog.user_id == user.id
        )
    )
    out: dict[str, set[str]] = {}
    for action, resource_type, source in rows.all():
        out.setdefault(f"{resource_type}:{action}", set()).add(source)
    return out


async def test_routes_record_the_directory_source(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    user, auth, secret = await _ldap_admin(db_session)
    name = uuid.uuid4().hex[:8]

    resp = await client.post(
        "/api/v1/users",
        headers=auth,
        json={
            "username": name,
            "email": f"{name}@example.com",
            "display_name": "New",
            "password": "Correct-Horse-Battery-7468!",
            "stepup_totp_code": pyotp.TOTP(secret).now(),
        },
    )
    assert resp.status_code == 201, resp.text
    resp = await client.post("/api/v1/alerts/evaluate", headers=auth)
    assert resp.status_code == 200, resp.text
    resp = await client.post(
        "/api/v1/backup/targets",
        headers=auth,
        json={
            "name": f"t-{name}",
            "kind": "local_volume",
            "config": {"path": str(tmp_path)},
            "passphrase": "correct-horse-battery",
            # A code works once: this one is the next step's.
            "stepup_totp_code": pyotp.TOTP(secret).at(int(time.time()) + 30),
        },
    )
    assert resp.status_code == 201, resp.text

    sources = await _sources(db_session, user)
    assert len(sources) >= 3, sources
    assert all(found == {"ldap"} for found in sources.values()), sources


async def test_run_now_and_a_failed_restore_record_the_directory_source(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Both rows are written below the route, which hands the source down.
    user, _, _ = await _ldap_admin(db_session)
    target = BackupTarget(
        name=f"t-{uuid.uuid4().hex[:8]}",
        kind="no-such-kind",
        config={},
        enabled=True,
        passphrase_encrypted=b"x",
    )
    db_session.add(target)
    await db_session.commit()

    await runner.run_backup_for_target(
        db_session,
        target=target,
        triggered_by="manual",
        actor_id=user.id,
        actor_display=user.username,
        actor_source=user.auth_source,
    )
    monkeypatch.setattr(restore_audit, "AsyncSessionLocal", _TestSessionLocal)
    await restore_audit.record_failed_restore(
        RuntimeError("boom"),
        user_id=user.id,
        username=user.username,
        auth_source=user.auth_source,
        resource_type="platform",
        resource_id="backup",
        resource_display="uploaded archive",
        source="upload",
        filename="a.spatium",
        archive_bytes=b"x",
    )

    sources = await _sources(db_session, user)
    assert len(sources) == 2, sources
    assert all(found == {"ldap"} for found in sources.values()), sources


async def test_wol_run_now_records_the_directory_source(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # Handed down three calls to the task's audit writer.
    user, auth, _ = await _ldap_admin(db_session)
    resp = await client.post(
        "/api/v1/wake-scheduler/schedules",
        headers=auth,
        json={
            "name": f"wol-{uuid.uuid4().hex[:8]}",
            "target_selector": {"mode": "address_tags", "tags": ["wake:none"]},
        },
    )
    assert resp.status_code == 201, resp.text
    resp = await client.post(
        f"/api/v1/wake-scheduler/schedules/{resp.json()['id']}/run-now", headers=auth
    )
    assert resp.status_code == 200, resp.text

    sources = await _sources(db_session, user)
    assert "wol_schedule:wol_schedule_skipped" in sources, sources
    assert all(found == {"ldap"} for found in sources.values()), sources


async def test_drill_and_stale_run_rows_record_the_directory_source(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user, auth, _ = await _ldap_admin(db_session)
    target = BackupTarget(
        name=f"t-{uuid.uuid4().hex[:8]}",
        kind="local_volume",
        config={"path": "/nowhere"},
        enabled=True,
        passphrase_encrypted=b"x",
    )
    db_session.add(target)
    await db_session.commit()

    async def _passed(*_a: object, **_kw: object) -> drill.DrillOutcome:
        return drill.DrillOutcome(state="passed")

    monkeypatch.setattr(drill, "_execute", _passed)
    resp = await client.post(f"/api/v1/backup/drills/run/{target.id}", headers=auth)
    assert resp.status_code == 200, resp.text

    await db_session.refresh(target)
    target.last_run_status = "in_progress"
    target.last_run_at = datetime.now(UTC) - timedelta(days=1)
    await db_session.commit()
    assert await runner.reap_stale_backup_run(
        db_session, target=target, actor_display=user.username, actor_source=user.auth_source
    )

    forwarded = (
        await db_session.execute(
            select(AuditLog.action, AuditLog.auth_source).where(
                AuditLog.user_display_name == user.username
            )
        )
    ).all()
    assert sorted(forwarded) == [
        ("backup_restore_drill", "ldap"),
        ("backup_target_run_failed", "ldap"),
    ]
