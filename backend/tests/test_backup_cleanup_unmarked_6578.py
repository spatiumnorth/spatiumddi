"""Cleaning up the backups that carry no owner tag (#6578).

Retention never deletes them, so an admin does, by name, from the archive
list. Real routes and the real local-volume driver over a temporary folder.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.backup import BackupTarget
from app.services.ai.tools.backup import (
    ListBackupArchivesArgs,
    list_backup_archives_at_target,
)
from app.services.backup import ownership, restore
from app.services.backup.targets import BackupDestinationError
from app.services.backup.targets.local_volume import LocalVolumeDestination

_OLD = [f"spatiumddi-backup-h-2020010{i}-000000-abc123.zip" for i in range(1, 5)]
_FOREIGN = "spatiumddi-backup-h-20200101-000000-abc123-own-0123456789abcdef.zip"
_DUMP = "pre-restore-20200101-000000-abc123.zip"


async def _user(db: AsyncSession, *, superadmin: bool = True) -> tuple[User, dict[str, str]]:
    name = "cleanup" if superadmin else "nobody"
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
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _target(db: AsyncSession, folder: Path, **kw: Any) -> BackupTarget:
    row = BackupTarget(
        name="t",
        kind="local_volume",
        config={"path": str(folder)},
        passphrase_encrypted=encrypt_str("passphrase-1234"),
        **kw,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row


def _plant(folder: Path, *names: str) -> None:
    for name in names:
        (folder / name).write_bytes(b"x")


async def _own_backup(db: AsyncSession, row: BackupTarget, folder: Path) -> str:
    tag = await ownership.target_tag(db, row.id)
    name = ownership.with_tag("spatiumddi-backup-h-20260101-000000-abc123.zip", tag)
    _plant(folder, name)
    return name


def _url(row: BackupTarget) -> str:
    return f"/api/v1/backup/targets/{row.id}/archives/delete-unmarked"


def _left(folder: Path) -> set[str]:
    return {p.name for p in folder.iterdir()}


def _outcomes(response: Any) -> dict[str, str]:
    assert response.status_code == 200, response.text
    return {r["filename"]: r["outcome"] for r in response.json()["results"]}


async def test_deletes_only_the_names_given_and_audits_them(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _user(db_session)
    row = await _target(db_session, tmp_path)
    own = await _own_backup(db_session, row, tmp_path)
    _plant(tmp_path, *_OLD[:3])
    listing = (
        await client.get(f"/api/v1/backup/targets/{row.id}/archives", headers=headers)
    ).json()
    seen = [a["filename"] for a in listing if a["unmarked"]]
    assert sorted(seen) == _OLD[:3]
    _plant(tmp_path, _OLD[3])  # appeared after the list was loaded

    r = await client.post(_url(row), json={"filenames": seen}, headers=headers)

    assert _outcomes(r) == {n: "deleted" for n in _OLD[:3]}
    assert _left(tmp_path) == {own, _OLD[3]}
    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action == "backup_archive_deleted")
            )
        )
        .scalars()
        .all()
    )
    assert sorted(a.new_value["filename"] for a in audit) == _OLD[:3]
    assert {a.result for a in audit} == {"success"}

    # A repeat is harmless.
    r = await client.post(_url(row), json={"filenames": seen}, headers=headers)
    assert _outcomes(r) == {n: "not_found" for n in _OLD[:3]}
    assert _left(tmp_path) == {own, _OLD[3]}


@pytest.mark.parametrize(
    "name", [_FOREIGN, _DUMP, "notes.txt", "other-backup.zip", "..", "a/spatiumddi-backup-x.zip"]
)
async def test_refuses_what_is_not_an_unmarked_backup(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path, name: str
) -> None:
    _, headers = await _user(db_session)
    row = await _target(db_session, tmp_path)
    own = await _own_backup(db_session, row, tmp_path)
    _plant(tmp_path, _FOREIGN, _DUMP, "notes.txt", "other-backup.zip", _OLD[0])

    r = await client.post(_url(row), json={"filenames": [name, _OLD[0], own]}, headers=headers)

    assert _outcomes(r) == {name: "refused", _OLD[0]: "deleted", own: "refused"}
    assert _left(tmp_path) == {own, _FOREIGN, _DUMP, "notes.txt", "other-backup.zip"}


async def test_refused_while_there_is_no_backup_of_its_own(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _user(db_session)
    row = await _target(db_session, tmp_path)
    _plant(tmp_path, _OLD[0], _FOREIGN)

    r = await client.post(_url(row), json={"filenames": [_OLD[0]]}, headers=headers)

    assert r.status_code == 409 and "Run a backup first" in r.json()["detail"]
    assert _left(tmp_path) == {_OLD[0], _FOREIGN}


async def test_refused_and_nothing_owned_while_the_identity_is_unreadable(
    client: AsyncClient,
    db_session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, headers = await _user(db_session)
    row = await _target(db_session, tmp_path)
    own = await _own_backup(db_session, row, tmp_path)
    _plant(tmp_path, _OLD[0], "pre-restore-20200101-000000-aaaaaa.zip")
    monkeypatch.setattr(ownership, "DATABASE_IDENTITY_SQL", "SELECT no_such_function()")

    listing = await client.get(_url(row).removesuffix("/delete-unmarked"), headers=headers)
    assert listing.status_code == 200, listing.text
    assert not any(a["retention_owned"] for a in listing.json())

    res = await client.post(_url(row), json={"filenames": [_OLD[0]]}, headers=headers)
    assert res.status_code == 409, res.text
    assert "pg_control_system" in res.json()["detail"]
    assert _OLD[0] in _left(tmp_path) and own in _left(tmp_path)


async def test_one_failing_delete_does_not_stop_the_rest(
    client: AsyncClient,
    db_session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, headers = await _user(db_session)
    row = await _target(db_session, tmp_path)
    await _own_backup(db_session, row, tmp_path)
    _plant(tmp_path, *_OLD[:3])
    real = LocalVolumeDestination.delete

    async def _delete(self: Any, *, config: dict[str, Any], filename: str) -> None:
        if filename == _OLD[0]:
            raise BackupDestinationError("share said no")
        if filename == _OLD[1]:
            raise RuntimeError("driver bug")
        await real(self, config=config, filename=filename)

    monkeypatch.setattr(LocalVolumeDestination, "delete", _delete)
    r = await client.post(_url(row), json={"filenames": _OLD[:3]}, headers=headers)

    assert _outcomes(r) == {_OLD[0]: "failed", _OLD[1]: "failed", _OLD[2]: "deleted"}
    assert "share said no" in r.json()["results"][0]["detail"]
    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action == "backup_archive_deleted")
            )
        )
        .scalars()
        .all()
    )
    assert sorted(a.result for a in audit) == ["failure", "failure", "success"]


async def test_guards_and_bounds(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    _, headers = await _user(db_session)
    _, other = await _user(db_session, superadmin=False)
    row = await _target(db_session, tmp_path)
    await _own_backup(db_session, row, tmp_path)
    _plant(tmp_path, _OLD[0])
    body = {"filenames": [_OLD[0]]}

    assert (await client.post(_url(row), json=body, headers=other)).status_code == 403
    for bad in ([], ["x"] * 101):
        r = await client.post(_url(row), json={"filenames": bad}, headers=headers)
        assert r.status_code == 422
    row.write_only = True
    await db_session.commit()
    r = await client.post(_url(row), json=body, headers=headers)
    assert r.status_code == 409 and "write-only" in r.json()["detail"]
    assert (tmp_path / _OLD[0]).exists()


async def test_copilot_reports_the_count(db_session: AsyncSession, tmp_path: Path) -> None:
    user, _ = await _user(db_session)
    row = await _target(db_session, tmp_path)
    await _own_backup(db_session, row, tmp_path)
    _plant(tmp_path, _OLD[0], _OLD[1], _FOREIGN, _DUMP)

    out = await list_backup_archives_at_target(
        db_session, user, ListBackupArchivesArgs(target="t", limit=1)
    )

    assert out["unmarked_count"] == 2 and out["count"] == 5


def test_restore_prunes_untagged_dumps_in_its_own_directory_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(restore, "PRE_RESTORE_DIR", tmp_path)
    untagged = [f"pre-restore-2020010{i}-000000-abc123.zip" for i in range(1, 6)]
    foreign = ownership.with_tag(untagged[0], "f" * 16)
    keep = ownership.with_tag("pre-restore-20260101-000000-abc123.zip", "a" * 16)
    _plant(tmp_path, *untagged, foreign, keep)

    restore._prune_pre_restore_safety_dumps(keep=tmp_path / keep)

    left = _left(tmp_path)
    assert {keep, foreign} <= left
    assert len(left - {keep, foreign}) == 2
