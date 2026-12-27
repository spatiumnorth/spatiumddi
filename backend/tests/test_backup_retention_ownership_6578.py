"""Retention deletes only what this destination of this install made (#6578).

Real runner, real retention sweep, real drivers (a local folder, and a git
repository on disk as the remote one). Only the database dump is stood in for.
"Another install" is another ``SECRET_KEY``; a restore onto it keeps the
destination rows, ids included, which is what one row used under two keys is.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.backup import BackupTarget
from app.services.backup import archive, restore
from app.services.backup.runner import run_backup_for_target
from app.services.backup.targets import git_repo

_OLD = "spatiumddi-backup-oldhost-20200101-000000-abc123.zip"


@pytest.fixture(autouse=True)
def _fake_dump(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _head(_db: Any) -> str:
        return "abc"

    async def _dump(out_path: Path, **_kw: Any) -> None:
        out_path.write_bytes(b"dump")

    monkeypatch.setattr(archive, "_read_alembic_head", _head)
    monkeypatch.setattr(archive, "_run_pg_dump", _dump)
    monkeypatch.setattr(git_repo, "_ALLOW_LOCAL_URLS", True)


async def _target(
    db: AsyncSession, name: str, folder: Path, *, kind: str = "local_volume", **kw: Any
) -> BackupTarget:
    config = (
        {"path": str(folder)}
        if kind == "local_volume"
        else {"url": str(folder), "token": "unused-for-file"}
    )
    row = BackupTarget(
        name=name,
        kind=kind,
        config=config,
        passphrase_encrypted=encrypt_str("passphrase-1234"),
        **kw,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row


async def _run(db: AsyncSession, target: BackupTarget) -> dict[str, Any]:
    result = await run_backup_for_target(db, target=target, triggered_by="manual")
    assert result["success"], result
    return result


def _names(folder: Path) -> set[str]:
    return {p.name for p in folder.glob("*.zip")}


def _plant(folder: Path, name: str, *, age_days: int) -> None:
    path = folder / name
    path.write_bytes(b"x")
    then = time.time() - age_days * 86400
    os.utime(path, (then, then))


async def test_two_destinations_in_one_folder_keep_their_own(
    db_session: AsyncSession, tmp_path: Path
) -> None:
    monthly = await _target(db_session, "monthly", tmp_path, retention_keep_last_n=12)
    daily = await _target(db_session, "daily", tmp_path, retention_keep_last_n=2)

    kept = {(await _run(db_session, monthly))["filename"] for _ in range(3)}
    mine = [(await _run(db_session, daily))["filename"] for _ in range(3)]

    assert _names(tmp_path) == kept | set(mine[1:])


async def test_second_install_with_the_restored_rows_deletes_nothing_of_the_first(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = await _target(db_session, "shared", tmp_path, retention_keep_last_n=2)
    first = {(await _run(db_session, target))["filename"] for _ in range(2)}

    with monkeypatch.context() as second_install:
        second_install.setattr(settings, "secret_key", "another-install-" * 4)
        theirs = [await _run(db_session, target) for _ in range(3)]

    second = {r["filename"] for r in theirs[1:]}
    assert _names(tmp_path) == first | second
    assert theirs[-1]["kept_unowned"] == 2

    # Back on the first install (a restore there too): its own are still its own.
    third = (await _run(db_session, target))["filename"]
    assert len(_names(tmp_path) & (first | {third})) == 2
    assert second <= _names(tmp_path)


async def test_copied_secret_key_on_another_database_cluster_is_another_install(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.backup import ownership

    target = await _target(db_session, "shared", tmp_path, retention_keep_last_n=1)
    first = (await _run(db_session, target))["filename"]
    monkeypatch.setattr(ownership, "DATABASE_IDENTITY_SQL", "SELECT 'other-cluster'")
    second = (await _run(db_session, target))["filename"]

    assert _names(tmp_path) == {first, second}


async def test_unreadable_cluster_identity_deletes_nothing(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A restored copy with a copied ``.env``, on two servers that both cannot
    read their cluster's identity, would share any tag made from the key."""
    from app.services.backup import ownership

    monkeypatch.setattr(ownership, "DATABASE_IDENTITY_SQL", "SELECT no_such_function()")
    _plant(tmp_path, "pre-restore-20200101-000000-aaaaaa.zip", age_days=9)
    target = await _target(db_session, "t", tmp_path, retention_keep_last_n=1)
    first = (await _run(db_session, target))["filename"]
    second = await _run(db_session, target)

    assert "-own-" not in first
    assert second["deleted"] == 0
    assert _names(tmp_path) >= {first, second["filename"]}
    await db_session.refresh(target)
    assert target.last_run_status == "success"
    assert "pg_control_system" in (target.last_run_error or "")


async def test_identity_lost_after_tagged_backups_deletes_nothing(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.backup import ownership

    target = await _target(db_session, "t", tmp_path, retention_keep_last_n=1)
    first = (await _run(db_session, target))["filename"]
    _plant(tmp_path, _OLD, age_days=400)
    monkeypatch.setattr(ownership, "DATABASE_IDENTITY_SQL", "SELECT no_such_function()")
    last = (await _run(db_session, target))["filename"]

    assert _names(tmp_path) == {first, _OLD, last}


async def test_unreadable_identity_without_backup_retention_is_quiet(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.backup import ownership

    monkeypatch.setattr(ownership, "DATABASE_IDENTITY_SQL", "SELECT no_such_function()")
    dumps = {f"pre-restore-2020010{i}-000000-aaaaaa.zip" for i in range(1, 6)}
    for name in dumps:
        _plant(tmp_path, name, age_days=9)
    target = await _target(db_session, "t", tmp_path)
    name = (await _run(db_session, target))["filename"]

    assert _names(tmp_path) == dumps | {name}
    await db_session.refresh(target)
    assert target.last_run_error is None


async def test_another_database_on_the_same_server_is_another_install(
    db_session: AsyncSession,
) -> None:
    """A copy restored into a second database, with a copied ``.env``."""
    from sqlalchemy.ext.asyncio import AsyncSession as Session
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.services.backup import ownership

    engine = create_async_engine(db_session.bind.url.set(database="postgres"))
    try:
        async with Session(engine) as other:
            theirs = await ownership.database_identity(other)
    finally:
        await engine.dispose()

    mine = await ownership.database_identity(db_session)
    assert mine and theirs and mine != theirs


@pytest.mark.parametrize("retention", [{"retention_keep_last_n": 1}, {"retention_keep_days": 1}])
async def test_old_renamed_and_foreign_names_are_kept(
    db_session: AsyncSession, tmp_path: Path, retention: dict[str, int]
) -> None:
    unknown = {
        _OLD,
        "spatiumddi-backup-renamed-by-hand.zip",
        "spatiumddi-backup-h-20200101-000000-abc123-own-0000000000000000.zip",
        "pre-restore-20200101-000000-abc123.zip",
    }
    for name in unknown:
        _plant(tmp_path, name, age_days=400)
    for i in range(4):
        _plant(tmp_path, f"pre-restore-2020010{i + 2}-000000-abc123.zip", age_days=400)
        unknown.add(f"pre-restore-2020010{i + 2}-000000-abc123.zip")
    target = await _target(db_session, "t", tmp_path, **retention)
    first = (await _run(db_session, target))["filename"]
    # Make the first run's archive old enough for the age policy.
    then = time.time() - 5 * 86400
    os.utime(tmp_path / first, (then, then))

    result = await _run(db_session, target)

    assert result["deleted"] == 1
    assert result["kept_unowned"] == 3
    assert _names(tmp_path) == unknown | {result["filename"]}


async def test_keep_days_leaves_another_destinations_old_archives(
    db_session: AsyncSession, tmp_path: Path
) -> None:
    other = await _target(db_session, "yearly", tmp_path)
    theirs = (await _run(db_session, other))["filename"]
    then = time.time() - 90 * 86400
    os.utime(tmp_path / theirs, (then, then))
    target = await _target(db_session, "weekly", tmp_path, retention_keep_days=7)

    mine = (await _run(db_session, target))["filename"]

    assert _names(tmp_path) == {theirs, mine}


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")
@pytest.mark.parametrize("host", ["backup-host", "abcd12345678", "srv-20240101"])
async def test_remote_destination_shared_by_two(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    # A host name may end in what reads like the start of the archive's date.
    monkeypatch.setattr(archive.socket, "gethostname", lambda: host)
    remote = tmp_path / "remote.git"
    subprocess.run(
        ["git", "init", "-q", "--bare", "--initial-branch=main", str(remote)], check=True
    )
    a = await _target(db_session, "a", remote, kind="git", retention_keep_last_n=5)
    b = await _target(db_session, "b", remote, kind="git", retention_keep_last_n=1)

    of_a = {(await _run(db_session, a))["filename"] for _ in range(2)}
    of_b = [(await _run(db_session, b))["filename"]]
    # A git destination dates an archive by its name, to the second: two of one
    # second are equally old, and retention cannot tell which one is newer.
    second = int(time.time())
    while int(time.time()) == second:
        await asyncio.sleep(0.05)
    of_b.append((await _run(db_session, b))["filename"])

    listed = subprocess.run(
        ["git", "ls-tree", "--name-only", "main", "backups/"],
        cwd=remote,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    assert {n.removeprefix("backups/") for n in listed} == of_a | {of_b[1]}


@pytest.mark.usefixtures("backup_confirmed")
async def test_latest_download_and_listing_prefer_this_destinations_own(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path
) -> None:
    user = User(
        username="own6578",
        email="own6578@example.com",
        display_name="own6578",
        hashed_password=hash_password("password123"),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db_session.add(user)
    await db_session.flush()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    target = await _target(db_session, "mine", tmp_path, retention_keep_last_n=5)
    other = await _target(db_session, "neighbour", tmp_path)
    url = f"/api/v1/backup/targets/{target.id}/archives"

    # Nothing of its own yet: the newest of the place, as before.
    _plant(tmp_path, _OLD, age_days=1)
    r = await client.post(f"{url}/latest/download", headers=headers, json={})
    assert r.status_code == 200 and _OLD in r.headers["content-disposition"]

    mine = (await _run(db_session, target))["filename"]
    newer = (await _run(db_session, other))["filename"]
    then = time.time() + 60
    os.utime(tmp_path / newer, (then, then))

    r = await client.post(f"{url}/latest/download", headers=headers, json={})
    assert r.status_code == 200 and mine in r.headers["content-disposition"]
    listing = (await client.get(url, headers=headers)).json()
    assert {a["filename"]: a["retention_owned"] for a in listing} == {
        _OLD: False,
        mine: True,
        newer: False,
    }


async def test_restore_drill_takes_this_destinations_own(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.backup import drill

    target = await _target(db_session, "mine", tmp_path)
    mine = (await _run(db_session, target))["filename"]
    _plant(tmp_path, "spatiumddi-backup-neighbour-20990101-000000-abc123.zip", age_days=-1)

    async def _can(**_kw: Any) -> None:
        return None

    monkeypatch.setattr(drill, "preflight", _can)
    # The identity is the cluster's, so any database of it will do.
    outcome = await drill._execute(target, live_db_url=os.environ["DATABASE_URL"])

    available = next(a for a in outcome.assertions if a.name == "archive_available")
    assert available.detail.startswith(mine)


async def test_pre_restore_prune_leaves_other_installs_dumps(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(restore, "PRE_RESTORE_DIR", tmp_path)
    foreign = {f"pre-restore-2020010{i}-000000-abc123-own-{'f' * 16}.zip" for i in range(1, 6)}
    for name in foreign:
        _plant(tmp_path, name, age_days=400)

    mine = [await restore._write_pre_restore_safety_dump(db_session) for _ in range(5)]

    assert all(mine)
    left = _names(tmp_path)
    assert foreign <= left
    assert len(left - foreign) == 3


def test_created_at_of_a_tagged_name_is_still_read_from_the_name() -> None:
    """The git driver takes an archive's age from its name."""
    name = "spatiumddi-backup-h-20260101-120000-abc123-own-12345678901234ab.zip"
    match = git_repo._NAME_TS_RE.search(name)
    assert match is not None
    assert datetime.strptime("".join(match.groups()), "%Y%m%d%H%M%S").replace(
        tzinfo=UTC
    ) == datetime(2026, 1, 1, 12, tzinfo=UTC)


class _Bucket:
    """The S3 client calls the driver makes, over a dict."""

    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, datetime]] = {}

    def put_object(self, **kw: Any) -> None:
        self.objects[kw["Key"]] = (kw["Body"], datetime.now(UTC))

    def get_paginator(self, _op: str) -> _Bucket:
        return self

    def paginate(self, **kw: Any) -> list[dict[str, Any]]:
        return [
            {
                "Contents": [
                    {"Key": k, "Size": len(v[0]), "LastModified": v[1]}
                    for k, v in self.objects.items()
                    if k.startswith(kw["Prefix"])
                ]
            }
        ]

    def head_object(self, **_kw: Any) -> dict[str, Any]:
        return {}

    def delete_object(self, **kw: Any) -> None:
        self.objects.pop(kw["Key"], None)


async def test_two_installs_on_one_bucket_prefix(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.backup.targets import s3

    bucket = _Bucket()
    monkeypatch.setattr(s3, "_client", lambda _config: bucket)
    bucket.objects["p/" + _OLD] = (b"x", datetime(2020, 1, 1, tzinfo=UTC))
    target = BackupTarget(
        name="s3",
        kind="s3",
        config={
            "bucket": "b",
            "prefix": "p",
            "region": "us-east-1",
            "access_key_id": "k",
            "secret_access_key": "s",
        },
        passphrase_encrypted=encrypt_str("passphrase-1234"),
        retention_keep_last_n=2,
    )
    db_session.add(target)
    await db_session.commit()
    await db_session.refresh(target)

    first = [(await _run(db_session, target))["filename"] for _ in range(3)]
    with monkeypatch.context() as second_install:
        second_install.setattr(settings, "secret_key", "another-install-" * 4)
        second = [(await _run(db_session, target))["filename"] for _ in range(3)]

    assert set(bucket.objects) == {f"p/{n}" for n in [_OLD, *first[1:], *second[1:]]}


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")
async def test_keep_days_on_a_host_named_like_a_date(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read as of 2024, every archive but the newest was past any number of days."""
    monkeypatch.setattr(archive.socket, "gethostname", lambda: "srv-20240101")
    remote = tmp_path / "remote.git"
    subprocess.run(
        ["git", "init", "-q", "--bare", "--initial-branch=main", str(remote)], check=True
    )
    target = await _target(db_session, "t", remote, kind="git", retention_keep_days=30)

    results = [await _run(db_session, target) for _ in range(3)]

    assert [r["deleted"] for r in results] == [0, 0, 0]
