"""The snapshot the migrate step takes before ``alembic upgrade`` (#5101)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from app.services.backup import archive, pre_upgrade
from app.services.backup.archive import BackupArchiveError, read_backup_manifest


@pytest.fixture
def snap_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "backups" / "pre-upgrade"
    d.parent.mkdir()
    monkeypatch.setattr(pre_upgrade, "SNAPSHOT_DIR", d)
    monkeypatch.setattr(pre_upgrade.settings, "version", "1.0.2", raising=False)
    return d


def _heads(monkeypatch: pytest.MonkeyPatch, db: str | None, image: str = "bbb") -> None:
    async def _db() -> str | None:
        return db

    monkeypatch.setattr(pre_upgrade, "_database_head", _db)
    monkeypatch.setattr(pre_upgrade, "_image_head", lambda: (object(), image))
    monkeypatch.setattr(pre_upgrade, "_is_ancestor", lambda _s, a, d: True)


def _zips(d: Path) -> list[str]:
    return sorted(p.name for p in d.glob("pre-upgrade-*.zip"))


async def test_snapshot_taken_when_migration_pending(snap_dir, monkeypatch):
    _heads(monkeypatch, "aaa")
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert out["state"] == "ok"
    (name,) = _zips(snap_dir)
    assert name.startswith("pre-upgrade-aaa-") and name == out["snapshot"]
    # An ordinary backup archive the restore code reads, with both heads.
    manifest = read_backup_manifest((snap_dir / name).read_bytes())
    assert manifest["format"] == "spatiumddi-backup" and manifest["dump_format"] == "custom"
    info = manifest["pre_upgrade"]
    assert (info["from_head"], info["to_head"]) == ("aaa", "bbb")
    assert info["to_version"] == "1.0.2" and info["created_at"]
    assert "database.dump" in zipfile.ZipFile(snap_dir / name).namelist()
    assert (snap_dir / name).stat().st_mode & 0o777 == 0o600
    assert not list(snap_dir.glob(".*partial"))


@pytest.mark.parametrize("db_head, reason", [(None, "fresh database"), ("bbb", "already at head")])
async def test_no_snapshot_on_fresh_or_current_database(snap_dir, monkeypatch, db_head, reason):
    _heads(monkeypatch, db_head)
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert out["state"] == "skipped" and out["reason"] == reason
    assert _zips(snap_dir) == []


async def test_no_snapshot_without_a_persistent_mount(snap_dir, monkeypatch):
    _heads(monkeypatch, "aaa")
    out = await pre_upgrade.maybe_snapshot(snap_dir)  # tmp_path is no mountpoint
    assert out["state"] == "skipped" and "persistent mount" in out["reason"]


async def test_failure_is_recorded_and_does_not_raise(snap_dir, monkeypatch):
    _heads(monkeypatch, "aaa")

    async def boom(*_a, **_k):
        raise BackupArchiveError("pg_dump failed (exit 1): no space left on device")

    monkeypatch.setattr(archive, "_run_pg_dump", boom)
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert out["state"] == "failed" and "no space" in out["error"]
    assert _zips(snap_dir) == [] and not list(snap_dir.glob(".*partial"))
    pre_upgrade._record(snap_dir, out)
    assert json.loads((snap_dir / "status.json").read_text())["state"] == "failed"


async def test_previous_generation_pruned_only_after_success(snap_dir, monkeypatch):
    _heads(monkeypatch, "aaa")
    assert (await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False))["state"] == "ok"
    (first,) = _zips(snap_dir)

    # A newer upgrade whose snapshot fails keeps the old generation.
    monkeypatch.setattr(pre_upgrade.settings, "version", "1.0.3", raising=False)
    _heads(monkeypatch, "bbb", image="ccc")
    good = archive._run_pg_dump

    async def boom(*_a, **_k):
        raise BackupArchiveError("disk full")

    monkeypatch.setattr(archive, "_run_pg_dump", boom)
    assert (await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False))["state"] == "failed"
    assert _zips(snap_dir) == [first]

    # ...and a successful one replaces it, leaving exactly one.
    monkeypatch.setattr(archive, "_run_pg_dump", good)
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert out["state"] == "ok"
    assert _zips(snap_dir) == [out["snapshot"]] and out["snapshot"] != first


async def test_retry_of_same_migration_keeps_first_snapshot(snap_dir, monkeypatch):
    _heads(monkeypatch, "aaa")
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    pre_upgrade._record(snap_dir, out)
    _heads(monkeypatch, "mid")  # the first attempt got part way up the chain
    again = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert again["state"] == "skipped"
    assert _zips(snap_dir) == [out["snapshot"]]


async def test_from_version_and_read_status(snap_dir, monkeypatch):
    monkeypatch.setattr(pre_upgrade.settings, "version", "1.0.1", raising=False)
    _heads(monkeypatch, "bbb")  # an install already at head, run as 1.0.1
    pre_upgrade._record(snap_dir, await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False))
    monkeypatch.setattr(pre_upgrade.settings, "version", "1.0.2", raising=False)
    _heads(monkeypatch, "bbb", image="ccc")
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    pre_upgrade._record(snap_dir, out)
    assert out["from_version"] == "1.0.1"
    got = pre_upgrade.read_status(snap_dir)
    assert got["status"]["state"] == "ok"
    (snap,) = got["snapshots"]
    assert (snap["from_version"], snap["to_version"]) == ("1.0.1", "1.0.2")


async def test_api_reads_the_snapshot_superadmin_only(client, db_session, snap_dir, monkeypatch):
    from tests.test_backup_target_update_bounds import _headers

    _heads(monkeypatch, "aaa")
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    pre_upgrade._record(snap_dir, out)
    assert (await client.get("/api/v1/backup/pre-upgrade-snapshot")).status_code in (401, 403)
    headers = await _headers(db_session)
    res = await client.get("/api/v1/backup/pre-upgrade-snapshot", headers=headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"]["state"] == "ok"
    assert body["snapshots"][0]["from_head"] == "aaa"


async def test_secrets_enc_carries_no_keys_but_the_dump_is_whole(snap_dir, monkeypatch):
    """The passphrase is a fixed constant, so what it opens must not be a key."""
    from app.services.backup.crypto import decrypt_secrets

    monkeypatch.setattr(pre_upgrade.settings, "secret_key", "sentinel-secret-key-5101")
    monkeypatch.setattr(pre_upgrade.settings, "credential_encryption_key", "sentinel-cred-5101")
    _heads(monkeypatch, "aaa")
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert out["state"] == "ok"
    with zipfile.ZipFile(snap_dir / out["snapshot"]) as zf:
        payload = decrypt_secrets(zf.read("secrets.enc"), passphrase=pre_upgrade.PASSPHRASE)
        assert not any(b"sentinel-" in zf.read(n) for n in zf.namelist() if n != "secrets.enc")
        manifest = json.loads(zf.read("manifest.json"))
    assert "platform_secret_key" not in payload
    assert "platform_credential_encryption_key" not in payload
    assert "sentinel-" not in json.dumps(payload)
    # Whole, not scrubbed: a put-back needs the rows as they were.
    assert manifest["dump_format"] == "custom" and not manifest["secrets_excluded"]
    assert manifest["keys_omitted"] is True


async def test_retry_at_the_snapshot_head_snapshots_again(snap_dir, monkeypatch):
    """After a rollback put the database back (or the first revision failed),
    the head equals the snapshot's: a fresh copy, not a stale one kept."""
    _heads(monkeypatch, "aaa")
    first = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    pre_upgrade._record(snap_dir, first)
    again = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert again["state"] == "ok"
    assert _zips(snap_dir) == [again["snapshot"]]


async def test_retry_keeps_from_version(snap_dir, monkeypatch):
    monkeypatch.setattr(pre_upgrade.settings, "version", "1.0.1", raising=False)
    _heads(monkeypatch, "bbb")
    pre_upgrade._record(snap_dir, await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False))
    monkeypatch.setattr(pre_upgrade.settings, "version", "1.0.2", raising=False)
    _heads(monkeypatch, "bbb", image="ccc")
    first = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    pre_upgrade._record(snap_dir, first)
    retry = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert first["from_version"] == retry["from_version"] == "1.0.1"


async def test_stale_partial_file_is_removed(snap_dir, monkeypatch):
    _heads(monkeypatch, "aaa")
    snap_dir.mkdir()
    (snap_dir / ".pre-upgrade-old.zip.abc.partial").write_bytes(b"x")
    out = await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False)
    assert out["state"] == "ok" and not list(snap_dir.glob(".*partial"))


async def test_copilot_tool_is_superadmin_only(snap_dir, monkeypatch):
    from types import SimpleNamespace

    from app.services.ai.tools.backup import PreUpgradeSnapshotArgs, get_pre_upgrade_snapshot

    _heads(monkeypatch, "aaa")
    pre_upgrade._record(snap_dir, await pre_upgrade.maybe_snapshot(snap_dir, require_mount=False))
    plain = SimpleNamespace(is_active=True, is_superadmin=False, id=None, groups=[])
    denied = await get_pre_upgrade_snapshot(None, plain, PreUpgradeSnapshotArgs())  # type: ignore[arg-type]
    assert "error" in denied
    root = SimpleNamespace(is_active=True, is_superadmin=True, id=None, groups=[])
    ok = await get_pre_upgrade_snapshot(None, root, PreUpgradeSnapshotArgs())  # type: ignore[arg-type]
    assert ok["status"]["state"] == "ok" and ok["snapshots"][0]["from_head"] == "aaa"
