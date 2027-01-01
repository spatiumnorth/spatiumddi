"""A restore must not shut out the person restoring (#7376).

It brought back the archive's Web UI and SSH source restrictions whoever they
excluded. The settings pages check the caller's address before saving either.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services.backup import archive as archive_mod
from app.services.backup import restore as restore_mod
from app.services.backup.migrations import MigrationOutcome
from app.services.backup.rewrap import RewrapOutcome
from tests.conftest import _TestSessionLocal

_HERE = "192.0.2.10"
_THERE = ["198.51.100.0/24"]
_MINE = ["192.0.2.0/24"]
_OPEN: dict[str, Any] = {
    "web_ui_allowed_cidrs": [],
    "ssh_allowed_source_networks": [],
    "ssh_lockdown": False,
}


async def _settings(db: AsyncSession, **values: Any) -> None:
    row = await db.get(PlatformSettings, 1, populate_existing=True)
    if row is None:
        row = PlatformSettings(id=1)
        db.add(row)
    for name, value in {**_OPEN, **values}.items():
        setattr(row, name, value)
    await db.commit()


async def _restored(
    db: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    archive: dict[str, Any],
    address: str | None,
) -> tuple[dict[str, Any], list[str]]:
    """Through the real ``apply_backup_restore``, the replay stubbed to write
    the archive's restrictions. Returns what the install holds afterwards."""
    manifest = {"format_version": next(iter(restore_mod.SUPPORTED_FORMAT_VERSIONS))}

    async def _async(value: Any) -> Any:
        return value

    async def _replay(_dump_path: Any, _url: str) -> list[str]:
        async with _TestSessionLocal() as session:
            await _settings(session, **archive)
        return []

    stubs = {
        "extract_archive_members": lambda _b: (manifest, b"dump", "custom", b"enc"),
        "decrypt_secrets": lambda *_a, **_k: {},
        "schema_direction_error": lambda _v: None,
        "_write_pre_restore_safety_dump": lambda _db: _async(None),
        "maybe_upgrade_after_restore": lambda **_k: _async(
            MigrationOutcome(
                state="up_to_date", source_head=None, local_head=None, migrations_applied=[]
            )
        ),
        "rewrap_secrets": lambda **_k: _async(RewrapOutcome()),
        "_collect_post_restore_warnings": lambda _u: _async([]),
        "_run_pg_restore": _replay,
    }
    for name, stub in stubs.items():
        monkeypatch.setattr(restore_mod, name, stub)

    outcome = await restore_mod.apply_backup_restore(
        db,
        db_url=os.environ["DATABASE_URL"],
        archive_bytes=b"zip",
        passphrase="hunter2hunter2",
        confirmation_phrase=restore_mod.CONFIRM_PHRASE,
        restorer_ip=address,
    )
    async with _TestSessionLocal() as session:
        row = await session.get(PlatformSettings, 1)
        assert row is not None
        held = {name: getattr(row, name) for name in _OPEN}
    return held, [w for w in outcome.warnings if "source restriction" in w]


async def test_lists_that_would_shut_the_restorer_out_are_not_applied(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _settings(db_session, web_ui_allowed_cidrs=_MINE)

    held, warnings = await _restored(
        db_session,
        monkeypatch,
        {
            "web_ui_allowed_cidrs": _THERE,
            "ssh_allowed_source_networks": _THERE,
            "ssh_lockdown": True,
        },
        _HERE,
    )

    assert held == {**_OPEN, "web_ui_allowed_cidrs": _MINE}
    assert len(warnings) == 2
    assert all(_THERE[0] in w and _HERE in w for w in warnings)


async def test_lists_that_admit_the_restorer_come_back(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _settings(db_session)
    archive = {
        "web_ui_allowed_cidrs": _MINE,
        "ssh_allowed_source_networks": _MINE,
        "ssh_lockdown": True,
    }

    held, warnings = await _restored(db_session, monkeypatch, archive, _HERE)

    assert held == archive
    assert warnings == []


async def test_a_way_in_already_closed_to_the_restorer_is_restored_as_saved(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _settings(db_session, web_ui_allowed_cidrs=["203.0.113.0/24"])

    held, warnings = await _restored(
        db_session, monkeypatch, {"web_ui_allowed_cidrs": _THERE}, _HERE
    )

    assert held["web_ui_allowed_cidrs"] == _THERE
    assert warnings == []


@pytest.mark.parametrize("exclude_secrets", [False, True], ids=["custom", "plain"])
async def test_the_preview_says_so_before_the_restore(
    client: AsyncClient, db_session: AsyncSession, exclude_secrets: bool
) -> None:
    user = User(
        username=f"a-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        hashed_password=hash_password("Preview-pw-7376!"),
        auth_source="local",
        is_superadmin=True,
    )
    db_session.add(user)
    await _settings(
        db_session,
        web_ui_allowed_cidrs=_THERE,
        ssh_allowed_source_networks=_THERE,
        ssh_lockdown=True,
    )
    data, _ = await archive_mod.build_backup_archive(
        None,  # type: ignore[arg-type]
        passphrase="hunter2hunter2",
        exclude_secrets=exclude_secrets,
    )
    await _settings(db_session)

    response = await client.post(
        "/api/v1/backup/manifest-preview",
        files={"archive": ("a.zip", data, "application/zip")},
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
    )

    assert response.status_code == 200, response.text
    warnings = response.json()["access_warnings"]
    assert len(warnings) == 2
    assert all(_THERE[0] in w for w in warnings)
