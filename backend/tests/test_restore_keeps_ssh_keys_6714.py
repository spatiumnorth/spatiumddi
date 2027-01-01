"""#6714: restoring an archive without SSH keys does not end key sign-in.

The key given to the installer is imported into the settings once, and the
settings are its only home from then on. A restore put the archive's settings
in their place: with an empty key list the appliances were told that SSH key
management is off, and each host wrote a two-line note over
``authorized_keys``. Nothing in the result said so.

Each case archives an install with the real ``pg_dump``, changes its keys, and
restores the archive over it.
"""

from __future__ import annotations

import base64
import shutil
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models.settings import PlatformSettings
from app.services.appliance.ssh import render_authorized_keys, ssh_bundle
from app.services.backup import host_intents, restore
from tests.test_backup_leaves_out_sections_6582 import (  # noqa: F401
    _PASS,
    _Install,
    _RequestSession,
    install,
)

_needs_pg_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)


def _key(name: str, comment: str = "") -> dict[str, str]:
    kind = b"ssh-ed25519"
    blob = len(kind).to_bytes(4, "big") + kind + (32).to_bytes(4, "big") + name.encode().ljust(32)
    return {
        "name": name,
        "public_key": f"ssh-ed25519 {base64.b64encode(blob).decode()}",
        "comment": comment,
    }


INSTALLER = _key("install-time key", "imported from ddi-1")
ALICE, BOB = _key("alice-laptop"), _key("bob-laptop")


async def _set_keys(db: AsyncSession, *keys: dict[str, str]) -> None:
    row = await db.get(PlatformSettings, 1, populate_existing=True)
    if row is None:
        row = PlatformSettings(id=1)
        db.add(row)
    row.ssh_authorized_keys = list(keys)
    await db.commit()


async def _hosts_get(url: str) -> tuple[list[str], dict[str, Any]]:
    """The names on the restored settings, and what the appliances are told."""
    engine = create_async_engine(url, poolclass=NullPool)
    try:
        async with AsyncSession(engine) as db:
            row = await db.get(PlatformSettings, 1)
            assert row is not None
            bundle = ssh_bundle(row)
            assert bundle["authorized_keys"] == render_authorized_keys(row)
            return [k["name"] for k in row.ssh_authorized_keys], bundle
    finally:
        await engine.dispose()


async def _restore(url: str, data: bytes, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> list[str]:
    async def _no_safety_dump(_db: object) -> None:
        return None

    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _no_safety_dump)
    outcome = await restore.apply_backup_restore(
        _RequestSession(),
        archive_bytes=data,
        passphrase=_PASS,
        confirmation_phrase=restore.CONFIRM_PHRASE,
        db_url=url,
        **kw,
    )
    return outcome.warnings


@_needs_pg_tools
@pytest.mark.parametrize(
    ("archived", "restored"),
    [
        ({}, {}),
        ({"exclude_secrets": True}, {}),
        ({}, {"sections": ["settings"]}),
        ({}, {"put_back": True}),
    ],
    ids=["custom", "plain", "selective", "pre-upgrade-snapshot"],
)
async def test_an_archive_without_keys_leaves_this_installs_own(
    install: _Install,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    archived: dict[str, Any],
    restored: dict[str, Any],
) -> None:
    await _set_keys(install.db)
    data = await install.archive(**archived)
    await _set_keys(install.db, INSTALLER, ALICE)
    await install.db.close()

    warnings = await _restore(install.url, data, monkeypatch, **restored)

    names, bundle = await _hosts_get(install.url)
    assert names == ["install-time key", "alice-laptop"]
    assert bundle["enabled"] is True and bundle["key_count"] == 2
    (said,) = [w for w in warnings if "SSH" in w]
    assert "holds no SSH keys" in said
    assert "install-time key (imported from ddi-1), alice-laptop" in said


@_needs_pg_tools
@pytest.mark.parametrize("sections", [None, ["settings"]], ids=["full", "selective"])
async def test_an_archives_own_keys_replace_this_installs_and_the_result_names_both(
    install: _Install,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    sections: list[str] | None,
) -> None:
    """Bob's key was removed after the backup, because the laptop was stolen."""
    await _set_keys(install.db, ALICE, BOB)
    data = await install.archive()
    await _set_keys(install.db, ALICE, INSTALLER)
    await install.db.close()

    warnings = await _restore(install.url, data, monkeypatch, sections=sections)

    assert (await _hosts_get(install.url))[0] == ["alice-laptop", "bob-laptop"]
    back, gone = [w for w in warnings if "SSH" in w]
    assert "bob-laptop" in back and "sign in on every appliance" in back
    assert "install-time key (imported from ddi-1)" in gone and "no longer sign in" in gone
    assert not any("alice-laptop" in w for w in warnings)


@_needs_pg_tools
async def test_nothing_is_said_when_the_keys_are_the_same(
    install: _Install, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    await _set_keys(install.db, ALICE)
    data = await install.archive()
    # The label and the note are not the key.
    await _set_keys(install.db, {**ALICE, "name": "alice", "comment": "new desk"})
    await install.db.close()

    warnings = await _restore(install.url, data, monkeypatch)

    assert (await _hosts_get(install.url))[0] == ["alice-laptop"]
    assert not any("SSH" in w for w in warnings)


@_needs_pg_tools
async def test_a_restore_of_other_sections_leaves_the_keys_alone(
    install: _Install, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    await _set_keys(install.db, BOB)
    data = await install.archive()
    await _set_keys(install.db, ALICE)
    await install.db.close()

    warnings = await _restore(install.url, data, monkeypatch, sections=["ipam"])

    assert (await _hosts_get(install.url))[0] == ["alice-laptop"]
    assert not any("SSH" in w for w in warnings)


@_needs_pg_tools
async def test_an_archive_that_cannot_take_them_is_restored_and_says_so(
    install: _Install, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """Its settings table is from before the key list."""
    await _set_keys(install.db)
    async with install.db.bind.begin() as conn:
        await conn.execute(text("ALTER TABLE platform_settings DROP COLUMN ssh_authorized_keys"))
    data = await install.archive()
    async with install.db.bind.begin() as conn:
        await conn.execute(
            text("ALTER TABLE platform_settings ADD COLUMN ssh_authorized_keys jsonb DEFAULT '[]'")
        )
    await _set_keys(install.db, ALICE)
    await install.db.close()

    warnings = await _restore(install.url, data, monkeypatch)

    (said,) = [w for w in warnings if "SSH" in w]
    assert "could not be kept" in said and "alice-laptop" in said


def test_a_long_list_is_cut_and_a_key_without_a_label_is_told_by_its_own() -> None:
    keys = [{**_key(f"k{i:02}"), "name": ""} for i in range(12)]
    keys[0]["public_key"] += " carol@desk"
    report = host_intents.ssh_key_warnings({"kept": True, "live": keys, "archive": []})
    assert len(report) == 1
    assert "carol@desk, SHA256:" in report[0]
    assert "(and 2 more)" in report[0]
