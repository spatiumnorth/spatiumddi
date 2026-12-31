"""#6238 — ``/system/info`` says whether this node is writing an OS upgrade,
so the page's reboot question can; a state it cannot read is null, not "no"."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.appliance import slot


@pytest.fixture
def state_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(settings, "appliance_mode", True)
    path = tmp_path / "slot-upgrade-pending.state"
    monkeypatch.setattr(slot, "_STATE_FILE", path)
    monkeypatch.setattr(slot, "_TRIGGER_FILE", tmp_path / "slot-upgrade-pending")
    uptime = tmp_path / "uptime"
    uptime.write_text("86400.00 0.00\n")
    monkeypatch.setattr(slot, "_UPTIME_FILE", uptime)
    return path


def _stamp(age_seconds: int = 0) -> str:
    return (datetime.now(UTC) - timedelta(seconds=age_seconds)).isoformat()


def test_running_apply(state_file: Path) -> None:
    state_file.write_text(f"in-flight {_stamp()}\n")
    assert slot.apply_running() is True


def test_scheduled_apply_not_claimed_yet(state_file: Path) -> None:
    slot._TRIGGER_FILE.write_text("https://example.invalid/slot.raw.xz\n")
    assert slot.apply_running() is True


@pytest.mark.parametrize("word", ["done", "failed", "ready"])
def test_finished_apply(state_file: Path, word: str) -> None:
    state_file.write_text(f"{word} {_stamp()}\n")
    assert slot.apply_running() is False


def test_dead_apply_is_not_running(state_file: Path) -> None:
    state_file.write_text(f"in-flight {_stamp(3600)}\n")
    assert slot.apply_running() is False


def test_apply_cut_off_by_a_reboot_is_not_running(state_file: Path) -> None:
    """A power cut leaves the trigger and a fresh "in-flight" behind."""
    slot._TRIGGER_FILE.write_text("https://example.invalid/slot.raw.xz\n")
    os.utime(slot._TRIGGER_FILE, (0, 0))
    state_file.write_text(f"in-flight {_stamp(100)}\n")
    slot._UPTIME_FILE.write_text("30.00 0.00\n")
    assert slot.apply_running() is False
    slot._UPTIME_FILE.write_text("3600.00 0.00\n")
    assert slot.apply_running() is True


def test_never_upgraded(state_file: Path) -> None:
    assert slot.apply_running() is False


@pytest.mark.parametrize("content", ["", "\0\0\0\0", "something else"])
def test_unparseable_state_is_unknown(state_file: Path, content: str) -> None:
    state_file.write_text(content)
    assert slot.apply_running() is None


def test_unreadable_state_is_unknown(state_file: Path) -> None:
    state_file.mkdir()  # read_text raises OSError, also as root
    assert slot.apply_running() is None


def test_missing_release_state_dir_is_unknown(
    state_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(slot, "_STATE_FILE", state_file.parent / "gone" / "x.state")
    assert slot.apply_running() is None


async def test_info_carries_it(
    state_file: Path, client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        username="su6238",
        email="su6238@example.com",
        display_name="su6238",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    state_file.write_text(f"in-flight {_stamp()}\n")
    r = await client.get("/api/v1/appliance/system/info", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["upgrade_running"] is True
    state_file.write_text("")
    r = await client.get("/api/v1/appliance/system/info", headers=headers)
    assert r.json()["upgrade_running"] is None
