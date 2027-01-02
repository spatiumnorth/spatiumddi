"""A rollback the host cannot write is refused, and its failure is shown (#5713).

On a mirrored install that lost its first disk nothing is mounted at
/boot/efi, so grubenv cannot be read or written. POST /rollback answered 202
"scheduled" anyway and the host runner then failed (or, in the slot tool,
reported "done" having written nothing). The API now refuses while grubenv
cannot be read, and the slot status carries the runner's own verdict.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.appliance import slot


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Path]:
    grubenv = tmp_path / "grubenv"
    state = tmp_path / "slot-rollback-pending.state"
    trigger = tmp_path / "slot-rollback-pending"
    monkeypatch.setattr(slot, "_GRUBENV", grubenv)
    monkeypatch.setattr(slot, "_ROLLBACK_STATE_FILE", state)
    monkeypatch.setattr(slot, "_ROLLBACK_TRIGGER_FILE", trigger)
    monkeypatch.setattr(slot, "_STATE_FILE", tmp_path / "slot-upgrade-pending.state")
    monkeypatch.setattr(slot, "_TRIGGER_FILE", tmp_path / "slot-upgrade-pending")
    monkeypatch.setattr(settings, "appliance_mode", True)
    monkeypatch.setattr(slot, "_current_slot_from_cmdline", lambda: "slot_b")
    return {"grubenv": grubenv, "state": state, "trigger": trigger}


def test_can_rollback_is_false_when_grubenv_cannot_be_read(host: dict[str, Path]) -> None:
    # No grubenv at all: the ESP is not mounted.
    assert slot.can_rollback() is False


def test_can_rollback_is_false_when_grubenv_has_no_saved_entry(host: dict[str, Path]) -> None:
    host["grubenv"].write_text("# GRUB Environment Block\nspatium_verbose=0\n")
    assert slot.can_rollback() is False


def test_can_rollback_is_true_with_a_readable_default(host: dict[str, Path]) -> None:
    host["grubenv"].write_text("# GRUB Environment Block\nsaved_entry=slot_b\n")
    assert slot.can_rollback() is True


def test_status_reports_the_rollback_runners_verdict(host: dict[str, Path]) -> None:
    assert slot.get_slot_status().rollback_state is None
    host["state"].write_text("failed 2026-12-16T10:00:00+00:00\n")
    status = slot.get_slot_status()
    assert status.rollback_state == "failed"
    assert status.rollback_state_at == "2026-12-16T10:00:00+00:00"


def test_status_ignores_a_garbled_rollback_state(host: dict[str, Path]) -> None:
    host["state"].write_text("\x00\x00\x00")
    assert slot.get_slot_status().rollback_state is None


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test Admin",
        hashed_password=hash_password("test-pw-5713"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_rollback_is_refused_and_nothing_scheduled_without_grubenv(
    client: AsyncClient, db_session: AsyncSession, host: dict[str, Path]
) -> None:
    headers = await _superadmin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/appliance/slot-upgrade/rollback",
        json={"target_slot": None, "acknowledge_schema_rollback": True},
        headers=headers,
    )
    assert r.status_code == 409, r.text
    assert "grubenv" in r.json()["detail"]
    assert not host["trigger"].exists()


@pytest.mark.asyncio
async def test_status_endpoint_shows_the_rollback_failure(
    client: AsyncClient, db_session: AsyncSession, host: dict[str, Path]
) -> None:
    headers = await _superadmin(db_session)
    await db_session.commit()
    host["state"].write_text("failed 2026-12-16T10:00:00+00:00\n")
    r = await client.get("/api/v1/appliance/slot-upgrade", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["rollback_state"] == "failed"
