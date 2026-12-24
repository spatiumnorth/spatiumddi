"""Slot switches the control plane must not offer, or keep for too long.

* #6071 — a slot the node reports as ``incomplete`` (its image write did not
  finish) is refused as a default or trial target, and a pending switch to it
  is dropped.
* #6074 — an approval of the running trial is bound to that trial: kept while
  it runs, dropped once it ended, so it can never commit a later one.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.audit import AuditLog
from app.services.appliance import slot as slot_service
from tests.test_appliance_clear_upgrade import _heartbeat_ready
from tests.test_schema_rollback import _appliance, _superadmin


@pytest.mark.parametrize(
    ("route", "column"),
    [
        ("set-default-slot", "desired_default_slot"),
        ("set-next-boot", "desired_next_boot_slot"),
    ],
)
@pytest.mark.asyncio
async def test_an_incomplete_slot_is_refused(
    client: AsyncClient, db_session: AsyncSession, route: str, column: str
) -> None:
    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=False)
    row.current_slot = "slot_a"
    row.slot_b_version = "incomplete"
    await db_session.commit()

    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/{route}",
        json={"slot": "slot_b", "acknowledge_schema_rollback": True},
        headers=headers,
    )
    assert r.status_code == 409, r.text
    assert "did not complete" in r.json()["detail"]
    await db_session.refresh(row)
    assert getattr(row, column) is None


async def _beat(client: AsyncClient, row, token: str, **report) -> dict:
    r = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={"appliance_id": str(row.id), "session_token": token, **report},
    )
    assert r.status_code == 200, r.text
    return r.json()


async def _audits(db: AsyncSession, action: str) -> list[AuditLog]:
    return list((await db.execute(select(AuditLog).where(AuditLog.action == action))).scalars())


@pytest.mark.asyncio
async def test_a_pending_switch_to_an_incomplete_slot_is_dropped(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    row, token = await _heartbeat_ready(db_session)
    row.current_slot = "slot_a"
    row.durable_default = "slot_a"
    row.desired_default_slot = "slot_b"
    await db_session.commit()

    out = await _beat(client, row, token, slot_b_version="incomplete")

    assert out["desired_default_slot"] is None
    await db_session.refresh(row)
    assert row.slot_b_version == "incomplete"
    assert row.desired_default_slot is None
    assert len(await _audits(db_session, "appliance.slot_switch_superseded")) == 1


async def _approve_trial(client: AsyncClient, db: AsyncSession):
    """A node on a trial boot of slot_b, its operator approving it."""
    headers = await _superadmin(db)
    row, token = await _heartbeat_ready(db)
    row.current_slot = "slot_b"
    row.durable_default = "slot_a"
    row.is_trial_boot = True
    row.slot_b_version = "1.1.2"
    await db.commit()
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/set-default-slot",
        json={"slot": "slot_b", "acknowledge_schema_rollback": True},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    return row, token


_TRIAL = {"current_slot": "slot_b", "durable_default": "slot_a", "slot_b_version": "1.1.2"}


@pytest.mark.asyncio
async def test_an_approval_stays_pending_while_its_trial_runs(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    row, token = await _approve_trial(client, db_session)
    failure = {"action": "set-default", "slot": "slot_b", "reason": "read-only"}
    for _ in range(3):
        out = await _beat(
            client,
            row,
            token,
            boot_id="boot-1",
            cluster_health={"slot_action_failure": failure},
            **_TRIAL,
        )
        assert out["desired_default_slot"] == "slot_b"
    await db_session.refresh(row)
    assert row.cluster_health["slot_action_failure"] == failure

    # The node commits it: the request and its binding are gone.
    await _beat(client, row, token, boot_id="boot-1", **{**_TRIAL, "durable_default": "slot_b"})
    await db_session.refresh(row)
    assert row.desired_default_slot is None
    assert row.trial_approval is None


@pytest.mark.parametrize(
    "later",
    [
        # Rebooted: back on the durable default.
        {"boot_id": "boot-2", "current_slot": "slot_a"},
        # Another trial of the same slot, after a reboot.
        {"boot_id": "boot-2"},
        # The slot holds another release than the one approved.
        {"boot_id": "boot-1", "slot_b_version": "1.2.0"},
    ],
)
@pytest.mark.asyncio
async def test_an_approval_never_commits_a_different_trial(
    client: AsyncClient, db_session: AsyncSession, later: dict
) -> None:
    row, token = await _approve_trial(client, db_session)
    await _beat(client, row, token, boot_id="boot-1", **_TRIAL)

    out = await _beat(client, row, token, **{**_TRIAL, **later})

    assert out["desired_default_slot"] is None
    await db_session.refresh(row)
    assert row.desired_default_slot is None
    assert row.trial_approval is None
    assert len(await _audits(db_session, "appliance.trial_approval_expired")) == 1


@pytest.mark.asyncio
async def test_a_revert_that_is_not_a_trial_approval_is_kept_across_a_reboot(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    row, token = await _heartbeat_ready(db_session)
    row.desired_default_slot = "slot_b"
    await db_session.commit()
    report = {"current_slot": "slot_a", "durable_default": "slot_a"}

    await _beat(client, row, token, boot_id="boot-1", **report)
    out = await _beat(client, row, token, boot_id="boot-2", **report)

    assert out["desired_default_slot"] == "slot_b"


@pytest.mark.asyncio
async def test_a_local_rollback_onto_an_incomplete_slot_is_refused(
    client: AsyncClient, db_session: AsyncSession, monkeypatch, tmp_path: Path
) -> None:
    grubenv = tmp_path / "grubenv"
    grubenv.write_text("saved_entry=slot_a\n")
    versions = tmp_path / "slot-versions.json"
    versions.write_text('{"slot_a": "1.1.2", "slot_b": "incomplete"}')
    trigger = tmp_path / "slot-rollback-pending"
    monkeypatch.setattr(slot_service, "_GRUBENV", grubenv)
    monkeypatch.setattr(slot_service, "_SLOT_VERSIONS_FILE", versions)
    monkeypatch.setattr(slot_service, "_ROLLBACK_TRIGGER_FILE", trigger)
    monkeypatch.setattr(slot_service, "_TRIGGER_FILE", tmp_path / "apply-pending")
    monkeypatch.setattr(slot_service, "_STATE_FILE", tmp_path / "apply.state")
    monkeypatch.setattr(slot_service, "_current_slot_from_cmdline", lambda: "slot_a")
    monkeypatch.setattr(settings, "appliance_mode", True)
    headers = await _superadmin(db_session)
    await db_session.commit()

    r = await client.post(
        "/api/v1/appliance/slot-upgrade/rollback",
        json={"target_slot": None, "acknowledge_schema_rollback": True},
        headers=headers,
    )

    assert r.status_code == 409, r.text
    assert "did not complete" in r.json()["detail"]
    assert not trigger.exists()
