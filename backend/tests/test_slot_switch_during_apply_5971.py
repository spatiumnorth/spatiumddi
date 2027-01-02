"""A slot switch while the node's own slot apply is running (#5971).

The apply is writing the other slot, so making it the default or the next boot
is refused, and a switch the host has not taken when an upgrade is scheduled is
dropped rather than fired again later.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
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
async def test_switching_to_the_slot_being_written_is_refused(
    client: AsyncClient, db_session: AsyncSession, route: str, column: str
) -> None:
    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=False)
    row.current_slot = "slot_a"
    row.last_upgrade_state = "in-flight"
    row.last_upgrade_state_at = datetime.now(UTC)
    row.last_upgrade_progress = {"step": "writing"}
    await db_session.commit()
    url = f"/api/v1/appliance/appliances/{row.id}/{route}"

    body = {"slot": "slot_b", "acknowledge_schema_rollback": True}
    r = await client.post(url, json=body, headers=headers)
    assert r.status_code == 409, r.text
    await db_session.refresh(row)
    assert getattr(row, column) is None

    # The running slot is not being written.
    r = await client.post(url, json={**body, "slot": "slot_a"}, headers=headers)
    assert r.status_code == 200, r.text

    # Once the apply has staged the slot, switching to it is allowed again.
    row.last_upgrade_state = "done"
    row.last_upgrade_progress = {"step": "reboot-pending", "staged_boot_id": "b1"}
    await db_session.commit()
    r = await client.post(url, json=body, headers=headers)
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_scheduling_an_upgrade_drops_a_switch_to_the_slot_it_overwrites(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=False)
    row.current_slot = "slot_a"
    row.desired_default_slot = "slot_b"
    row.desired_next_boot_slot = "slot_b"
    await db_session.commit()
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/upgrade",
        json={
            "desired_appliance_version": "9.9.9",
            "desired_slot_image_url": "https://example.com/slot.raw.xz",
        },
        headers=headers,
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert row.desired_default_slot is None
    assert row.desired_next_boot_slot is None
    audit = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "appliance.upgrade_scheduled")
        )
    ).scalar_one()
    assert audit.new_value["dropped_slot_switch"] == {
        "desired_default_slot": "slot_b",
        "desired_next_boot_slot": "slot_b",
    }


@pytest.mark.asyncio
async def test_scheduling_an_upgrade_keeps_the_commit_of_a_trial(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=False)
    row.current_slot = "slot_a"
    row.desired_default_slot = "slot_a"
    await db_session.commit()
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/upgrade",
        json={
            "desired_appliance_version": "9.9.9",
            "desired_slot_image_url": "https://example.com/slot.raw.xz",
        },
        headers=headers,
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert row.desired_default_slot == "slot_a"


@pytest.mark.parametrize("stamp", ["stale", "absent"])
@pytest.mark.asyncio
async def test_a_dead_apply_does_not_lock_the_operator_out(
    client: AsyncClient, db_session: AsyncSession, stamp: str
) -> None:
    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=False)
    row.current_slot = "slot_a"
    row.last_upgrade_state = "in-flight"
    row.last_upgrade_state_at = (
        datetime.now(UTC) - timedelta(minutes=10) if stamp == "stale" else None
    )
    row.last_upgrade_progress = {"step": "writing"}
    await db_session.commit()
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/set-default-slot",
        json={"slot": "slot_b", "acknowledge_schema_rollback": True},
        headers=headers,
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(("slot", "kept"), [("slot_b", False), ("slot_a", True)])
@pytest.mark.asyncio
async def test_a_switch_that_beat_the_first_applying_report_is_dropped(
    client: AsyncClient, db_session: AsyncSession, slot: str, kept: bool
) -> None:
    """Accepted after the upgrade was scheduled, before the node reported its
    apply: left on the row it is fired again once the new image is in."""
    row, token = await _heartbeat_ready(db_session)
    row.current_slot = "slot_a"
    row.durable_default = "slot_b" if kept else "slot_a"
    row.desired_default_slot = slot
    await db_session.commit()
    r = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={
            "appliance_id": str(row.id),
            "session_token": token,
            "last_upgrade_state": "in-flight",
            "last_upgrade_state_at": datetime.now(UTC).isoformat(),
            "last_upgrade_progress": {"step": "downloading"},
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["desired_default_slot"] == (slot if kept else None)
    await db_session.refresh(row)
    assert row.desired_default_slot == (slot if kept else None)
    audits = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action == "appliance.slot_switch_superseded")
            )
        )
        .scalars()
        .all()
    )
    assert [a.new_value["dropped_slot_switch"] for a in audits] == (
        [] if kept else [{"desired_default_slot": "slot_b"}]
    )
