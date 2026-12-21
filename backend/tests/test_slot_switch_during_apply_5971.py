"""A slot switch while the node's own slot apply is running (#5971).

The apply is writing the other slot, so making it the default or the next boot
is refused, and a switch the host has not taken when an upgrade is scheduled is
dropped rather than fired again later.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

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
