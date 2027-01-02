"""A slot switch to a release older than ``frrk8s.external`` (#5702).

1.1.0's supervisor writes ``metallb.frrk8s.external`` into the MetalLB
HelmChartConfig. 1.0.3's supervisor does not know the key and a merge cannot
delete it, and 1.0.3's chart refuses ``external: true`` in every
combination. So once such a switch is accepted the control plane tells the
supervisor to hold ``external`` false until the reboot.
"""

from __future__ import annotations

import hashlib
import os
import types
import uuid
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import slot as slot_api
from app.api.v1.appliance.supervisor import _frrk8s_external_hold
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.services.appliance import slot as slot_service
from app.services.appliance.ca import generate_session_token
from tests.test_schema_rollback import (  # noqa: F401
    OLD_RELEASE,
    _alembic_version,
    _rollback_env,
    _superadmin,
)


@pytest.fixture
def _hold_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    boot = tmp_path / "boot_id"
    boot.write_text("boot-1\n")
    monkeypatch.setattr(slot_service, "_BOOT_ID_FILE", boot)
    monkeypatch.setattr(slot_service, "_FRRK8S_HOLD_FILE", tmp_path / "hold")
    return boot


@pytest.mark.parametrize(
    ("version", "lacks"),
    [
        ("1.0.3", True),
        ("2026.09.04-1", True),
        ("1.1.0-soak.1", False),
        ("1.1.0-rc.1", False),
        ("1.1.0", False),
        ("1.2.0", False),
        (None, False),
        ("0.0.0-dev", False),
    ],
)
def test_which_releases_lack_frrk8s_external(version: str | None, lacks: bool) -> None:
    assert slot_service.release_lacks_frrk8s_external(version) is lacks


def test_the_hold_lasts_until_the_reboot(_hold_files: Path) -> None:
    assert slot_service.frrk8s_hold_active() is False
    slot_service.set_frrk8s_hold(True)
    assert slot_service.frrk8s_hold_active() is True
    slot_service.set_frrk8s_hold(True)  # idempotent
    assert slot_service.frrk8s_hold_active() is True
    _hold_files.write_text("boot-2\n")  # the reboot
    assert slot_service.frrk8s_hold_active() is False


def test_a_later_switch_to_a_newer_release_clears_the_hold(_hold_files: Path) -> None:
    slot_service.set_frrk8s_hold(True)
    slot_service.set_frrk8s_hold(False)
    slot_service.set_frrk8s_hold(False)
    assert slot_service.frrk8s_hold_active() is False


def _row(**kw: object) -> types.SimpleNamespace:
    base: dict[str, object] = {
        "current_slot": "slot_b",
        "slot_a_version": "1.0.3",
        "slot_b_version": "1.1.0",
        "desired_default_slot": None,
        "desired_next_boot_slot": None,
        "frrk8s_hold_boot_id": None,
        "desired_appliance_version": None,
        "durable_default": "slot_b",
    }
    base.update(kw)
    return types.SimpleNamespace(**base)


def test_the_heartbeat_holds_for_a_pending_switch_to_an_older_slot(_hold_files: Path) -> None:
    assert _frrk8s_external_hold(_row()) is False
    assert _frrk8s_external_hold(_row(desired_default_slot="slot_a")) is True
    assert _frrk8s_external_hold(_row(desired_next_boot_slot="slot_a")) is True
    # Committing the slot already running, or moving to a newer one, is not it.
    assert _frrk8s_external_hold(_row(desired_default_slot="slot_b")) is False
    assert (
        _frrk8s_external_hold(_row(current_slot="slot_a", desired_default_slot="slot_b")) is False
    )
    slot_service.set_frrk8s_hold(True)
    assert _frrk8s_external_hold(_row()) is True


@pytest.mark.asyncio
async def test_an_accepted_rollback_arms_the_hold(
    client: AsyncClient,
    db_session: AsyncSession,
    _rollback_env: list[str | None],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    holds: list[bool] = []
    monkeypatch.setattr(slot_api, "set_frrk8s_hold", holds.append)
    headers = await _superadmin(db_session)
    await db_session.commit()
    body = {"target_slot": "slot_a", "acknowledge_schema_rollback": True}
    r = await client.post("/api/v1/appliance/slot-upgrade/rollback", json=body, headers=headers)
    assert r.status_code == 202, r.text
    # slot_a is OLD_RELEASE (2026.09.04-1), which predates the key.
    assert OLD_RELEASE.startswith("2026")
    assert holds == [True]


@pytest.mark.asyncio
async def test_a_rollback_onto_the_running_slot_clears_the_hold(
    client: AsyncClient,
    db_session: AsyncSession,
    _rollback_env: list[str | None],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    holds: list[bool] = []
    monkeypatch.setattr(slot_api, "set_frrk8s_hold", holds.append)
    headers = await _superadmin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/appliance/slot-upgrade/rollback", json={"target_slot": "slot_b"}, headers=headers
    )
    assert r.status_code == 202, r.text
    assert holds == [False]


@pytest.mark.asyncio
async def test_a_new_apply_clears_a_hold_left_by_an_unrebooted_rollback(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    holds: list[bool] = []
    monkeypatch.setattr(slot_api, "set_frrk8s_hold", holds.append)
    monkeypatch.setattr(slot_api, "is_apply_in_flight", lambda: False)
    monkeypatch.setattr(slot_api, "schedule_apply", lambda *a, **k: None)
    headers = await _superadmin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/appliance/slot-upgrade/apply",
        json={"image_url": "https://example.com/slot.raw.xz"},
        headers=headers,
    )
    assert r.status_code == 202, r.text
    assert holds == [False]


# --- Fleet "Set as default" clears its desired slot BEFORE the reboot ------


async def _fleet_node(db: AsyncSession, **kw: object) -> tuple[Appliance, str]:
    token, token_hash = generate_session_token()
    der = os.urandom(32)
    row = Appliance(
        id=uuid.uuid4(),
        hostname="n1",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        session_token_hash=token_hash,
        **kw,
    )
    db.add(row)
    await db.commit()
    return row, token


async def _beat(
    client: AsyncClient, row: Appliance, token: str, boot: str, current: str, durable: str
) -> dict:
    r = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={
            "appliance_id": str(row.id),
            "session_token": token,
            "boot_id": boot,
            "current_slot": current,
            "durable_default": durable,
            "slot_a_version": "1.0.3",
            "slot_b_version": "1.1.0",
        },
    )
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_set_default_to_an_older_slot_holds_until_the_reboot(
    client: AsyncClient, db_session: AsyncSession, _hold_files: Path  # noqa: F811
) -> None:
    row, token = await _fleet_node(
        db_session,
        current_slot="slot_b",
        durable_default="slot_b",
        slot_a_version="1.0.3",
        slot_b_version="1.1.0",
        desired_default_slot="slot_a",
    )
    # The supervisor ran grub-set-default and reports it, still on boot b1.
    body = await _beat(client, row, token, "b1", "slot_b", "slot_a")
    assert body["desired_default_slot"] is None  # cleared before the reboot...
    assert body["metallb_hold_frrk8s_external"] is True  # ...the hold is not
    body = await _beat(client, row, token, "b1", "slot_b", "slot_a")
    assert body["metallb_hold_frrk8s_external"] is True
    # The reboot into 1.0.3 retires it.
    body = await _beat(client, row, token, "b2", "slot_a", "slot_a")
    assert body["metallb_hold_frrk8s_external"] is False


@pytest.mark.asyncio
async def test_an_upgrade_trial_boot_holds_until_it_is_committed(
    client: AsyncClient, db_session: AsyncSession, _hold_files: Path  # noqa: F811
) -> None:
    """#5708 — running 1.1.0 on trial, durable default still the 1.0.3 slot:
    a trial that is not committed reboots into 1.0.3, so the values stay as
    1.0.3 wrote them until the commit."""
    row, token = await _fleet_node(db_session, current_slot="slot_b", durable_default="slot_a")
    body = await _beat(client, row, token, "b1", "slot_b", "slot_a")
    assert body["metallb_hold_frrk8s_external"] is True
    # firstboot commits the slot: the durable default is the running slot.
    body = await _beat(client, row, token, "b1", "slot_b", "slot_b")
    assert body["metallb_hold_frrk8s_external"] is False


def test_the_heartbeat_holds_for_a_scheduled_older_image_and_a_trial() -> None:
    """#5708 — Schedule OS upgrade with an older image, and the trial boot."""
    assert _frrk8s_external_hold(_row(desired_appliance_version="1.0.3")) is True
    assert _frrk8s_external_hold(_row(desired_appliance_version="1.1.1")) is False
    assert _frrk8s_external_hold(_row(desired_appliance_version="weird")) is False
    # Trial of a newer slot over a fallback that predates the key.
    assert _frrk8s_external_hold(_row(durable_default="slot_a")) is True
    # Trial whose fallback knows the key: nothing to hold.
    assert _frrk8s_external_hold(_row(durable_default="slot_a", slot_a_version="1.1.0")) is False
    # Committed: grub's default is the running slot. Unknown state never holds.
    assert _frrk8s_external_hold(_row(durable_default="slot_b")) is False
    assert _frrk8s_external_hold(_row(durable_default=None)) is False
    assert _frrk8s_external_hold(_row(durable_default="slot_a", slot_a_version=None)) is False
    assert _frrk8s_external_hold(_row(durable_default="bogus")) is False


@pytest.mark.asyncio
async def test_schedule_upgrade_holds_for_an_older_image_and_drops_it_for_a_newer(
    client: AsyncClient,
    db_session: AsyncSession,
    _hold_files: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.test_schema_rollback import _appliance

    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=True)
    row.frrk8s_hold_boot_id = "b1"
    slot_service.set_frrk8s_hold(True)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/upgrade",
        json={
            "desired_appliance_version": "1.1.1",
            "desired_slot_image_url": "https://example.com/slot.raw.xz",
        },
        headers=headers,
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert row.frrk8s_hold_boot_id is None
    assert slot_service.frrk8s_hold_active() is False
    assert _frrk8s_external_hold(row) is False
    # An older image keeps the node held through the wanted version.
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/upgrade",
        json={
            "desired_appliance_version": "1.0.3",
            "desired_slot_image_url": "https://example.com/slot.raw.xz",
            "acknowledge_schema_rollback": True,
        },
        headers=headers,
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert _frrk8s_external_hold(row) is True


@pytest.mark.asyncio
async def test_pointing_the_default_back_at_the_running_slot_drops_the_hold(
    client: AsyncClient, db_session: AsyncSession, _hold_files: Path  # noqa: F811
) -> None:
    row, token = await _fleet_node(
        db_session, current_slot="slot_b", durable_default="slot_b", desired_default_slot="slot_a"
    )
    await _beat(client, row, token, "b1", "slot_b", "slot_a")
    # Operator changes their mind; grub-set-default back lands on the running slot.
    body = await _beat(client, row, token, "b1", "slot_b", "slot_b")
    assert body["metallb_hold_frrk8s_external"] is False


@pytest.mark.asyncio
async def test_committing_an_upgrade_trial_does_not_hold(
    client: AsyncClient, db_session: AsyncSession, _hold_files: Path  # noqa: F811
) -> None:
    """Commit = set-default to the slot already running: nothing to hold."""
    row, token = await _fleet_node(
        db_session,
        current_slot="slot_b",
        durable_default="slot_a",
        desired_default_slot="slot_b",
    )
    body = await _beat(client, row, token, "b1", "slot_b", "slot_b")
    assert body["desired_default_slot"] is None
    assert body["metallb_hold_frrk8s_external"] is False
    await db_session.refresh(row)
    assert row.frrk8s_hold_boot_id is None


@pytest.mark.asyncio
async def test_a_heartbeat_without_a_boot_id_never_arms_the_hold(
    client: AsyncClient, db_session: AsyncSession, _hold_files: Path  # noqa: F811
) -> None:
    row, token = await _fleet_node(
        db_session,
        current_slot="slot_b",
        durable_default="slot_b",
        slot_a_version="1.0.3",
        slot_b_version="1.1.0",
        desired_default_slot="slot_a",
    )
    r = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={
            "appliance_id": str(row.id),
            "session_token": token,
            "current_slot": "slot_b",
            "durable_default": "slot_a",
        },
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert row.frrk8s_hold_boot_id is None  # no boot to key it to; never stuck on
    assert row.desired_default_slot is None


# --- The two holds cross: each route retires the other's -------------------


@pytest.mark.asyncio
async def test_set_default_back_onto_the_running_slot_clears_a_rollback_hold(
    client: AsyncClient, db_session: AsyncSession, _hold_files: Path  # noqa: F811
) -> None:
    """A rollback arms the marker file; "Set as default" back must drop it."""
    from tests.test_schema_rollback import _appliance

    slot_service.set_frrk8s_hold(True)
    assert slot_service.frrk8s_hold_active() is True
    headers = await _superadmin(db_session)
    row = await _appliance(db_session, control_plane=True)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/appliance/appliances/{row.id}/set-default-slot",
        json={"slot": "slot_b"},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    assert slot_service.frrk8s_hold_active() is False
    await db_session.refresh(row)
    assert _frrk8s_external_hold(row) is False


@pytest.mark.asyncio
async def test_a_new_apply_clears_a_hold_left_by_a_fleet_set_default(
    client: AsyncClient,
    db_session: AsyncSession,
    _hold_files: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(slot_api, "is_apply_in_flight", lambda: False)
    monkeypatch.setattr(slot_api, "schedule_apply", lambda *a, **k: None)
    row, _token = await _fleet_node(
        db_session, current_slot="slot_b", durable_default="slot_a", frrk8s_hold_boot_id="b1"
    )
    headers = await _superadmin(db_session)
    await db_session.commit()
    r = await client.post(
        "/api/v1/appliance/slot-upgrade/apply",
        json={"image_url": "https://example.com/slot.raw.xz"},
        headers=headers,
    )
    assert r.status_code == 202, r.text
    await db_session.refresh(row)
    assert row.frrk8s_hold_boot_id is None
