"""A slot switch to a release older than ``frrk8s.external`` (#5702).

1.1.0's supervisor writes ``metallb.frrk8s.external`` into the MetalLB
HelmChartConfig. 1.0.3's supervisor does not know the key and a merge cannot
delete it, and 1.0.3's chart refuses ``external: true`` in every
combination. So once such a switch is accepted the control plane tells the
supervisor to hold ``external`` false until the reboot.
"""

from __future__ import annotations

import types
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import slot as slot_api
from app.api.v1.appliance.supervisor import _frrk8s_external_hold
from app.services.appliance import slot as slot_service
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
