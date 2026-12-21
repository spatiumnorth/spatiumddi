"""The supervisor writes a file:// trigger only for the forms the runner and the
API accept (#5724). Same rows as appliance/tests/test_slot_upgrade_runner.py."""

from __future__ import annotations

from pathlib import Path

import pytest

from spatium_supervisor import appliance_state


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("file:///var/lib/img.raw.xz", True),
        ("FILE:///var/lib/img.raw.xz", True),
        ("file:///var/lib/my img.raw.xz", True),
        ("file://host/var/lib/img.raw.xz", False),
        ("file://img.raw.xz", False),
        ("file:/var/lib/img.raw.xz", False),
        ("file:///var/lib/my%20img.raw.xz", False),
    ],
)
def test_file_url_forms(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, url: str, ok: bool
) -> None:
    trigger = tmp_path / "slot-upgrade-pending"
    monkeypatch.setattr(appliance_state, "_TRIGGER_FILE", trigger)
    monkeypatch.setattr(appliance_state, "_FIRED_URL_MARKER", tmp_path / "fired")
    monkeypatch.setattr(appliance_state, "_HOST_SLOT_STATE", tmp_path / "state")
    monkeypatch.setattr(appliance_state, "_SLOT_UPGRADE_PROGRESS", tmp_path / "progress")
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "read_installed_version", lambda: "1.0.0")
    assert appliance_state.maybe_fire_fleet_upgrade("1.1.0", url + "#n1") is ok
    assert trigger.exists() is ok
