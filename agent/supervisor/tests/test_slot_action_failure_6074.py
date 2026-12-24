"""The supervisor reports a slot switch the host could not carry out (#6074)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from spatium_supervisor import appliance_state


@pytest.fixture()
def record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "slot-action-failure.json"
    monkeypatch.setattr(appliance_state, "_SLOT_ACTION_FAILURE_FILE", path)
    return path


def test_the_record_is_read_and_bounded(record: Path) -> None:
    record.write_text(
        json.dumps(
            {"action": "set-default", "slot": "slot_b", "at": "T", "reason": "x\x00" * 900}
        )
    )
    out = appliance_state.read_slot_action_failure()
    assert out is not None
    assert (out["action"], out["slot"], out["at"]) == ("set-default", "slot_b", "T")
    assert "\x00" not in out["reason"] and len(out["reason"]) <= 500


@pytest.mark.parametrize("content", [None, "{", "[]", "\x00\x00"])
def test_no_readable_record_reports_nothing(record: Path, content: str | None) -> None:
    if content is not None:
        record.write_text(content)
    assert appliance_state.read_slot_action_failure() is None


def test_the_heartbeat_state_carries_it(record: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record.write_text(json.dumps({"action": "set-default", "reason": "read-only"}))
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    state = appliance_state.collect()
    health = state["cluster_health"]
    assert health["slot_action_failure"] == {"action": "set-default", "reason": "read-only"}
