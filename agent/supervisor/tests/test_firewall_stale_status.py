"""#5533 — a refused line, once removed, must not leave the node on a stale error.

The runner writes the applied hash only after a good load, so after a refused
body is removed the desired body hashes equal to the applied one. The hash
short-circuit then never fires and ``error:dry-run-post`` stayed forever. Both
enforcement modes re-fire once when the hash matches but the status is not ok.
"""

from __future__ import annotations

import hashlib
import os

import pytest
import structlog

from spatium_supervisor import appliance_state, heartbeat


@pytest.fixture
def fw(monkeypatch: pytest.MonkeyPatch, tmp_path):
    trigger = tmp_path / "firewall-pending"
    applied = tmp_path / "firewall-applied-hash"
    status = tmp_path / "firewall-applied-status"
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "_FIREWALL_TRIGGER_FILE", trigger)
    monkeypatch.setattr(appliance_state, "_FIREWALL_APPLIED_HASH_SIDECAR", applied)
    monkeypatch.setattr(appliance_state, "_FIREWALL_APPLIED_STATUS_SIDECAR", status)
    monkeypatch.setattr(
        appliance_state, "_FIREWALL_REFUSAL_SIDECAR", tmp_path / "firewall-refused"
    )
    monkeypatch.setattr(heartbeat, "_NFT_TRIGGER_PATH", trigger)
    monkeypatch.setattr(heartbeat, "_NFT_APPLIED_HASH_PATH", applied)
    # #5534 — never read the real host's drop-in dir; "not mounted" by default.
    monkeypatch.setattr(appliance_state, "_HOST_NFTABLES_DROPIN_DIR", tmp_path / "unmounted")
    return trigger, applied, status


def _bundle(body: str = "tcp dport 22 accept\n") -> dict:
    return {
        "enabled": True,
        "config_hash": hashlib.sha256(body.encode()).hexdigest(),
        "firewall_conf": body,
    }


def _runner_consumes(trigger) -> None:
    """The runner rm's the trigger whether it succeeds or fails."""
    trigger.unlink()


# ── enforcement on: maybe_fire_firewall_reload ──────────────────────────────


def test_on_stale_error_with_matching_hash_refires_once(fw) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("error:dry-run-post\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is True
    assert trigger.read_text() == f"{b['config_hash']}\n{b['firewall_conf']}"


def test_on_ok_with_matching_hash_does_not_fire(fw) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("ok\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    assert not trigger.exists()


def test_on_missing_status_does_not_fire(fw) -> None:
    trigger, applied, _ = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    assert not trigger.exists()


def test_on_a_refire_that_fails_again_does_not_loop(fw) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("error:dry-run-post\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is True
    _runner_consumes(trigger)  # runner failed again: same status, same hash
    for _ in range(5):
        assert appliance_state.maybe_fire_firewall_reload(b) is False
    assert not trigger.exists()


def test_on_a_new_failure_after_recovery_refires_again(fw) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("error:dry-run-post\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is True
    _runner_consumes(trigger)
    status.write_text("ok\n")  # the re-fire landed
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    status.write_text("error:dry-run-post\n")  # a later refusal
    assert appliance_state.maybe_fire_firewall_reload(b) is True


def test_on_does_not_stack_on_an_unconsumed_trigger(fw) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("error:apply\n")
    trigger.write_text("pending\n")
    appliance_state.record_trigger_boot(trigger)  # written in this boot (#6298)
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    assert trigger.read_text() == "pending\n"


# ── enforcement off: the in-pod renderer path ───────────────────────────────


def _off_body(fw, monkeypatch) -> str:
    """Render once (writes the trigger) and hand back the body it wrote."""
    trigger, _, _ = fw
    monkeypatch.setattr(appliance_state, "read_node_ips", lambda: ["192.0.2.10"])
    heartbeat._maybe_apply_firewall(
        {"roles": ["dns_bind9"]}, structlog.get_logger("t"), []
    )
    text = trigger.read_text()
    trigger.unlink()
    return text.split("\n", 1)[0]


def test_off_stale_error_with_matching_hash_refires_once(fw, monkeypatch) -> None:
    trigger, applied, status = fw
    h = _off_body(fw, monkeypatch)
    applied.write_text(h + "\n")
    status.write_text("error:dry-run-post\n")
    heartbeat._maybe_apply_firewall(
        {"roles": ["dns_bind9"]}, structlog.get_logger("t"), []
    )
    assert trigger.exists() and trigger.read_text().startswith(h + "\n")
    _runner_consumes(trigger)  # fails again, same status: no loop
    for _ in range(3):
        heartbeat._maybe_apply_firewall(
            {"roles": ["dns_bind9"]}, structlog.get_logger("t"), []
        )
    assert not trigger.exists()


def test_off_ok_with_matching_hash_does_not_fire(fw, monkeypatch) -> None:
    trigger, applied, status = fw
    h = _off_body(fw, monkeypatch)
    applied.write_text(h + "\n")
    status.write_text("ok\n")
    heartbeat._maybe_apply_firewall(
        {"roles": ["dns_bind9"]}, structlog.get_logger("t"), []
    )
    assert not trigger.exists()


def test_on_unwritable_marker_still_reports_the_fire(fw, monkeypatch) -> None:
    """The trigger is out even if the loop-guard marker cannot be written."""
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("error:dry-run-post\n")
    marker = trigger.with_name(trigger.name + ".repair-fired")
    marker.mkdir()  # write_text on a directory raises OSError
    assert appliance_state.maybe_fire_firewall_reload(b) is True
    assert trigger.exists()


# ── #5534 — a hand-deleted spatium-role.nft ─────────────────────────────────


@pytest.fixture
def dropins(fw, monkeypatch: pytest.MonkeyPatch, tmp_path):
    d = tmp_path / "nftables.d"
    d.mkdir()
    monkeypatch.setattr(appliance_state, "_HOST_NFTABLES_DROPIN_DIR", d)
    return d


def test_missing_role_dropin_refires_once_with_status_ok(fw, dropins) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("ok\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is True
    assert trigger.read_text() == f"{b['config_hash']}\n{b['firewall_conf']}"
    _runner_consumes(trigger)  # runner failed to bring the file back
    for _ in range(5):
        assert appliance_state.maybe_fire_firewall_reload(b) is False


def test_present_role_dropin_does_not_fire(fw, dropins) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("ok\n")
    (dropins / "spatium-role.nft").write_text("x\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    assert not trigger.exists()


def test_unmounted_dropin_dir_is_not_read_as_missing(fw, monkeypatch, tmp_path) -> None:
    trigger, applied, status = fw
    monkeypatch.setattr(appliance_state, "_HOST_NFTABLES_DROPIN_DIR", tmp_path / "nope")
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("ok\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    assert not trigger.exists()


def test_off_missing_role_dropin_refires_once(fw, dropins, monkeypatch) -> None:
    trigger, applied, status = fw
    h = _off_body(fw, monkeypatch)
    applied.write_text(h + "\n")
    status.write_text("ok\n")
    heartbeat._maybe_apply_firewall(
        {"roles": ["dns_bind9"]}, structlog.get_logger("t"), []
    )
    assert trigger.exists() and trigger.read_text().startswith(h + "\n")
    _runner_consumes(trigger)
    heartbeat._maybe_apply_firewall(
        {"roles": ["dns_bind9"]}, structlog.get_logger("t"), []
    )
    assert not trigger.exists()


def test_restored_role_dropin_clears_marker_so_a_later_delete_refires(fw, dropins) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("ok\n")
    assert appliance_state.maybe_fire_firewall_reload(b) is True
    _runner_consumes(trigger)
    (dropins / "spatium-role.nft").write_text("x\n")  # the re-apply put it back
    assert appliance_state.maybe_fire_firewall_reload(b) is False
    (dropins / "spatium-role.nft").unlink()  # deleted by hand again
    assert appliance_state.maybe_fire_firewall_reload(b) is True


def test_unsearchable_dropin_dir_is_not_read_as_missing(fw, dropins) -> None:
    trigger, applied, status = fw
    b = _bundle()
    applied.write_text(b["config_hash"] + "\n")
    status.write_text("ok\n")
    dropins.chmod(0)
    try:
        if os.access(dropins, os.X_OK):
            pytest.skip("running as root: permissions are not enforced")
        assert appliance_state.maybe_fire_firewall_reload(b) is False
        assert not trigger.exists()
    finally:
        dropins.chmod(0o755)
