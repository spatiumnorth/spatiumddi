"""The supervisor's half of automatic k3s certificate renewal (#5368).

The control plane decides WHICH node renews and when (one at a time, window,
back-off); the supervisor must only fire the host runner once per grant, only
on an appliance, and report the runner's verdict back.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from spatium_supervisor import appliance_state


@pytest.fixture()
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    paths = {
        "trigger": tmp_path / "k3s-cert-rotate-pending",
        "status": tmp_path / "k3s-cert-rotate-status",
        "fired": tmp_path / "k3s-cert-rotate-fired-grant",
    }
    monkeypatch.setattr(appliance_state, "_K3S_ROTATE_TRIGGER_FILE", paths["trigger"])
    monkeypatch.setattr(appliance_state, "_K3S_ROTATE_STATUS_SIDECAR", paths["status"])
    monkeypatch.setattr(appliance_state, "_K3S_ROTATE_FIRED_MARKER", paths["fired"])
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    return paths


def test_a_grant_writes_the_trigger_with_its_id(host: dict[str, Path]) -> None:
    assert appliance_state.maybe_fire_k3s_cert_rotate(1700000000) is True
    assert host["trigger"].read_text() == "1700000000\n"


def test_one_grant_fires_once_however_many_heartbeats_carry_it(host: dict[str, Path]) -> None:
    assert appliance_state.maybe_fire_k3s_cert_rotate(1700000000) is True
    host["trigger"].unlink()  # the runner consumed it (and failed, say)
    assert appliance_state.maybe_fire_k3s_cert_rotate(1700000000) is False
    assert not host["trigger"].exists()


def test_a_new_grant_after_a_back_off_fires_again(host: dict[str, Path]) -> None:
    assert appliance_state.maybe_fire_k3s_cert_rotate(1700000000) is True
    host["trigger"].unlink()
    assert appliance_state.maybe_fire_k3s_cert_rotate(1700021600) is True
    assert host["trigger"].read_text() == "1700021600\n"


@pytest.mark.parametrize("grant", [None, 0, -5, True])
def test_no_grant_no_trigger(host: dict[str, Path], grant: object) -> None:
    assert appliance_state.maybe_fire_k3s_cert_rotate(grant) is False  # type: ignore[arg-type]
    assert not host["trigger"].exists()


def test_never_fires_off_an_appliance(host: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "docker")
    assert appliance_state.maybe_fire_k3s_cert_rotate(1700000000) is False
    assert not host["trigger"].exists()


def test_reports_the_runner_verdict_with_its_grant(host: dict[str, Path]) -> None:
    assert appliance_state.read_k3s_cert_rotate_result() == {}
    host["status"].write_text("state=failed\ngrant=1700000000\nreason=rotate_failed\nat=x\n")
    assert appliance_state.read_k3s_cert_rotate_result() == {
        "k3s_cert_rotate_result": "failed",
        "k3s_cert_rotate_result_grant": 1700000000,
        "k3s_cert_rotate_error": "rotate_failed",
    }
    host["status"].write_text("state=ok\ngrant=1700000000\nreason=\nat=x\n")
    assert appliance_state.read_k3s_cert_rotate_result() == {
        "k3s_cert_rotate_result": "ok",
        "k3s_cert_rotate_result_grant": 1700000000,
    }


def test_an_unreadable_verdict_reports_nothing(host: dict[str, Path]) -> None:
    host["status"].write_text("state=failed\ngrant=not-a-number\n")
    assert appliance_state.read_k3s_cert_rotate_result() == {}
    host["status"].write_text("garbage")
    assert appliance_state.read_k3s_cert_rotate_result() == {}


def test_heartbeat_fires_the_grant_it_receives() -> None:
    """The response handler wires ``rotate_k3s_certs`` to the trigger."""
    src = (
        Path(__file__).resolve().parents[1] / "spatium_supervisor" / "heartbeat.py"
    ).read_text()
    assert 'body_out.get("rotate_k3s_certs")' in src
    assert "maybe_fire_k3s_cert_rotate(rotate_grant)" in src


@pytest.mark.parametrize("kind,expected", [("appliance", True), ("docker", False), ("k8s", False)])
def test_only_an_appliance_advertises_the_runner(
    monkeypatch: pytest.MonkeyPatch, kind: str, expected: bool
) -> None:
    """The control plane grants a renewal only to a node reporting this."""
    from spatium_supervisor import heartbeat

    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: kind)
    assert heartbeat._capabilities_payload()["k3s_cert_rotate"] is expected
