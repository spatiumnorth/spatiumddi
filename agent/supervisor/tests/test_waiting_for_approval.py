"""A node waiting for approval receives only its state, and changes nothing.

The control plane answers such a heartbeat with the appliance id, the state,
``long_poll`` and the console mode. The node may have run under an earlier
registration and still carry its applied host configuration: every one of
those planes has to stay as it is.
"""

from __future__ import annotations

import base64
import json
import types
import uuid
from pathlib import Path

import httpx
import pytest
import structlog

from spatium_supervisor import appliance_state, firewall_peer_audit
from spatium_supervisor import heartbeat as hb

RELEASE_STATE = "/var/lib/spatiumddi-host/release-state"
APPLIANCE_ID = uuid.uuid4()
KEY = "ssh-ed25519 {} installer@node".format(
    base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"k" * 32).decode()
)


def _waiting() -> dict[str, object]:
    return {
        "appliance_id": str(APPLIANCE_ID),
        "state": "pending_approval",
        "long_poll": False,
        "desired_console_mode": "dashboard",
    }


@pytest.fixture()
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every release-state file the supervisor knows, moved under ``tmp_path``."""
    release = tmp_path / "release-state"
    release.mkdir()
    for name, value in list(vars(appliance_state).items()):
        if isinstance(value, Path) and str(value).startswith(RELEASE_STATE + "/"):
            monkeypatch.setattr(appliance_state, name, release / value.name)
    monkeypatch.setattr(hb, "_NFT_TRIGGER_PATH", release / "firewall-pending")
    monkeypatch.setattr(hb, "_NFT_APPLIED_HASH_PATH", release / "firewall-applied-hash")
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "detect_appliance_variant", lambda: "appliance")
    monkeypatch.setattr(
        appliance_state,
        "collect",
        lambda: {"ssh_install_keys": appliance_state.read_ssh_install_keys()},
    )
    monkeypatch.setattr(appliance_state, "host_network_interfaces", list)
    monkeypatch.setattr(appliance_state, "read_node_ips", list)
    monkeypatch.setattr(appliance_state, "read_cluster_restore_state", lambda: (None, None))
    monkeypatch.setattr(firewall_peer_audit, "warn_on_peer_drift", lambda *a: None)
    monkeypatch.setattr(firewall_peer_audit, "local_node_is_etcd_member", lambda: False)
    monkeypatch.setattr(hb, "_watchdog_check_due", lambda: False)
    monkeypatch.setattr(hb, "_cached_role_health", None)
    monkeypatch.setattr(hb, "_run_role_lifecycle", lambda *a, **k: None)
    monkeypatch.setattr(hb, "record_shared_chart_hold", lambda *a: None)
    monkeypatch.setattr(hb, "probe_port_conflicts", dict)
    monkeypatch.setattr(hb, "_capabilities_payload", dict)
    monkeypatch.setattr(hb, "_effective_control_plane_url", lambda cfg: "http://cp.invalid")
    monkeypatch.setattr(hb, "load_cert", lambda d: None)
    return release


def _beat(release: Path, answer: dict[str, object]) -> dict:
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=answer)

    state_dir = release.parent / "state"
    state_dir.mkdir(exist_ok=True)
    cfg = types.SimpleNamespace(heartbeat_interval_seconds=30, state_dir=state_dir)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        hb.heartbeat_once(cfg, APPLIANCE_ID, "tok", None, client, structlog.get_logger())  # type: ignore[arg-type]
    return sent[-1]


def _snapshot(release: Path) -> dict[str, str]:
    return {p.name: p.read_text() for p in release.iterdir()}


def test_a_waiting_answer_changes_nothing_on_a_configured_node(host: Path) -> None:
    for name in (
        "snmp-config-hash",
        "ntp-config-hash",
        "lldp-config-hash",
        "syslog-config-hash",
        "ssh-config-hash",
        "resolver-config-hash",
        "apt-config-hash",
        "firewall-applied-hash",
        "removable-config-hash",
        "netif-config-hash",
        "tz-hash",
    ):
        (host / name).write_text("applied-before\n")
    before = _snapshot(host)

    _beat(host, _waiting())

    assert _snapshot(host) == before


def test_the_installer_key_is_reported_until_an_approved_answer_carries_it(
    host: Path,
) -> None:
    (host / "ssh-install-keys").write_text(KEY + "\n")

    for _ in range(2):
        assert _beat(host, _waiting())["ssh_install_keys"] == [KEY]
    assert not (host / "ssh-install-keys-ack").exists()

    approved = {
        **_waiting(),
        "state": "approved",
        "ssh_settings": {
            "enabled": True,
            "config_hash": "cd" * 32,
            "authorized_keys": KEY + "\n",
            "sshd_conf": "",
            "password_auth": True,
            "key_count": 1,
        },
    }
    assert _beat(host, approved)["ssh_install_keys"] == [KEY]
    assert (host / "ssh-install-keys-ack").exists()
    assert (host / "ssh-config-pending").exists()
    assert _beat(host, approved)["ssh_install_keys"] is None
