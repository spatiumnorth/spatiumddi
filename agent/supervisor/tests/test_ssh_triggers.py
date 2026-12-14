"""Supervisor SSH config-reload trigger writer + key-count reader (#157).

Covers the appliance-only gate, the payload shape (6 header lines + the two
concatenated bodies), hash-based idempotency, the host-side lockout-safety
refusal, and the ``read_ssh_key_count`` sidecar parser. The actual sshd
reload is the host-side runner (spatiumddi-ssh-reload).
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from spatium_supervisor import appliance_state


@pytest.fixture
def ssh_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(
        appliance_state, "_SSH_TRIGGER_FILE", tmp_path / "ssh-config-pending"
    )
    monkeypatch.setattr(
        appliance_state, "_SSH_HASH_SIDECAR", tmp_path / "ssh-config-hash"
    )
    monkeypatch.setattr(
        appliance_state, "_SSH_KEY_COUNT_SIDECAR", tmp_path / "ssh-key-count"
    )
    return tmp_path


_AUTH_KEYS = "# Managed by SpatiumDDI\nssh-ed25519 AAAA op@host\n"
_SSHD_CONF = "Port 2222\nPasswordAuthentication yes\nPermitRootLogin no\n"
_BLOCK = {
    "enabled": True,
    "config_hash": "abc123",
    "authorized_keys": _AUTH_KEYS,
    "sshd_conf": _SSHD_CONF,
    "ssh_port": 2222,
    "allowed_source_networks": ["10.0.0.0/24"],
    "password_auth": True,
    "key_count": 1,
}


def test_enabled_writes_payload(ssh_paths: Path) -> None:
    assert appliance_state.maybe_fire_ssh_reload(_BLOCK) is True
    body = (ssh_paths / "ssh-config-pending").read_text()
    lines = body.split("\n")
    assert lines[0] == "enabled"
    assert lines[1] == "abc123"
    assert lines[2] == "2222"
    assert json.loads(lines[3]) == ["10.0.0.0/24"]
    assert lines[4] == "1"  # password auth on
    ak_len = int(lines[5])
    # The header is 6 lines; the rest is authorized_keys ++ sshd_conf.
    rest = body.split("\n", 6)[6]
    assert rest.encode("utf-8")[:ak_len].decode("utf-8") == _AUTH_KEYS
    assert rest.encode("utf-8")[ak_len:].decode("utf-8") == _SSHD_CONF


def test_trigger_is_owner_only(ssh_paths: Path) -> None:
    # _fire_host_config writes secret-bearing payloads (here the sshd
    # config; for the APT/SNMP planes, mirror passwords + the SNMP
    # community) into the shared release-state dir, so the trigger
    # file must land 0o600 with no world-readable window (sec scanning #82).
    assert appliance_state.maybe_fire_ssh_reload(_BLOCK) is True
    mode = stat.S_IMODE((ssh_paths / "ssh-config-pending").stat().st_mode)
    assert mode == 0o600


def test_idempotent_until_consumed(ssh_paths: Path) -> None:
    assert appliance_state.maybe_fire_ssh_reload(_BLOCK) is True
    assert appliance_state.maybe_fire_ssh_reload(_BLOCK) is False


def test_hash_unchanged_does_not_fire(ssh_paths: Path) -> None:
    (ssh_paths / "ssh-config-hash").write_text("abc123\n")
    assert appliance_state.maybe_fire_ssh_reload(_BLOCK) is False
    assert not (ssh_paths / "ssh-config-pending").exists()


def test_lockout_payload_refused(ssh_paths: Path) -> None:
    # Password auth off + zero keys → host-side guard refuses to write.
    unsafe = {
        **_BLOCK,
        "config_hash": "deadbeef",
        "password_auth": False,
        "key_count": 0,
    }
    assert appliance_state.maybe_fire_ssh_reload(unsafe) is False
    assert not (ssh_paths / "ssh-config-pending").exists()


def test_disabled_block_fires_when_previously_applied(ssh_paths: Path) -> None:
    (ssh_paths / "ssh-config-hash").write_text("abc123\n")
    disabled = {
        "enabled": False,
        "config_hash": "",
        "authorized_keys": "",
        "sshd_conf": "",
        "ssh_port": 22,
        "allowed_source_networks": [],
        "password_auth": True,
        "key_count": 0,
    }
    assert appliance_state.maybe_fire_ssh_reload(disabled) is True
    body = (ssh_paths / "ssh-config-pending").read_text()
    assert body.split("\n")[0] == "disabled"


def test_non_appliance_no_op(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "docker")
    monkeypatch.setattr(
        appliance_state, "_SSH_TRIGGER_FILE", tmp_path / "ssh-config-pending"
    )
    assert appliance_state.maybe_fire_ssh_reload(_BLOCK) is False
    assert not (tmp_path / "ssh-config-pending").exists()


def test_read_ssh_key_count_parses_sidecar(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sidecar = tmp_path / "ssh-key-count"
    monkeypatch.setattr(appliance_state, "_SSH_KEY_COUNT_SIDECAR", sidecar)
    # Missing sidecar → None (backend leaves the column alone).
    assert appliance_state.read_ssh_key_count() is None
    sidecar.write_text("3\n")
    assert appliance_state.read_ssh_key_count() == 3
    sidecar.write_text("0\n")
    assert appliance_state.read_ssh_key_count() == 0
    # Garbage → None.
    sidecar.write_text("nope\n")
    assert appliance_state.read_ssh_key_count() is None


# ── #5486 — install-time keys ────────────────────────────────────────


def _key(comment: str = "admin@laptop", fill: bytes = b"\x00") -> str:
    import base64

    name = b"ssh-ed25519"
    blob = len(name).to_bytes(4, "big") + name + (32).to_bytes(4, "big") + fill * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + " " + comment


@pytest.fixture
def install_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    p = tmp_path / "ssh-install-keys"
    monkeypatch.setattr(appliance_state, "_SSH_INSTALL_KEYS_SIDECAR", p)
    monkeypatch.setattr(
        appliance_state, "_SSH_INSTALL_KEYS_ACK", tmp_path / "ssh-install-keys-ack", raising=False
    )
    return p


def test_read_install_keys_none_without_sidecar(install_keys: Path) -> None:
    assert appliance_state.read_ssh_install_keys() is None


def test_read_install_keys_parses_and_dedupes(install_keys: Path) -> None:
    k = _key()
    install_keys.write_text(f"# note\n{k}\n\n{k}\ngarbage\n")
    assert appliance_state.read_ssh_install_keys() == [k]


def test_read_install_keys_drops_option_prefixed_and_bad_lines(install_keys: Path) -> None:
    good = _key()
    install_keys.write_text(
        f'command="/bin/evil" {good}\nssh-ed25519 AAAA x\nssh-rsa {good.split()[1]} x\n{good}\n'
    )
    assert appliance_state.read_ssh_install_keys() == [good]


def test_read_install_keys_caps_count(install_keys: Path) -> None:
    install_keys.write_text("\n".join(_key(fill=bytes([i])) for i in range(40)) + "\n")
    assert len(appliance_state.read_ssh_install_keys() or []) == 32


def test_ack_writes_marker_only_when_bundle_carries_keys(install_keys: Path) -> None:
    k = _key()
    install_keys.write_text(k + "\n")
    ack = appliance_state._SSH_INSTALL_KEYS_ACK
    # A control plane that predates the import: key absent from the bundle.
    assert appliance_state.ack_ssh_install_keys({"authorized_keys": "# Managed\n"}) is False
    assert appliance_state.ack_ssh_install_keys(None) is False
    assert not ack.exists()
    carried = {"authorized_keys": f"# Managed\n{k}  # spatium:x\n"}
    assert appliance_state.ack_ssh_install_keys(carried) is True
    # The supervisor never unlinks the root-owned sidecar; it acknowledges it.
    assert install_keys.exists()
    import hashlib

    assert ack.read_text().strip() == hashlib.sha256(install_keys.read_bytes()).hexdigest()
    # Acknowledged content is no longer reported, heartbeat after heartbeat,
    # so a key the operator deletes in Settings is not merged again.
    for _ in range(3):
        assert appliance_state.read_ssh_install_keys() is None
        assert appliance_state.ack_ssh_install_keys(carried) is False


def test_ack_does_not_cover_newer_sidecar_content(install_keys: Path) -> None:
    k1, k2 = _key(fill=b"\x01"), _key(fill=b"\x02")
    install_keys.write_text(k1 + "\n")
    assert appliance_state.ack_ssh_install_keys({"authorized_keys": k1}) is True
    assert appliance_state.read_ssh_install_keys() is None
    install_keys.write_text(k2 + "\n")
    assert appliance_state.read_ssh_install_keys() == [k2]


def test_unreadable_sidecar_is_logged_not_swallowed(
    install_keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_keys.write_text(_key() + "\n")
    events: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        appliance_state.log, "warning", lambda event, **kw: events.append((event, kw))
    )
    real = Path.read_bytes

    def deny(self: Path) -> bytes:
        if self == install_keys:
            raise PermissionError(13, "Permission denied")
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", deny)
    assert appliance_state.read_ssh_install_keys() is None
    assert events and events[0][0] == "supervisor.ssh.install_keys_unreadable"
    assert "Permission denied" in events[0][1]["error"]


def test_ack_failure_is_logged(install_keys: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    k = _key()
    install_keys.write_text(k + "\n")
    events: list[str] = []
    monkeypatch.setattr(appliance_state.log, "warning", lambda event, **kw: events.append(event))
    monkeypatch.setattr(
        appliance_state, "_SSH_INSTALL_KEYS_ACK", install_keys.parent / "missing-dir" / "ack"
    )
    assert appliance_state.ack_ssh_install_keys({"authorized_keys": k}) is False
    assert events == ["supervisor.ssh.install_keys_ack_failed"]


def test_ack_covers_the_bytes_that_were_checked(
    install_keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sidecar rewritten after the keys were checked against the bundle must
    not be acknowledged: the ack names the digest of what was read and checked,
    so the newer capture is still reported."""
    import hashlib

    k1, k2 = _key(fill=b"\x01"), _key(fill=b"\x02")
    install_keys.write_text(k1 + "\n")
    first = install_keys.read_bytes()
    real = Path.read_bytes

    def rewrite_after_read(self: Path) -> bytes:
        data = real(self)
        if self == install_keys:
            install_keys.write_text(k2 + "\n")
        return data

    monkeypatch.setattr(Path, "read_bytes", rewrite_after_read)
    assert appliance_state.ack_ssh_install_keys({"authorized_keys": k1}) is True
    monkeypatch.setattr(Path, "read_bytes", real)
    ack = appliance_state._SSH_INSTALL_KEYS_ACK
    assert ack.read_text().strip() == hashlib.sha256(first).hexdigest()
    assert appliance_state.read_ssh_install_keys() == [k2]
