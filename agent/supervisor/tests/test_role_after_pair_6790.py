"""The supervisor still knows its role after ``spatium-pair`` (#6790).

``spatium-pair`` rewrites ``role-config`` 0600 root, and the supervisor does
not run as root, so it reported no role and a Fleet row made after pairing had
none. These tests run the shipped ``spatium-pair`` and the image's entrypoint
(their tools stubbed, their paths moved under a temp root), then read the role
as a user who may not open the file.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from spatium_supervisor import appliance_state

REPO = Path(__file__).resolve().parents[3]
PAIR = REPO / "appliance/mkosi.extra/usr/local/bin/spatium-pair"
ENTRYPOINT = REPO / "agent/supervisor/images/supervisor/entrypoint.sh"
CODE = "87654321"

needs_shells = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("sh") is None,
    reason="bash and sh required",
)


def _stub(bindir: Path, name: str, body: str) -> None:
    (bindir / name).write_text(f"#!/bin/sh\n{body}\n")
    (bindir / name).chmod(0o755)


def _run_spatium_pair(host: Path, bindir: Path) -> None:
    script = (
        PAIR.read_text(encoding="utf-8")
        .replace("/etc/spatiumddi/", f"{host}/")
        .replace("/var/persist/", f"{host}/persist/")
        .replace("/var/lib/spatium-state/", f"{host}/state/")
        .replace("/etc/rancher/k3s/k3s.yaml", f"{host}/no-kubeconfig")
    )
    _stub(bindir, "id", "echo 0")
    # The shipped URL check, which is on PATH on an appliance.
    check = PAIR.with_name("spatium-preseed-parse")
    _stub(bindir, check.name, f'exec python3 "{check}" "$@"')
    # The URL and code dialogs answer on stderr, as whiptail does.
    _stub(
        bindir,
        "whiptail",
        'case "$*" in\n'
        "  *'Control plane URL'*) echo https://cp.example.test >&2 ;;\n"
        f"  *'Pairing code'*--inputbox*) echo {CODE} >&2 ;;\n"
        "esac",
    )
    (bindir / "spatium-pair").write_text(script)
    subprocess.run(
        ["bash", str(bindir / "spatium-pair")],
        check=True,
        env={"PATH": f"{bindir}:{os.environ['PATH']}"},
    )


def _entrypoint_env(tmp_path: Path, host: Path, bindir: Path) -> dict[str, str]:
    """The environment the entrypoint hands to the supervisor."""
    script = (
        ENTRYPOINT.read_text(encoding="utf-8")
        .replace("/etc/spatiumddi-host", str(host))
        .replace("/var/lib/", f"{tmp_path}/var-lib/")
        .replace("/etc/nftables.d", f"{tmp_path}/nftables.d")
    )
    _stub(bindir, "chown", "exit 0")
    _stub(bindir, "su-exec", "exec env -0")
    proc = subprocess.run(
        ["sh", "-c", script],
        check=True,
        capture_output=True,
        env={"PATH": f"{bindir}:{os.environ['PATH']}"},
    )
    return dict(
        item.split("=", 1) for item in proc.stdout.decode().split("\0") if "=" in item
    )


def _deny_reading(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """What another user gets from a 0600 file, also when tests run as root."""
    real = Path.read_text

    def read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self == path:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", read_text)


@needs_shells
@pytest.mark.parametrize("env_file_has_role", [True, False])
def test_role_is_reported_after_spatium_pair(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, env_file_has_role: bool
) -> None:
    host, bindir = tmp_path / "host", tmp_path / "bin"
    host.mkdir()
    bindir.mkdir()
    role_config = host / "role-config"
    role_config.write_text("ROLE=appliance\nCONTROL_PLANE_URL=https://old\n")
    (host / ".env").write_text(
        "APPLIANCE_ROLE=appliance\n" if env_file_has_role else "AGENT_GROUP=default\n"
    )

    _run_spatium_pair(host, bindir)
    assert role_config.stat().st_mode & 0o777 == 0o600

    env = _entrypoint_env(tmp_path, host, bindir)
    assert env["APPLIANCE_ROLE"] == "appliance"

    monkeypatch.setattr(appliance_state, "_HOST_ROLE_CONFIG", role_config)
    monkeypatch.setenv("APPLIANCE_ROLE", env["APPLIANCE_ROLE"])
    _deny_reading(monkeypatch, role_config)
    assert appliance_state.detect_appliance_variant() == "appliance"


@needs_shells
def test_entrypoint_passes_on_the_role_and_nothing_else(tmp_path: Path) -> None:
    host, bindir = tmp_path / "host", tmp_path / "bin"
    host.mkdir()
    bindir.mkdir()
    (host / "role-config").write_text(
        f"ROLE=appliance\nCONTROL_PLANE_URL=https://x\nBOOTSTRAP_PAIRING_CODE={CODE}\n"
    )
    env = _entrypoint_env(tmp_path, host, bindir)
    assert env["APPLIANCE_ROLE"] == "appliance"
    assert not [k for k, v in env.items() if CODE in v]
    assert "CONTROL_PLANE_URL" not in env


@pytest.mark.parametrize("value", [None, "", "something-else"])
def test_unreadable_file_without_a_usable_role_reports_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: str | None
) -> None:
    role_config = tmp_path / "role-config"
    role_config.write_text("ROLE=appliance\n")
    monkeypatch.setattr(appliance_state, "_HOST_ROLE_CONFIG", role_config)
    if value is None:
        monkeypatch.delenv("APPLIANCE_ROLE", raising=False)
    else:
        monkeypatch.setenv("APPLIANCE_ROLE", value)
    _deny_reading(monkeypatch, role_config)
    assert appliance_state.detect_appliance_variant() is None


def test_no_role_config_reports_none_whatever_the_environment_says(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # docker / k8s: nothing is mounted, so there is no appliance role to report.
    monkeypatch.setattr(appliance_state, "_HOST_ROLE_CONFIG", tmp_path / "absent")
    monkeypatch.setenv("APPLIANCE_ROLE", "appliance")
    assert appliance_state.detect_appliance_variant() is None
