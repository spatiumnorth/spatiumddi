"""spatiumddi-ssh-reload hands the installer's authorized_keys to the control
plane before it replaces the file (#5486).

The installer writes the admin's key straight to ``authorized_keys``. The
first settings-rendered apply overwrote it, so the key vanished unless the
control plane had been told. The runner now leaves the key lines of an
UNMANAGED file in a sidecar (the supervisor reports them); a file that
already carries the managed banner is never captured again, which is what
keeps a key the operator later removes removed.

The function is extracted from the shipped script and run under bash.

HOW TO RUN: python3 -m pytest appliance/tests/test_ssh_reload_install_keys.py -v
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "mkosi.extra"
    / "usr"
    / "local"
    / "bin"
    / "spatiumddi-ssh-reload"
)


def _run(tmp: Path, ak_body: str | None) -> Path:
    text = SCRIPT.read_text()
    state = re.search(r"^state_write\(\) \{.*?^\}\n", text, re.S | re.M)
    capture = re.search(r"^capture_install_keys\(\) \{.*?^\}\n", text, re.S | re.M)
    assert state and capture
    ak = tmp / "authorized_keys"
    if ak_body is not None:
        ak.write_text(ak_body)
    sidecar = tmp / "ssh-install-keys"
    prog = (
        f'AK_FILE="{ak}"\nINSTALL_KEYS_SIDECAR="{sidecar}"\nSIDECAR_GID=""\n'
        f'INSTALL_KEYS_ACK="{tmp}/ssh-install-keys-ack"\n'
        + state.group(0)
        + capture.group(0)
        + "capture_install_keys\n"
    )
    subprocess.run(["bash", "-c", prog], check=True, capture_output=True, text=True)
    return sidecar


def test_unmanaged_file_keys_are_captured(tmp_path: Path) -> None:
    sidecar = _run(tmp_path, "# my keys\nssh-ed25519 AAAA admin@laptop\n\nssh-rsa BBBB b\n")
    assert sidecar.read_text().splitlines() == [
        "ssh-ed25519 AAAA admin@laptop",
        "ssh-rsa BBBB b",
    ]
    # Group-readable: the supervisor (another uid) reads it through the group.
    # 0600 root:root was unreadable to it, so the key was never imported.
    assert oct(sidecar.stat().st_mode & 0o777) == "0o640"


def test_managed_file_is_never_captured(tmp_path: Path) -> None:
    sidecar = _run(
        tmp_path,
        "# Managed by SpatiumDDI — edits will be overwritten on next config push.\n"
        "ssh-ed25519 AAAA admin@laptop\n",
    )
    assert not sidecar.exists()


def test_missing_or_keyless_file_captures_nothing(tmp_path: Path) -> None:
    assert not _run(tmp_path, None).exists()
    assert not _run(tmp_path, "# only a comment\n").exists()


# ── the window: keys stay in the rendered file until the sidecar is gone ──


def _key(fill: bytes, comment: str = "admin@laptop") -> str:
    import base64

    name = b"ssh-ed25519"
    blob = len(name).to_bytes(4, "big") + name + (32).to_bytes(4, "big") + fill * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + " " + comment


def _keep(tmp: Path, rendered: str, sidecar_body: str | None) -> str:
    text = SCRIPT.read_text()
    keep = re.search(r"^keep_install_keys\(\) \{.*?^\}\n", text, re.S | re.M)
    assert keep
    ak = tmp / "rendered"
    ak.write_text(rendered)
    sidecar = tmp / "ssh-install-keys"
    if sidecar_body is not None:
        sidecar.write_text(sidecar_body)
    prog = f'INSTALL_KEYS_SIDECAR="{sidecar}"\n' + keep.group(0) + f'keep_install_keys "{ak}"\n'
    subprocess.run(["bash", "-c", prog], check=True, capture_output=True, text=True)
    return ak.read_text()


def test_pending_install_keys_are_kept_in_the_rendered_file(tmp_path: Path) -> None:
    banner = "# Managed by SpatiumDDI\n"
    held, new = _key(b"\x01"), _key(b"\x02", "install")
    out = _keep(tmp_path, banner + held + "\n", f"{held}\n{new}\n")
    lines = out.splitlines()
    assert lines[0] == banner.strip()
    assert lines.count(held) == 1  # a blob the file holds is not repeated
    assert any(ln.startswith(new) for ln in lines)


def test_no_sidecar_leaves_the_rendered_file_alone(tmp_path: Path) -> None:
    rendered = "# Managed by SpatiumDDI\n" + _key(b"\x01") + "\n"
    assert _keep(tmp_path, rendered, None) == rendered


def test_unsafe_sidecar_lines_are_not_kept(tmp_path: Path) -> None:
    good = _key(b"\x03")
    sidecar = f'command="/bin/evil" {good}\nssh-ed25519 AAAA x\n{good.replace("ssh-ed25519", "ssh-rsa", 1)}\n'
    rendered = "# Managed by SpatiumDDI\n"
    assert _keep(tmp_path, rendered, sidecar) == rendered


# ── the supervisor's acknowledgement is consumed by the runner ──


def _consume(tmp: Path, sidecar_body: str | None, ack: str | None) -> tuple[Path, Path]:
    text = SCRIPT.read_text()
    fn = re.search(r"^consume_install_keys_ack\(\) \{.*?^\}\n", text, re.S | re.M)
    assert fn
    sidecar, ackf = tmp / "ssh-install-keys", tmp / "ssh-install-keys-ack"
    if sidecar_body is not None:
        sidecar.write_text(sidecar_body)
    if ack is not None:
        ackf.write_text(ack)
    prog = (
        f'INSTALL_KEYS_SIDECAR="{sidecar}"\nINSTALL_KEYS_ACK="{ackf}"\n'
        + fn.group(0)
        + "consume_install_keys_ack\n"
    )
    subprocess.run(["bash", "-c", prog], check=True, capture_output=True, text=True)
    return sidecar, ackf


def _sha(body: str) -> str:
    import hashlib

    return hashlib.sha256(body.encode()).hexdigest()


def test_matching_ack_removes_sidecar_and_ack(tmp_path: Path) -> None:
    body = _key(b"\x01") + "\n"
    sidecar, ack = _consume(tmp_path, body, _sha(body) + "\n")
    assert not sidecar.exists()
    assert not ack.exists()


def test_stale_ack_keeps_newer_sidecar(tmp_path: Path) -> None:
    sidecar, ack = _consume(tmp_path, _key(b"\x02") + "\n", _sha("something older\n") + "\n")
    assert sidecar.exists()
    assert not ack.exists()


def test_symlinked_ack_is_not_followed(tmp_path: Path) -> None:
    body = _key(b"\x03") + "\n"
    real = tmp_path / "elsewhere"
    real.write_text(_sha(body))
    (tmp_path / "ssh-install-keys").write_text(body)
    (tmp_path / "ssh-install-keys-ack").symlink_to(real)
    sidecar, ack = _consume(tmp_path, None, None)
    assert sidecar.exists()
    assert not ack.is_symlink() and not ack.exists()
    assert real.exists()


def test_no_ack_is_a_no_op(tmp_path: Path) -> None:
    sidecar, _ = _consume(tmp_path, _key(b"\x04") + "\n", None)
    assert sidecar.exists()


def test_path_unit_watches_the_ack() -> None:
    unit = (SCRIPT.parent.parent.parent.parent / "etc/systemd/system/spatiumddi-ssh-reload.path").read_text()
    assert "PathChanged=/var/lib/spatiumddi/release-state/ssh-install-keys-ack" in unit


def test_sidecar_is_chgrped_to_the_supervisor_group(tmp_path: Path) -> None:
    text = SCRIPT.read_text()
    state = re.search(r"^state_write\(\) \{.*?^\}\n", text, re.S | re.M)
    capture = re.search(r"^capture_install_keys\(\) \{.*?^\}\n", text, re.S | re.M)
    assert state and capture
    ak = tmp_path / "authorized_keys"
    ak.write_text(_key(b"\x05") + "\n")
    log = tmp_path / "chgrp.log"
    prog = (
        f'AK_FILE="{ak}"\nINSTALL_KEYS_SIDECAR="{tmp_path}/ssh-install-keys"\n'
        'SIDECAR_GID="${SPATIUM_HOST_GID:-2770}"\n'
        # The test is unprivileged, so chgrp is recorded rather than run.
        f'chgrp() {{ echo "$@" > "{log}"; }}\n' + state.group(0) + capture.group(0)
        + "capture_install_keys\n"
    )
    subprocess.run(["bash", "-c", prog], check=True, capture_output=True, text=True)
    assert log.read_text().split()[0] == "2770"


def test_ack_alone_wakes_the_runner() -> None:
    # The service's ExecCondition guard skips a run when it names no trigger
    # that exists: with only the config trigger, an ack-only wake-up (the
    # supervisor's acknowledgement is the sole change) never consumed it.
    unit = SCRIPT.parent.parent.parent.parent / "etc/systemd/system/spatiumddi-ssh-reload.service"
    cond = re.search(r"^ExecCondition=(.*)$", unit.read_text(), re.M)
    assert cond
    assert "/var/lib/spatiumddi/release-state/ssh-install-keys-ack" in cond.group(1).split()
    guard = SCRIPT.parent / "spatiumddi-trigger-guard"
    root = Path(tempfile.mkdtemp())
    try:
        (root / "ssh-install-keys-ack").write_text("0" * 64 + "\n")
        env = {
            **os.environ,
            "SPATIUM_TRIGGER_ROOT": str(root),
            "SPATIUM_TRIGGER_GUARD_LOG": str(root / "guard.log"),
            "SPATIUM_TRIGGER_ALLOWED_UIDS": str(os.getuid()),
        }
        r = subprocess.run(
            ["bash", str(guard), str(root / "ssh-config-pending"), str(root / "ssh-install-keys-ack")],
            env=env, capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_fresh_capture_drops_a_stale_ack(tmp_path: Path) -> None:
    text = SCRIPT.read_text()
    state = re.search(r"^state_write\(\) \{.*?^\}\n", text, re.S | re.M)
    capture = re.search(r"^capture_install_keys\(\) \{.*?^\}\n", text, re.S | re.M)
    assert state and capture
    ak = tmp_path / "authorized_keys"
    ak.write_text(_key(b"\x06") + "\n")
    ack = tmp_path / "ssh-install-keys-ack"
    ack.write_text("0" * 64 + "\n")
    prog = (
        f'AK_FILE="{ak}"\nINSTALL_KEYS_SIDECAR="{tmp_path}/ssh-install-keys"\n'
        f'INSTALL_KEYS_ACK="{ack}"\nSIDECAR_GID=""\n' + state.group(0) + capture.group(0)
        + "capture_install_keys\n"
    )
    subprocess.run(["bash", "-c", prog], check=True, capture_output=True, text=True)
    assert (tmp_path / "ssh-install-keys").exists()
    assert not ack.exists()


def test_tmpfiles_remodes_an_existing_root_only_sidecar() -> None:
    post = (SCRIPT.parent.parent.parent.parent.parent / "mkosi.postinst").read_text()
    assert "z /var/lib/spatiumddi/release-state/ssh-install-keys 0640 root 2770 - -" in post
