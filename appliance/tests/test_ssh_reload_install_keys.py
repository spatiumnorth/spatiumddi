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

import re
import subprocess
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
        f'AK_FILE="{ak}"\nINSTALL_KEYS_SIDECAR="{sidecar}"\n'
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
    assert oct(sidecar.stat().st_mode & 0o777) == "0o600"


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
