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
