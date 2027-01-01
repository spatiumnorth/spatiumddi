"""F8 on the appliance console starts ``spatium-pair`` (#6792).

``do_pair()`` looked for ``ROLE=application``, the role's name from before #282,
so it refused on every appliance. These tests write ``role-config`` with the
installer's own heredoc, run the shipped ``do_pair()`` and record whether a
``spatium-pair`` on ``PATH`` ran.

The console imports rich and psutil at load: rich is installed for this suite,
psutil is stubbed (``do_pair`` does not call it).
"""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rich")
from rich.console import Console  # noqa: E402

BIN = Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin"
CONSOLE = BIN / "spatium-console"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")


def _installer_role_config(root: Path, role: str) -> Path:
    """``role-config`` as ``spatium-install`` writes it."""
    install = (BIN / "spatium-install").read_text(encoding="utf-8")
    start = install.index('cat > "$MOUNT/etc/spatiumddi/role-config" <<EOF')
    heredoc = install[start : install.index("\nEOF\n", start) + len("\nEOF\n")]
    (root / "etc/spatiumddi").mkdir(parents=True)
    subprocess.run(
        ["bash", "-c", heredoc],
        check=True,
        env={
            "PATH": os.environ["PATH"],
            "MOUNT": str(root),
            "ROLE": role,
            "CONTROL_PLANE_URL": "https://cp.example.test",
            "BOOTSTRAP_PAIRING_CODE": "12345678",
        },
    )
    return root / "etc/spatiumddi/role-config"


def _press_f8(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role_config: Path
) -> tuple[bool, str]:
    """Run ``do_pair()``; returns (spatium-pair ran, what the console printed)."""
    monkeypatch.setitem(sys.modules, "psutil", types.ModuleType("psutil"))
    loader = SourceFileLoader("spatium_console_f8", str(CONSOLE))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    console: Any = importlib.util.module_from_spec(spec)
    loader.exec_module(console)

    monkeypatch.setattr(
        console,
        "Path",
        lambda p: role_config if p == "/etc/spatiumddi/role-config" else Path(p),
    )
    monkeypatch.setattr(console.time, "sleep", lambda _s: None)
    monkeypatch.setattr("builtins.input", lambda: "")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "spatium-pair").write_text("#!/bin/sh\necho 'spatium-pair: done.'\n")
    (fake / "spatium-pair").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    tty = tmp_path / "tty"
    tty.write_bytes(b"")
    out = io.StringIO()
    console.do_pair(Console(file=out, width=200), str(tty))
    return b"spatium-pair: done." in tty.read_bytes(), out.getvalue()


@pytest.mark.parametrize("role", ["appliance", "application"])
def test_f8_starts_spatium_pair_on_an_appliance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    role_config = _installer_role_config(tmp_path, role)
    ran, out = _press_f8(monkeypatch, tmp_path, role_config)
    assert ran, out
    assert "Press Enter to return to the dashboard." in out


def test_f8_refuses_on_a_control_plane(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    role_config = _installer_role_config(tmp_path, "control-plane")
    ran, out = _press_f8(monkeypatch, tmp_path, role_config)
    assert not ran
    assert "doesn't pair with a control plane" in out
