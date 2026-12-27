"""The console shows an appliance's pairing state on screen (#6738).

``pairing_status()`` had no caller since the cockpit overhaul (#398), so a
revoked, held or unapproved appliance's console said nothing. These tests run
the shipped console's own data tier (``DashboardState.refresh``) over a fake
root and render the real ``render_frame`` through a rich Console.

The console imports rich and psutil at load: rich is installed for this suite,
psutil is stubbed (only the data tier calls it).
"""

from __future__ import annotations

import importlib.util
import io
import os
import sys
import time
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rich")
from rich.console import Console  # noqa: E402

CONSOLE = Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin/spatium-console"
SIZES = [(80, 24), (100, 30), (160, 45)]
STATE_DIR = "var/persist/spatium-supervisor"

# state -> (the line's text, the title's verdict)
STATES = {
    "revoked": (
        "Pairing Revoked: Re-authorize on Fleet, or delete it there and pair again",
        "CRITICAL — appliance revoked",
    ),
    "removed": (
        "Pairing Removed from Fleet: pair again (spatium-pair)",
        "CRITICAL — removed from Fleet",
    ),
    "held": (
        "Pairing Held: STATE not mounted, see /var/log/spatiumddi/etc-render.log",
        "CRITICAL — STATE not mounted",
    ),
    "failed": (
        "Pairing Pair failed: regenerate the code on the control plane",
        "DEGRADED — pairing failed",
    ),
    "awaiting": ("Pairing Awaiting approval", "HEALTHY"),
    "bootstrapping": ("Pairing Bootstrapping…", "HEALTHY"),
}


def _load(monkeypatch: pytest.MonkeyPatch, root: Path, state: str) -> Any:
    """The shipped console as a module, on a box in pairing state ``state``."""
    psutil = types.ModuleType("psutil")
    psutil.cpu_percent = lambda interval=None: 3.0  # type: ignore[attr-defined]
    psutil.virtual_memory = lambda: types.SimpleNamespace(  # type: ignore[attr-defined]
        used=2 * 2**30, total=8 * 2**30, percent=25.0
    )
    psutil.boot_time = lambda: time.time() - 3600  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "psutil", psutil)
    loader = SourceFileLoader("spatium_console_under_test", str(CONSOLE))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    console = importlib.util.module_from_spec(spec)
    loader.exec_module(console)

    supervisor = root / STATE_DIR
    (supervisor / "identity").mkdir(parents=True)
    (supervisor / "tls").mkdir()
    (root / "proc").mkdir()
    (root / "proc/cmdline").write_text("root=PARTLABEL=root_A ro\n")
    (root / "dev/disk/by-label").mkdir(parents=True)
    (root / "dev/disk/by-label/state").write_text("")
    if state in ("revoked", "removed"):
        (supervisor / "approval-state").write_text("revoked\n")
        reason = "unknown" if state == "removed" else "revoked"
        (supervisor / "revocation-reason").write_text(reason + "\n")
    if state in ("approved", "revoked"):
        (supervisor / "tls/cert.pem").write_text("PEM")
    if state == "awaiting":
        (supervisor / "identity/appliance_id").write_text("id\n")
    pods = []
    if state == "failed":
        pods = [{"Names": "spatium-supervisor-x", "State": "exited", "K8sState": "Running",
                 "Labels": {"app.kubernetes.io/component": "spatium-supervisor"}}]

    monkeypatch.setattr(console, "Path", lambda p: root / str(p).lstrip("/"))
    ismount = os.path.ismount
    monkeypatch.setattr(
        os.path,
        "ismount",
        lambda p: state != "held" if p == "/var/lib/spatium-state" else ismount(p),
    )
    stubs: dict[str, Any] = {
        "disk_summary": lambda: [("/var", 4.0, 20.0, 20.0)],
        "storage_summary": lambda: [],
        "host_ips": lambda: (["192.0.2.10"], []),
        "network_mtu_chip": lambda: None,
        "shared_kube_snapshot": lambda _n: {"pods": [dict(p) for p in pods]},
        "fetch_etcd_health": lambda: {},
        "control_plane_reachable": lambda _env: True,
        "host_health_rollup": lambda: {"failing": [], "retrying": [], "restore": False},
        "read_slot_versions": lambda: (None, None),
        "read_grubenv": lambda: None,
        "refresh_durable_slot": lambda _e: None,
        "slot_info": lambda: None,
        "read_env": lambda: {"APPLIANCE_HOSTNAME": "node-a"},
        "role_from_env": lambda _env: "control-plane" if state == "control-plane" else "appliance",
        "supervisor_watchdog_status": lambda: None,
        "webui_selfcheck_status": lambda: None,
        "etcd_peer_mismatch_reason": lambda: None,
    }
    for name, stub in stubs.items():
        assert hasattr(console, name), name
        monkeypatch.setattr(console, name, stub)
    return console


def _screen(console: Any, size: tuple[int, int]) -> list[str]:
    tail = types.SimpleNamespace(lines=["a log line"])
    state = console.DashboardState({"APPLIANCE_HOSTNAME": "node-a"}, tail, "/dev/tty1")
    state.refresh(force=True)
    state.clock_str = "2026-12-27 10:00:00 UTC"
    state.term_size = size
    out = io.StringIO()
    Console(file=out, width=size[0], height=size[1], color_system=None).print(
        console.render_frame(state, 0.0)
    )
    return out.getvalue().splitlines()


@pytest.mark.parametrize("size", SIZES, ids=["80x24", "100x30", "160x45"])
@pytest.mark.parametrize("state", list(STATES))
def test_the_screen_says_why_the_appliance_is_not_approved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, size: tuple[int, int]
) -> None:
    lines = _screen(_load(monkeypatch, tmp_path, state), size)
    text, verdict = STATES[state]

    assert len(lines) == size[1]
    assert verdict in lines[0]
    assert sum(text in line for line in lines) == 1, "\n".join(lines)
    # The extra row took nothing away: vitals whole, F-key footer last.
    # (At 80 columns the end of the vitals line is cut off with or without it.)
    assert any("CPU" in line and "RAM" in line for line in lines)
    assert "F1" in lines[-1] or "F2" in lines[-1], lines[-1]


@pytest.mark.parametrize("size", SIZES, ids=["80x24", "100x30", "160x45"])
@pytest.mark.parametrize("state", ["approved", "control-plane"])
def test_an_approved_appliance_and_a_control_plane_get_no_extra_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, size: tuple[int, int]
) -> None:
    console = _load(monkeypatch, tmp_path, state)
    lines = _screen(console, size)

    assert not any("Pairing " in line for line in lines)
    assert "HEALTHY" in lines[0]
    # The header panel closes where it always did.
    compact = size[1] < 28
    rows = console._HEADER_ROWS_COMPACT if compact else console._HEADER_ROWS_FULL
    assert lines[rows - 1].startswith("└"), "\n".join(lines[:8])
    assert "CPU" in lines[rows - 2]


def test_a_read_that_fails_does_not_take_the_console_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    console = _load(monkeypatch, tmp_path, "revoked")

    def boom(*_a: Any) -> None:
        raise PermissionError("no")

    monkeypatch.setattr(console, "pairing_status", boom)
    assert not any("Pairing " in line for line in _screen(console, (80, 24)))
