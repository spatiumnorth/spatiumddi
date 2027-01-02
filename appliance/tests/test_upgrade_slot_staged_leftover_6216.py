"""A killed apply's download does not stay on /var (#6216).

``apply`` removes ``slot.raw.xz`` (1.9 GB) in a ``finally``, which a power
loss, a signal or the runner's time limit skips. The control plane checks the
node's free space with the file counted and refused the retry on a small node.
``clean-staging`` removes it, at boot and when the slot-upgrade unit ends, and
never while an apply runs.

The kill is real: a process runs the shipped tool's ``apply`` and is signalled
in the middle of it. The hooks are run as the unit and firstboot name them.
"""

from __future__ import annotations

import fcntl
import importlib.util
import re
import signal
import subprocess
import sys
import textwrap
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

EXTRA = Path(__file__).resolve().parents[1] / "mkosi.extra"
SCRIPT = EXTRA / "usr" / "local" / "bin" / "spatium-upgrade-slot"
FIRSTBOOT = EXTRA / "usr" / "local" / "bin" / "spatiumddi-firstboot"
UNIT = EXTRA / "etc" / "systemd" / "system" / "spatiumddi-slot-upgrade.service"

# The tool with its paths under a temporary directory, as a program: argv is
# the tool's own. ``apply`` stages a download and then hangs in the write.
DRIVER = textwrap.dedent("""
    import importlib.util, sys, time
    from importlib.machinery import SourceFileLoader
    from pathlib import Path

    script, root = sys.argv[1], Path(sys.argv[2])
    loader = SourceFileLoader("tool", script)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("tool", loader))
    loader.exec_module(mod)
    mod._STAGING_DIR = root / "slot-staging"
    mod._OP_LOCK = root / "slot.lock"
    mod._esp_mounted = lambda: True

    def apply(_args):
        mod._STAGING_DIR.mkdir(parents=True, exist_ok=True)
        try:
            (mod._STAGING_DIR / "slot.raw.xz").write_bytes(b"x" * 4096)
            print("writing", flush=True)
            time.sleep(60)
        finally:
            (mod._STAGING_DIR / "slot.raw.xz").unlink(missing_ok=True)
        return 0

    mod.cmd_apply = apply
    sys.argv = ["spatium-upgrade-slot", *sys.argv[3:]]
    sys.exit(mod.main())
""")


class _Node:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.staged = root / "slot-staging" / "slot.raw.xz"
        (root / "driver.py").write_text(DRIVER)
        self.tool = root / "spatium-upgrade-slot"
        self.tool.write_text(
            f'#!/bin/sh\nexec {sys.executable} {root / "driver.py"} {SCRIPT} {root} "$@"\n'
        )
        self.tool.chmod(0o755)
        self.applies: list[subprocess.Popen[str]] = []

    def start_apply(self) -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [str(self.tool), "apply", "/image.raw.xz"], stdout=subprocess.PIPE, text=True
        )
        self.applies.append(proc)
        assert proc.stdout is not None
        assert proc.stdout.readline().strip() == "writing"
        return proc

    def kill_apply(self, sig: signal.Signals) -> None:
        proc = self.start_apply()
        proc.send_signal(sig)
        proc.wait(timeout=30)
        assert self.staged.exists(), "the kill did not skip the apply's own cleanup"

    def unit_ends(self) -> subprocess.CompletedProcess[str]:
        hooks = re.findall(r"^ExecStopPost=-?(.+)$", UNIT.read_text(), re.M)
        assert hooks, "the slot-upgrade unit runs nothing when it ends"
        argv = hooks[0].replace("/usr/local/bin/spatium-upgrade-slot", str(self.tool)).split()
        return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=True)

    def boots(self) -> None:
        block = re.search(
            r"^if \[ -x /usr/local/bin/spatium-upgrade-slot \]; then\n"
            r"    /usr/local/bin/spatium-upgrade-slot clean-staging.*?^fi$",
            FIRSTBOOT.read_text(),
            re.M | re.S,
        )
        assert block, "firstboot does not clear a killed apply's download"
        script = "set -eu\n" + block.group(0).replace(
            "/usr/local/bin/spatium-upgrade-slot", str(self.tool)
        )
        subprocess.run(["bash", "-c", script], timeout=30, check=True)


@pytest.fixture()
def node(tmp_path):
    made = _Node(tmp_path)
    yield made
    for proc in made.applies:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


# SIGTERM: the runner's time limit, a unit stop. SIGKILL: what follows it, OOM.
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGKILL], ids=lambda s: s.name)
def test_the_download_goes_when_the_unit_ends(node, sig) -> None:
    node.kill_apply(sig)
    node.unit_ends()
    assert not node.staged.exists()


def test_the_download_goes_at_the_next_boot(node) -> None:
    # Power loss: nothing ran when the apply died, and the lock is gone.
    node.kill_apply(signal.SIGKILL)
    node.boots()
    assert not node.staged.exists()


@pytest.mark.parametrize("hook", ["unit_ends", "boots"])
def test_a_running_apply_keeps_its_download(node, hook) -> None:
    node.start_apply()
    getattr(node, hook)()
    assert node.staged.read_bytes() == b"x" * 4096


def _load(tmp_path, monkeypatch):
    loader = SourceFileLoader("spatium_upgrade_slot_6216", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "_STAGING_DIR", tmp_path / "slot-staging")
    monkeypatch.setattr(mod, "_OP_LOCK", tmp_path / "slot.lock")
    monkeypatch.setattr(mod.sys, "argv", ["spatium-upgrade-slot", "clean-staging"])
    (tmp_path / "slot-staging").mkdir()
    return mod


def test_only_the_downloads_are_removed(tmp_path, monkeypatch) -> None:
    mod = _load(tmp_path, monkeypatch)
    staging = tmp_path / "slot-staging"
    for name in ("slot.raw.xz", "slot.sha256", "operator-copy.raw.xz"):
        (staging / name).write_text("x")
    assert mod.main() == 0
    assert [p.name for p in staging.iterdir()] == ["operator-copy.raw.xz"]


def test_a_switch_holding_the_slots_defers_the_removal(tmp_path, monkeypatch) -> None:
    mod = _load(tmp_path, monkeypatch)
    staged = tmp_path / "slot-staging" / "slot.raw.xz"
    staged.write_text("x")
    with open(mod._OP_LOCK, "a") as held:
        fcntl.flock(held, fcntl.LOCK_SH)
        assert mod.main() == 0
        assert staged.exists()


def test_a_lock_that_cannot_be_opened_removes_nothing(tmp_path, monkeypatch) -> None:
    mod = _load(tmp_path, monkeypatch)
    monkeypatch.setattr(mod, "_OP_LOCK", tmp_path / "absent" / "slot.lock")
    staged = tmp_path / "slot-staging" / "slot.raw.xz"
    staged.write_text("x")
    assert mod.main() == 0
    assert staged.exists()
