"""The containerd leases an earlier k3s run left are removed (#5948).

An import or unpack takes a temporary lease (``containerd.io/gc.expire``, 24 h
ahead) and releases it when it ends. One cut off by k3s's exit leaves it, and
what it had written stays for 24 hours: a k3s crash loop during the first
boot's import stacked a copy per start until ``/var`` was full.

``spatium-k3s-images drop-leases`` is an ExecStartPre of k3s.service. It notes
the time, when no containerd is running, and removes the older temporary leases
from a transient unit once the new containerd answers. These tests run the real
script against a fake ``k3s ctr`` whose ``leases ls`` prints what containerd
2.x prints.

    python3 -m pytest appliance/tests/test_k3s_leases.py -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).parent.parent
SCRIPT = APPLIANCE / "mkosi.extra" / "usr" / "local" / "bin" / "spatium-k3s-images"
UNIT = APPLIANCE / "mkosi.extra" / "etc" / "systemd" / "system" / "k3s.service"

# ``k3s ctr -n k8s.io leases ls|rm`` over a JSON file. ``down`` is how many
# calls fail first, as while containerd is still starting.
_FAKE_K3S = """#!{python}
import json, sys
state_file = {state!r}
with open(state_file) as fh:
    state = json.load(fh)
args = sys.argv[1:]
assert args[:4] == ["ctr", "-n", "k8s.io", "leases"], args
state["calls"].append(args[4:])
rc = 0
if state["down"] > 0:
    state["down"] -= 1
    print("ctr: connection refused", file=sys.stderr)
    rc = 1
elif args[4] == "ls":
    print("ID            CREATED AT           LABELS ")
    for lease, (created, labels) in state["leases"].items():
        print(f"{{lease}} {{created}} {{labels}} ")
elif args[4] == "rm":
    if state["leases"].pop(args[-1], None) is None:
        rc = 1
with open(state_file, "w") as fh:
    json.dump(state, fh)
sys.exit(rc)
"""


def _stamp(epoch: float) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _temporary(created: float) -> list[str]:
    return [_stamp(created), f"containerd.io/gc.expire={_stamp(created + 86400)}"]


def _exe(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(0o755)


class Node:
    def __init__(self, root: Path, leases: dict, down: int = 0) -> None:
        self.state = root / "leases.json"
        self.state.write_text(json.dumps({"leases": leases, "down": down, "calls": []}))
        self.bin = root / "bin"
        self.bin.mkdir()
        _exe(self.bin / "k3s", _FAKE_K3S.format(python=sys.executable, state=str(self.state)))
        self.systemd_log = root / "systemd.log"
        for name in ("systemctl", "systemd-run"):
            _exe(self.bin / name, f'#!/bin/sh\necho "{name} $*" >> "{self.systemd_log}"\n')

    def drop(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "SPATIUM_K3S_BIN": str(self.bin / "k3s"),
        }
        return subprocess.run(
            [sys.executable, str(SCRIPT), "drop-leases", *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def read(self) -> dict:
        return json.loads(self.state.read_text())


def test_only_temporary_leases_older_than_this_start_are_removed(tmp_path):
    start = time.time()
    node = Node(
        tmp_path,
        {
            "import-cut-off": _temporary(start - 40),
            "unpack-cut-off": _temporary(start - 400),
            # a running pod's sandbox lease: no expiry
            "0f3a9c-sandbox": [_stamp(start - 4000), "-"],
            "kept-by-label": [_stamp(start - 4000), "containerd.io/gc.flat=true"],
            # the new containerd's own, taken by a live import
            "import-running": _temporary(start + 30),
        },
    )
    out = node.drop("--before", repr(start))
    assert out.returncode == 0, out.stderr
    assert set(node.read()["leases"]) == {"0f3a9c-sandbox", "kept-by-label", "import-running"}
    assert "removed 2 of 2 containerd lease(s)" in out.stdout
    # one synchronous collection, on the last removal
    removals = [c for c in node.read()["calls"] if c[0] == "rm"]
    assert [("--sync" in c) for c in removals] == [False, True]


def test_it_waits_for_containerd_to_answer(tmp_path):
    start = time.time()
    node = Node(tmp_path, {"old": _temporary(start - 40)}, down=2)
    out = node.drop("--before", repr(start), "--max-wait", "30")
    assert out.returncode == 0, out.stderr
    assert node.read()["leases"] == {}


def test_without_containerd_it_gives_up_and_removes_nothing(tmp_path):
    start = time.time()
    node = Node(tmp_path, {"old": _temporary(start - 40)}, down=1000)
    out = node.drop("--before", repr(start), "--max-wait", "0")
    assert out.returncode == 1
    assert list(node.read()["leases"]) == ["old"]


def test_a_clock_stepped_back_does_not_take_a_live_lease(tmp_path):
    """NTP sets the clock back an hour after k3s.service noted the time: the
    new containerd's leases are dated before that note. The monotonic clock
    shows the step.
    """
    true_now = time.time()
    noted = true_now + 3600 - 10  # the wall clock 10 s ago, an hour fast
    node = Node(
        tmp_path,
        {"left-over": _temporary(noted - 40), "import-running": _temporary(true_now - 5)},
    )
    out = node.drop("--before", repr(noted), "--before-monotonic", repr(time.monotonic() - 10))
    assert out.returncode == 0, out.stderr
    assert "import-running" in node.read()["leases"]


def test_the_pre_start_half_only_notes_the_time_and_hands_over(tmp_path):
    """No containerd runs during ExecStartPre, so it must not call ctr."""
    node = Node(tmp_path, {})
    before = time.time()
    out = node.drop()
    assert out.returncode == 0, out.stderr
    stop, run = node.systemd_log.read_text().splitlines()
    assert stop == "systemctl stop spatium-k3s-leases.service"
    words = run.split()
    assert words[0] == "systemd-run"
    assert "--no-block" in words and "--unit=spatium-k3s-leases" in words
    assert words[words.index("drop-leases") - 1] == str(SCRIPT)
    assert before <= float(words[words.index("--before") + 1]) <= time.time()
    assert "--before-monotonic" in words
    assert node.read()["calls"] == []


def test_a_failed_stop_does_not_skip_the_removal(tmp_path):
    node = Node(tmp_path, {})
    (node.bin / "systemctl").write_text("#!/nonexistent/interpreter\n")
    out = node.drop()
    assert out.returncode == 0, out.stderr
    assert node.systemd_log.read_text().startswith("systemd-run ")
    assert "Traceback" not in out.stderr


@pytest.mark.parametrize(
    "body",
    ("#!/nonexistent/interpreter\n", "#!/bin/sh\necho no bus >&2\nexit 1\n"),
    ids=("missing", "fails"),
)
def test_without_systemd_run_it_says_so(tmp_path, body):
    node = Node(tmp_path, {})
    (node.bin / "systemd-run").write_text(body)
    out = node.drop()
    assert out.returncode == 1
    assert "left any earlier containerd leases in place" in out.stderr
    assert "Traceback" not in out.stderr


@pytest.mark.skipif(not UNIT.is_file(), reason="appliance tree not present")
def test_the_unit_runs_it_before_every_start():
    lines = [ln.strip() for ln in UNIT.read_text().splitlines()]
    hook = "ExecStartPre=-/usr/local/bin/spatium-k3s-images drop-leases"
    assert hook in lines
    assert lines.index(hook) < lines.index("ExecStart=/usr/local/bin/k3s server")
