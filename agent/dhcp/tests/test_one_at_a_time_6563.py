"""One Kea container at a time on a node's lease files (#6563).

A node that was cut off starts the new DHCP pod while the old one may still run.
The entrypoint locks the state directory before it touches a lease file, on a
descriptor every process of the container inherits, so the lock is free when the
last of them, Kea included, has ended. The lock itself is tested beside its other
copy, in agent/dns/tests/test_one_at_a_time_6563.py.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

AGENT = Path(__file__).parents[1]
ENTRYPOINT = (AGENT / "images" / "kea" / "entrypoint.sh").read_text(encoding="utf-8")
SHELLS = [[s] for s in ("sh", "dash", "bash") if shutil.which(s)]
if shutil.which("busybox"):  # what the image runs
    SHELLS.append(["busybox", "sh"])


def _lock_lines(state_dir: Path) -> str:
    """The shipped lines, on ``state_dir`` and with this test's interpreter."""
    found = re.search(
        r"^if \[ -r /var/lib/spatium-dhcp-agent \].*?^fi$", ENTRYPOINT, re.DOTALL | re.MULTILINE
    )
    assert found, "the entrypoint no longer locks its state directory"
    lines = found.group(0).replace("/var/lib/spatium-dhcp-agent", str(state_dir))
    return "set -eu\n" + lines.replace("python3 ", f"{sys.executable} ")


def _start(shell: list[str], script: str) -> subprocess.Popen:
    return subprocess.Popen([*shell, "-c", script], stdout=subprocess.PIPE, text=True, cwd=AGENT)


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
def test_a_new_container_waits_for_the_last_process_of_the_old_one(tmp_path, shell) -> None:
    # The old entrypoint is gone at once. Its Kea (the sleep) runs on for 2 s.
    lines = _lock_lines(tmp_path)
    old = _start(shell, f"{lines}\nsleep 2 >/dev/null &\necho up")
    assert old.stdout is not None and old.stdout.readline() == "up\n"
    old.wait(timeout=10)
    began = time.monotonic()
    new = _start(shell, f"{lines}\necho started")
    out, _ = new.communicate(timeout=30)
    assert time.monotonic() - began > 1
    assert re.findall(r'"event": "(\w+)"', out) == [
        "waiting_for_the_agent_before_this_one",
        "agent_before_this_one_has_ended",
    ]
    assert out.endswith("started\n")


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
def test_nothing_about_the_lock_keeps_the_container_from_starting(tmp_path, shell) -> None:
    free, _ = _start(shell, f"{_lock_lines(tmp_path)}\necho started").communicate(timeout=30)
    assert free == "started\n"
    missing, _ = _start(shell, f"{_lock_lines(tmp_path / 'none')}\necho started").communicate(
        timeout=30
    )
    assert missing == "started\n"
    broken = _lock_lines(tmp_path).replace("spatium_dhcp_agent.one_at_a_time", "no_such_module")
    out, _ = _start(shell, f"{broken}\necho started").communicate(timeout=30)
    assert out == "started\n"


def test_the_lock_comes_before_the_first_look_at_a_lease_file() -> None:
    code = "\n".join(line for line in ENTRYPOINT.splitlines() if not line.lstrip().startswith("#"))
    lock = code.index("spatium_dhcp_agent.one_at_a_time")
    for later in ("lease_files name", "lease_files hand-over", "supervise_kea &", "setpriv"):
        assert lock < code.index(later), later


def test_dns_and_dhcp_copies_are_byte_identical() -> None:
    dns_copy = AGENT.parent / "dns" / "spatium_dns_agent" / "one_at_a_time.py"
    if not dns_copy.exists():
        pytest.skip("DNS agent source not present (e.g. inside an image)")
    dhcp_copy = AGENT / "spatium_dhcp_agent" / "one_at_a_time.py"
    assert dhcp_copy.read_bytes() == dns_copy.read_bytes()
