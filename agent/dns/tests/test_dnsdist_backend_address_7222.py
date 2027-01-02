"""The dnsdist front writes its backend with an IPv6 address in brackets (#7222)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ENTRYPOINT = (
    Path(__file__).resolve().parents[1] / "images" / "dnsdist" / "entrypoint.sh"
)

# The names the fake getent knows: (IPv4, IPv6). ``getent hosts`` answers with
# the IPv6 address first, as musl does in the image.
NAMES = {
    "v4": ("10.0.0.5", ""),
    "both": ("10.0.0.6", "fd00::6"),
    "v6": ("", "fd00::7"),
}


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
@pytest.mark.parametrize(
    "backend,expected",
    [
        ("v4:53", "10.0.0.5:53"),
        ("v4", "10.0.0.5:53"),
        ("both:5300", "10.0.0.6:5300"),
        ("v6:53", "[fd00::7]:53"),
        ("v6", "[fd00::7]:53"),
        ("fd00::8", "[fd00::8]:53"),
        ("[fd00::8]", "[fd00::8]:53"),
        ("[fd00::8]:5300", "[fd00::8]:5300"),
        ("10.0.0.9:53", "10.0.0.9:53"),
        ("unknown:53", ""),
    ],
)
def test_resolve_backend(tmp_path: Path, backend: str, expected: str) -> None:
    cases = []
    for name, (v4, v6) in NAMES.items():
        if v4:
            cases.append(f'"ahostsv4 {name}") echo "{v4} STREAM {name}" ;;')
        cases.append(f'"hosts {name}") echo "{v6 or v4} {name}" ;;')
    # A literal address comes back as it is.
    for addr in ("fd00::8", "10.0.0.9"):
        cases.append(f'"hosts {addr}") echo "{addr} x" ;;')
    getent = tmp_path / "getent"
    getent.write_text('#!/bin/sh\ncase "$1 $2" in\n' + "\n".join(cases) + "\nesac\n")
    getent.chmod(0o755)
    # Source the entrypoint's functions without running its supervise loop.
    src = ENTRYPOINT.read_text().split("trap 'stop_dnsdist")[0]
    script = tmp_path / "t.sh"
    script.write_text(src + '\nresolve_backend "$1"\n')
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    out = subprocess.run(
        ["bash", str(script), backend],
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    assert out.stdout.strip() == expected, out.stderr
