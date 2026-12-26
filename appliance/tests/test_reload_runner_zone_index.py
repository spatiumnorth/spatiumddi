"""The nft fragments of ``spatiumddi-ssh-reload`` and ``-snmp-reload`` take no
zone index (``%...``).

``ipaddress`` takes any text after the ``%`` and gives it back, so the runner
refuses such a source rather than writing it into a rule. The embedded program
of each runner is cut out of the shipped script and run as the script runs it.

HOW TO RUN (repo root):
    python3 -m pytest appliance/tests/test_reload_runner_zone_index.py -v
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parents[1] / "mkosi.extra" / "usr" / "local" / "bin"
BAD = "fe80::1%a\nplain"


def _program(runner: str, argument: str) -> str:
    text = (BIN / runner).read_text()
    found = re.search(
        r"python3 - [^\n]*" + re.escape(argument) + r"[^\n]*<<'PYEOF'\n(.*?)\nPYEOF\n",
        text,
        re.S,
    )
    assert found, f"{runner}: no embedded program taking {argument}"
    return found.group(1)


def _run(program: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-", *args],
        input=program,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize("bad", [BAD, "fe80::1%a plain", "plain"])
def test_ssh_sources_must_be_plain_networks(bad: str) -> None:
    program = _program("spatiumddi-ssh-reload", '"$CIDR_JSON"')
    proc = _run(program, "22", json.dumps([bad, "192.0.2.0/24"]))
    assert proc.returncode == 1
    assert proc.stdout == ""


def test_ssh_plain_sources_are_rendered() -> None:
    program = _program("spatiumddi-ssh-reload", '"$CIDR_JSON"')
    proc = _run(program, "22", json.dumps(["192.0.2.0/24", "fd00::/64"]))
    assert proc.returncode == 0, proc.stderr
    assert "192.0.2.0/24" in proc.stdout and "fd00::/64" in proc.stdout


def test_snmp_source_with_a_zone_index_is_refused() -> None:
    program = _program("spatiumddi-snmp-reload", '"$SRC_LIST"')
    # The runner splits its list on spaces, so one word stands for the zone.
    proc = _run(program, "fe80::1%plain")
    assert "plain" not in proc.stdout
    assert proc.returncode != 0
