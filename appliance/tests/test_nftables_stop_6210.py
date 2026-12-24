"""#6210: stopping or restarting nftables.service leaves other tables alone.

Debian's unit stops with ``nft flush ruleset``, which on the appliance also
removes the tables kube-proxy and flannel use. The drop-in replaces that with a
delete of the tables /etc/nftables.conf defines.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_nftables_stop_6210.py -v
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ETC = Path(__file__).parent.parent / "mkosi.extra" / "etc"
DROP_INS = ETC / "systemd" / "system" / "nftables.service.d"

# The lines of Debian trixie's nftables.service that these drop-ins can change.
DEBIAN_EXEC = {
    "ExecStart": ["/usr/sbin/nft -f /etc/nftables.conf"],
    "ExecReload": ["/usr/sbin/nft -f /etc/nftables.conf"],
    "ExecStop": ["/usr/sbin/nft flush ruleset"],
}


def _effective() -> dict[str, list[str]]:
    """The unit's Exec lines after the drop-ins, as systemd merges them."""
    lines = {key: list(value) for key, value in DEBIAN_EXEC.items()}
    for conf in sorted(DROP_INS.glob("*.conf")):
        section = ""
        for raw in conf.read_text().splitlines():
            line = raw.strip()
            if line.startswith("["):
                section = line
            elif section == "[Service]" and "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                if key in lines:
                    lines[key] = [*lines[key], value] if value else []
    return lines


def _our_tables() -> list[tuple[str, str]]:
    conf = (ETC / "nftables.conf").read_text()
    return re.findall(r"^table (\w+) (\w+) \{", conf, flags=re.MULTILINE)


def _stop_argv() -> list[str]:
    (command,) = _effective()["ExecStop"]
    return shlex.split(command.lstrip("-"))


def test_stop_never_flushes_the_ruleset() -> None:
    assert not any("flush ruleset" in line for line in _effective()["ExecStop"])


def test_stop_deletes_exactly_the_tables_the_appliance_defines() -> None:
    tables = _our_tables()
    assert tables == [("inet", "filter")]
    statements = [s.split() for s in " ".join(_stop_argv()[1:]).split(";")]
    # Each table is created if absent, then deleted: never an error.
    expected = [[verb, "table", *t] for t in tables for verb in ("add", "delete")]
    assert statements == expected


def test_a_failing_stop_does_not_fail_the_unit() -> None:
    (command,) = _effective()["ExecStop"]
    assert command.startswith("-")


def test_start_and_reload_are_debians() -> None:
    effective = _effective()
    assert effective["ExecStart"] == DEBIAN_EXEC["ExecStart"]
    assert effective["ExecReload"] == DEBIAN_EXEC["ExecReload"]


RULESET = """
add table ip nat
add chain ip nat KUBE-SERVICES
add rule ip nat KUBE-SERVICES counter
add table ip6 filter
add table inet filter
add chain inet filter input
"""


def _netns(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "sh", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_stop_command_against_a_real_nft(tmp_path: Path) -> None:
    """In a throwaway network namespace, where the machine allows one."""
    if not shutil.which("nft") or not shutil.which("unshare"):
        pytest.skip("nft or unshare not installed")
    if _netns("nft add table inet probe").returncode != 0:
        pytest.skip("no unprivileged network namespace here")
    ruleset = tmp_path / "rules.nft"
    ruleset.write_text(RULESET)
    argv = _stop_argv()
    stop = shlex.join(["nft", *argv[1:]])
    # Twice: the second stop finds no table of ours and still succeeds.
    done = _netns(f"nft -f {ruleset} && {stop} && {stop} && nft list ruleset")
    assert done.returncode == 0, done.stderr
    assert "table inet filter" not in done.stdout
    assert "table ip6 filter" in done.stdout
    assert "chain KUBE-SERVICES" in done.stdout
