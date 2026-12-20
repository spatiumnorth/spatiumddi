"""spatium-firewall-reload keeps the working drop-in when a new body is refused (#5476).

The runner used to ``rm -f`` ``spatium-role.nft`` when the new body failed its
dry-run, and did not put the previous one back. The kernel kept the old
ruleset until the next nftables load; the next load (a reboot, or any SNMP /
SSH / NTP apply) then came up with no role rules at all. These tests run the
real script against a temp root, with a stub ``nft`` whose ``-c`` fails
whenever the merged drop-in contains the word BAD.

    python3 -m pytest appliance/tests/test_firewall_reload_keeps_drop_in_5476.py -v
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

SCRIPT = (
    Path(__file__).parent.parent
    / "mkosi.extra"
    / "usr"
    / "local"
    / "bin"
    / "spatium-firewall-reload"
)
GOOD_OLD = "# spatium-bootstrap: keep\ntcp dport 2380 accept\n"
GOOD_NEW = "# spatium-bootstrap: keep\ntcp dport 2380 accept\ntcp dport 9100 accept\n"
BAD_NEW = "# spatium-bootstrap: keep\ntcp dport 99999 accept BAD\n"


def _run(tmp_path: Path, *, previous: str | None, body: str) -> tuple[int, Path, Path]:
    nft_d = tmp_path / "nftables.d"
    state = tmp_path / "state"
    nft_d.mkdir()
    state.mkdir()
    if previous is not None:
        (nft_d / "spatium-role.nft").write_text(previous)
    (state / "firewall-pending").write_text("abc123\n" + body)
    conf = tmp_path / "nftables.conf"
    conf.write_text("# base\n")
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    stub = stub_dir / "nft"
    stub.write_text(
        f'#!/bin/sh\nif [ "$1" = -c ]; then\n'
        f'  grep -q BAD "{nft_d}"/*.nft 2>/dev/null && {{ echo "syntax error" >&2; exit 1; }}\n'
        f"fi\nexit 0\n"
    )
    stub.chmod(0o755)
    script = tmp_path / "reload.sh"
    text = SCRIPT.read_text()
    for old, new in (
        ("/etc/nftables.d", str(nft_d)),
        ("/etc/nftables.conf", str(conf)),
        ("/var/lib/spatiumddi/release-state", str(state)),
        ("/tmp/nft-", str(tmp_path / "nft-")),
    ):
        text = text.replace(old, new)
    script.write_text(text)
    env = {**os.environ, "PATH": f"{stub_dir}:{os.environ['PATH']}"}
    r = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, check=False)
    return r.returncode, nft_d, state


def test_good_body_replaces_the_drop_in(tmp_path: Path) -> None:
    rc, nft_d, state = _run(tmp_path, previous=GOOD_OLD, body=GOOD_NEW)
    assert rc == 0
    assert (nft_d / "spatium-role.nft").read_text() == GOOD_NEW
    assert (state / "firewall-applied-status").read_text().strip() == "ok"
    assert not (nft_d / ".spatium-role.nft.prev").exists()


def test_refused_body_keeps_the_previous_drop_in_byte_for_byte(tmp_path: Path) -> None:
    rc, nft_d, state = _run(tmp_path, previous=GOOD_OLD, body=BAD_NEW)
    assert rc == 1
    assert (nft_d / "spatium-role.nft").read_bytes() == GOOD_OLD.encode()
    assert (state / "firewall-applied-status").read_text().strip() == "error:dry-run-post"
    assert not (state / "firewall-pending").exists()  # moved aside, not wedged
    assert list(state.glob("firewall-pending.failed.*"))
    assert not (nft_d / ".spatium-role.nft.prev").exists()


def test_refused_first_body_leaves_no_drop_in_and_says_so(tmp_path: Path) -> None:
    rc, nft_d, state = _run(tmp_path, previous=None, body=BAD_NEW)
    assert rc == 1
    assert not (nft_d / "spatium-role.nft").exists()
    assert (state / "firewall-applied-status").read_text().strip() == "error:dry-run-post"
