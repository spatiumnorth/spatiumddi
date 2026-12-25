"""kea-dhcp4 and kea-dhcp6 never get one lease file (#6324).

The v6 name was the v4 one with ``leases4`` swapped for ``leases6``, so a
``KEA_LEASE_FILE`` without it named one file for both, kea-dhcp6 refused the
DHCPv4 header and the container restarted for ever.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from spatium_dhcp_agent.config import AgentConfig
from spatium_dhcp_agent.render_kea import render

ENTRYPOINT = Path(__file__).parents[1] / "images" / "kea" / "entrypoint.sh"

V4_HEADER = (
    b"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,"
    b"fqdn_rev,hostname,state,user_context,pool_id\n"
)
V6_HEADER = (
    b"address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,"
    b"iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,"
    b"hwtype,hwaddr_source,pool_id\n"
)
V4_ROW = b"10.0.0.5,02:00:00:00:00:05,,3600,1900000000,1,0,0,h,0,,0\n"
V6_ROW = b"2001:db8::5,00:01:02,3600,1900000000,1,1800,0,1,128,0,0,h,,0,,,,0\n"

# KEA_LEASE_FILE -> kea-dhcp6's file. The first four work before #6324 too and
# must not move.
NAMES = [
    ("/var/lib/kea/kea-leases4.csv", "/var/lib/kea/kea-leases6.csv"),
    ("/var/lib/kea/site-leases4.csv", "/var/lib/kea/site-leases6.csv"),
    ("/var/lib/kea/leases4", "/var/lib/kea/leases6"),
    ("leases4.db", "leases6.db"),
    ("/var/lib/kea/dhcp.csv", "/var/lib/kea/dhcp-v6.csv"),
    ("/var/lib/kea/dhcp", "/var/lib/kea/dhcp-v6"),
    ("/var/lib/kea/kea.leases.csv", "/var/lib/kea/kea.leases-v6.csv"),
    ("/var/lib/kea/kea-leases6.csv", "/var/lib/kea/kea-leases6-v6.csv"),
    # Kea takes lease files from one directory, so the directory never changes.
    ("/var/lib/kea/leases4/dhcp.csv", "/var/lib/kea/leases4/dhcp-v6.csv"),
    ("/var/lib/kea/leases4/kea-leases4.csv", "/var/lib/kea/leases4/kea-leases6.csv"),
    ("/var/lib/kea//dhcp.csv", "/var/lib/kea/dhcp-v6.csv"),
]


def _config(monkeypatch: pytest.MonkeyPatch, lease_file: str) -> AgentConfig:
    monkeypatch.setenv("SPATIUM_API_URL", "http://api.invalid")
    monkeypatch.setenv("SPATIUM_AGENT_KEY", "k")
    monkeypatch.setenv("KEA_LEASE_FILE", lease_file)
    return AgentConfig.from_env()


@pytest.mark.parametrize(("v4", "v6"), NAMES)
def test_tailer_and_render_name_the_same_v6_file(
    monkeypatch: pytest.MonkeyPatch, v4: str, v6: str
) -> None:
    cfg = _config(monkeypatch, v4)
    assert cfg.kea_lease_file_v6 == Path(v6)
    assert cfg.kea_lease_file_v6 != cfg.kea_lease_file
    rendered = render({}, lease_file=str(cfg.kea_lease_file))
    assert rendered["Dhcp4"]["lease-database"]["name"] == str(Path(v4))
    assert rendered["Dhcp6"]["lease-database"]["name"] == v6


def _start(tmp_path: Path, lease_file: Path) -> tuple[str, str]:
    """Run the entrypoint's own lease-file lines, up to and including the
    checks before each daemon's start. Returns (LEASE_FILE6, output)."""
    match = re.search(
        r"^LEASE_FILE=.*?^check_leases\(\) \{.*?^\}$",
        ENTRYPOINT.read_text(encoding="utf-8"),
        re.DOTALL | re.MULTILINE,
    )
    assert match
    python3 = tmp_path / "python3"
    if not python3.exists():
        python3.symlink_to(sys.executable)
    script = tmp_path / "run.sh"
    script.write_text(f"""set -eu
RUN_AS=""
{match.group(0)}
check_leases 4 "$LEASE_FILE"
check_leases 6 "$LEASE_FILE6"
echo "v6=$LEASE_FILE6"
""")
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "PYTHONPATH": str(Path(__file__).parents[1]),
        "KEA_LEASE_FILE": str(lease_file),
        "CACHE_DIR": str(tmp_path / "state"),
    }
    done = subprocess.run(
        ["dash", str(script)], env=env, capture_output=True, text=True, check=True
    )
    name = re.search(r"^v6=(.*)$", done.stdout, re.M)
    assert name
    return name.group(1), done.stdout + done.stderr


needs_dash = pytest.mark.skipif(shutil.which("dash") is None, reason="needs dash")


@needs_dash
@pytest.mark.parametrize(("v4", "v6"), [n for n in NAMES if n[0].startswith("/")])
def test_entrypoint_names_the_same_v6_file(tmp_path: Path, v4: str, v6: str) -> None:
    lease_file = Path(f"{tmp_path}{v4}")
    lease_file.parent.mkdir(parents=True)
    assert _start(tmp_path, lease_file)[0] == f"{tmp_path}{v6}"


@needs_dash
def test_shared_v4_file_stays_with_kea_dhcp4(tmp_path: Path) -> None:
    lease_file = tmp_path / "dhcp.csv"
    lease_file.write_bytes(V4_HEADER + V4_ROW)
    previous = tmp_path / "dhcp.csv.2"
    previous.write_bytes(V4_HEADER + V4_ROW)
    assert _start(tmp_path, lease_file)[0] == str(tmp_path / "dhcp-v6.csv")
    assert lease_file.read_bytes() == V4_HEADER + V4_ROW
    assert previous.read_bytes() == V4_HEADER + V4_ROW
    assert not (tmp_path / "dhcp-v6.csv").exists()


@needs_dash
def test_shared_file_with_the_v6_header_moves_to_kea_dhcp6(tmp_path: Path) -> None:
    lease_file = tmp_path / "dhcp.csv"
    lease_file.write_bytes(V6_HEADER + V6_ROW)
    (tmp_path / "dhcp.csv.2").write_bytes(V6_HEADER + V6_ROW)
    _, output = _start(tmp_path, lease_file)
    assert (tmp_path / "dhcp-v6.csv").read_bytes() == V6_HEADER + V6_ROW
    assert (tmp_path / "dhcp-v6.csv.2").read_bytes() == V6_HEADER + V6_ROW
    assert not lease_file.exists()
    assert not (tmp_path / "dhcp.csv.2").exists()
    assert "kea_lease_file_handed_to_dhcp6" in output
    assert not list(tmp_path.glob("*.damaged-*"))


@needs_dash
def test_a_v6_file_already_under_its_own_name_is_not_replaced(tmp_path: Path) -> None:
    lease_file = tmp_path / "dhcp.csv"
    lease_file.write_bytes(V6_HEADER + V6_ROW)
    own = tmp_path / "dhcp-v6.csv"
    own.write_bytes(V6_HEADER)
    assert _start(tmp_path, lease_file)[0] == str(own)
    assert own.read_bytes() == V6_HEADER
    # Not lost either: the v4 check keeps the original beside its repair.
    (kept,) = tmp_path.glob("dhcp.csv.damaged-*")
    assert kept.read_bytes() == V6_HEADER + V6_ROW


@needs_dash
def test_the_image_v6_default_as_the_v4_name_is_said(tmp_path: Path) -> None:
    """kea-dhcp6 opens that file before the agent has applied anything."""
    _, output = _start(tmp_path, Path("/var/lib/kea/kea-leases6.csv"))
    assert "kea_lease_file_is_dhcp6_default" in output
