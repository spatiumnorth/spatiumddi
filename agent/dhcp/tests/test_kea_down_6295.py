"""A Kea that keeps dying is reported, and its repaired lease files once (#6295).

In a crash loop the container, the agent with it, lives for seconds: the agent
never found out Kea was down and the server read healthy for ever. The
entrypoint now records a repeated exit, and the heartbeat reports it from the
first beat of the next container on.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from spatium_dhcp_agent import kea_down
from spatium_dhcp_agent.config import AgentConfig
from spatium_dhcp_agent.heartbeat import HeartbeatClient
from spatium_dhcp_agent.lease_repair import REPORT_DIR, write_report

ENTRYPOINT = Path(__file__).parents[1] / "images" / "kea" / "entrypoint.sh"


def _client(cfg: AgentConfig) -> HeartbeatClient:
    return HeartbeatClient(cfg, ["token"])


def test_a_recorded_exit_is_the_daemon_state(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(agent_cfg)
    client.daemon_status = {"status": "ok"}
    kea_down.record_exit(agent_cfg.state_dir, 6, 1)
    # No socket to answer: the daemon is down.
    daemon = client._wire_daemon()
    assert daemon["status"] == "degraded"
    assert daemon["reason"].startswith("kea_crash_loop: kea-dhcp6 (exit code 1)")


@pytest.mark.parametrize(("uptime", "cleared"), [(2, False), (45, True)])
def test_the_record_clears_once_the_daemon_stays_up(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch, uptime: int, cleared: bool
) -> None:
    monkeypatch.setattr(
        kea_down,
        "send_command",
        lambda *a, **k: {"result": 0, "arguments": {"uptime": uptime}},
    )
    client = _client(agent_cfg)
    kea_down.record_exit(agent_cfg.state_dir, 4, 139)
    assert (client._wire_daemon() == {}) is cleared


def test_the_degraded_word_is_taken_back(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With nothing to apply the sync loop says nothing, and the control plane
    would keep the last report."""
    client = _client(agent_cfg)
    kea_down.record_exit(agent_cfg.state_dir, 4, 1)
    assert client._wire_daemon()["status"] == "degraded"
    monkeypatch.setattr(
        kea_down,
        "send_command",
        lambda *a, **k: {"result": 0, "arguments": {"uptime": 60}},
    )
    assert client._wire_daemon() == {"status": "ok"}


class _Plane:
    """A control plane that answers heartbeats; ``refuses`` names fields its
    ``extra="forbid"`` model does not have."""

    def __init__(self, refuses: tuple[str, ...] = (), status: int = 200) -> None:
        self.refuses = refuses
        self.status = status
        self.bodies: list[dict[str, Any]] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.bodies.append(body)
        for field in self.refuses:
            if field in body:
                return httpx.Response(
                    422,
                    json={
                        "detail": [{"loc": ["body", field], "type": "extra_forbidden"}]
                    },
                )
        return httpx.Response(self.status, json={})


def _send(cfg: AgentConfig, plane: _Plane) -> HeartbeatClient:
    client = _client(cfg)
    client._client = lambda timeout=15.0: httpx.Client(  # type: ignore[method-assign]
        base_url="http://cp", transport=httpx.MockTransport(plane.handle)
    )
    client.send_once(announce=True)
    return client


def _queue(cfg: AgentConfig) -> Path:
    write_report(cfg.state_dir, {"id": "a", "family": 4, "file": "kea-leases4.csv"})
    return cfg.state_dir / REPORT_DIR


def test_a_repair_is_reported_once(agent_cfg: AgentConfig) -> None:
    queue = _queue(agent_cfg)
    plane = _Plane()
    client = _send(agent_cfg, plane)
    client.send_once(announce=True)
    assert [r["id"] for r in plane.bodies[0]["lease_repairs"]] == ["a"]
    assert "lease_repairs" not in plane.bodies[1]
    assert list(queue.glob("*.json")) == []


def test_a_report_waits_for_a_control_plane_that_answers(
    agent_cfg: AgentConfig,
) -> None:
    queue = _queue(agent_cfg)
    _send(agent_cfg, _Plane(status=503))
    assert len(list(queue.glob("*.json"))) == 1


def test_an_older_control_plane_still_gets_the_heartbeat(
    agent_cfg: AgentConfig,
) -> None:
    queue = _queue(agent_cfg)
    plane = _Plane(refuses=("lease_repairs",))
    client = _send(agent_cfg, plane)
    assert "lease_repairs" not in plane.bodies[-1]
    # Not lost: offered again after the upgrade.
    assert len(list(queue.glob("*.json"))) == 1
    client.send_once(announce=True)
    assert "lease_repairs" not in plane.bodies[-1]
    assert len(plane.bodies) == 3


@pytest.mark.skipif(shutil.which("dash") is None, reason="needs dash")
@pytest.mark.parametrize("family", ["4", "6"])
@pytest.mark.parametrize(("kea_exit", "expected"), [(3, 3), (0, 1)])
def test_the_supervise_loop_checks_records_and_exits_with_keas_code(
    tmp_path: Path, family: str, kea_exit: int, expected: int
) -> None:
    """Runs the SHIPPED loop with a stub kea that dies at once. ``wait || true;
    code=$?`` reported 0 for every death."""
    name = "supervise_kea" if family == "4" else "supervise_kea6"
    match = re.search(
        rf"^{name}\(\) \{{.*?^\}}$",
        ENTRYPOINT.read_text(encoding="utf-8"),
        re.DOTALL | re.MULTILINE,
    )
    assert match
    calls = tmp_path / "calls"
    stub = tmp_path / "kea_stub"
    stub.write_text(f"exit {kea_exit}\n")
    script = tmp_path / "run.sh"
    # RUN_AS is the word list in front of the daemon: it runs the stub instead.
    script.write_text(f"""set -eu
RUN_AS="sh {stub}" KEA_CFG=x KEA_CFG6=x KEA_PID_FILE=x KEA6_PID_FILE=x
LEASE_FILE=l4 LEASE_FILE6=l6
sleep() {{ :; }}
check_leases() {{ echo "check $1 $2" >> {calls}; }}
record_down() {{ echo "down $1 $2" >> {calls}; }}
{match.group(0)}
rc=0; ( {name} ) || rc=$?
echo "rc=$rc"
""")
    proc = subprocess.run(
        ["dash", str(script)], capture_output=True, text=True, timeout=30, check=False
    )
    assert f"rc={expected}" in proc.stdout, proc.stdout + proc.stderr
    assert f"giving up code={kea_exit}" in proc.stderr
    seen = calls.read_text().splitlines()
    assert seen.count(f"check {family} l{family}") == 5
    # From the second fast exit on.
    assert seen.count(f"down {family} {kea_exit}") == 4


@pytest.mark.skipif(shutil.which("dash") is None, reason="needs dash")
def test_one_name_for_both_families_leaves_the_v4_file_alone(tmp_path: Path) -> None:
    """A ``KEA_LEASE_FILE`` without "leases4" derives the same name for v6. The
    v6 check then rewrote the good v4 file under a v6 header, dropping every
    lease."""
    match = re.search(
        r"^LEASE_FILE=.*?^check_leases\(\) \{.*?^\}$",
        ENTRYPOINT.read_text(encoding="utf-8"),
        re.DOTALL | re.MULTILINE,
    )
    assert match
    lease_file = tmp_path / "dhcp.csv"
    content = (
        b"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,"
        b"fqdn_rev,hostname,state,user_context,pool_id\n"
        b"10.0.0.5,02:00:00:00:00:05,,3600,1900000000,1,0,0,h,0,,0\n"
    )
    lease_file.write_bytes(content)
    (tmp_path / "python3").symlink_to(sys.executable)
    script = tmp_path / "run.sh"
    script.write_text(f"""set -eu
RUN_AS=""
{match.group(0)}
check_leases 4 "$LEASE_FILE"
check_leases 6 "$LEASE_FILE6"
""")
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "PYTHONPATH": str(Path(__file__).parents[1]),
        "KEA_LEASE_FILE": str(lease_file),
        "CACHE_DIR": str(tmp_path / "state"),
    }
    proc = subprocess.run(
        ["dash", str(script)], capture_output=True, env=env, timeout=30, check=False
    )
    assert proc.returncode == 0, proc.stderr
    assert lease_file.read_bytes() == content, proc.stdout + proc.stderr
    assert list(tmp_path.glob("dhcp.csv.*")) == []
