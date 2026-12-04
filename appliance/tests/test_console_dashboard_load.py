"""The console dashboard costs a fixed amount per node (#5350).

Each ``spatium-console`` instance used to fork N + 5 kubectl processes every
5 s (one kubelet stats summary per node, the local one twice), two instances
per node, with no cache and no back-off. These tests run the shipped
functions with ``subprocess.run`` stubbed and count the kubectl processes.

The console imports rich and psutil at load time, which this suite does not
install, so the functions are lifted out of the script, as in
test_console_metrics_token.py.
"""

from __future__ import annotations

import __future__
import ast
import concurrent.futures
import fcntl
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

APPLIANCE = Path(__file__).resolve().parents[1]
CONSOLE = APPLIANCE / "mkosi.extra/usr/local/bin/spatium-console"
UNITS = APPLIANCE / "mkosi.extra/etc/systemd/system"
_NAMES = {
    "DATA_REFRESH_EVERY",
    "SNAPSHOT_BACKOFF_MAX",
    "SNAPSHOT_LOCK_WAIT",
    "_console_run_dir",
    "snapshot_interval",
    "_pods_to_list",
    "collect_kube_snapshot",
    "_read_snapshot",
    "shared_kube_snapshot",
    "merge_pod_stats",
    "cluster_pods",
    "cluster_nodes",
    "cluster_svc_ips",
    "kubelet_summary",
    "pod_stats_from_summary",
    "node_stats_from_summary",
}
LOCAL = "node-0"


def _console() -> dict[str, Any]:
    tree = ast.parse(CONSOLE.read_text(encoding="utf-8"))
    body = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in _NAMES:
            body.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id in _NAMES for t in targets):
                body.append(node)
    namespace: dict[str, Any] = {
        "concurrent": concurrent,
        "fcntl": fcntl,
        "json": json,
        "os": os,
        "subprocess": subprocess,
        "time": time,
        "Path": Path,
    }
    code = compile(
        ast.Module(body=body, type_ignores=[]),
        str(CONSOLE),
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True,
    )
    exec(code, namespace)  # noqa: S102 — the shipped console's own functions
    missing = _NAMES - set(namespace)
    assert not missing, f"not found in spatium-console: {sorted(missing)}"
    # k3s_status also reads the filesystem; its one kubectl call is stubbed.
    namespace["k3s_status"] = lambda: _readyz(namespace)
    return namespace


def _readyz(console: dict[str, Any]) -> tuple[str, str]:
    subprocess.run(["/usr/local/bin/k3s", "kubectl", "get", "--raw=/readyz"])
    return ("k3s · ready", "green")


class _Kubectl:
    """Stands in for ``k3s kubectl``; records every invocation."""

    def __init__(self, nodes: int, healthy: bool = True) -> None:
        self.names = [f"node-{i}" for i in range(nodes)]
        self.healthy = healthy
        self.argvs: list[list[str]] = []
        self.lock = threading.Lock()

    def __call__(self, argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        with self.lock:
            self.argvs.append(argv)
        if not self.healthy:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="refused")
        verb = argv[2:]
        if verb[:2] == ["get", "nodes"]:
            out: Any = {"items": [{"metadata": {"name": n}} for n in self.names]}
        elif verb[:2] == ["get", "--raw"]:
            node = verb[2].split("/")[4]
            out = {
                "node": {"cpu": {"usageNanoCores": 1}},
                "pods": [{"podRef": {"namespace": "ns", "name": f"p-{node}"}}],
            }
        else:
            out = {"items": []}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(out), stderr="")

    def summaries(self) -> list[str]:
        return [
            a[4].split("/")[4] for a in self.argvs if a[3] == "--raw" and "stats/summary" in a[4]
        ]


@pytest.fixture
def run_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SPATIUM_CONSOLE_RUN_DIR", str(tmp_path / "run"))
    return tmp_path / "run"


@pytest.mark.parametrize("nodes", [1, 3, 7, 15])
def test_forks_per_tier_do_not_grow_with_the_cluster(
    nodes: int, run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    console = _console()
    kubectl = _Kubectl(nodes)
    monkeypatch.setattr(subprocess, "run", kubectl)
    console["shared_kube_snapshot"](LOCAL, now=time.time())  # first tier: learns the nodes
    kubectl.argvs.clear()
    console["shared_kube_snapshot"](LOCAL, now=time.time() + 3600)
    snap_calls = len(kubectl.argvs)
    # pods, nodes, svc, local summary, readyz and at most one other node.
    assert snap_calls <= 6, f"{snap_calls} kubectl processes per tier on {nodes} nodes"


def test_the_local_node_is_fetched_once_per_tier(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    console = _console()
    kubectl = _Kubectl(7)
    monkeypatch.setattr(subprocess, "run", kubectl)
    t0 = time.time()
    console["shared_kube_snapshot"](LOCAL, now=t0)
    kubectl.argvs.clear()
    # Move the clock past the snapshot's age so the second call refreshes.
    console["shared_kube_snapshot"](LOCAL, now=t0 + 3600)
    assert kubectl.summaries().count(LOCAL) == 1


def test_other_nodes_are_visited_round_robin(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    console = _console()
    kubectl = _Kubectl(4)
    monkeypatch.setattr(subprocess, "run", kubectl)
    t0 = time.time()
    snap: dict = {}
    for i in range(5):
        snap = console["shared_kube_snapshot"](LOCAL, now=t0 + 3600 * (i + 1))
    remote = [n for n in kubectl.summaries() if n != LOCAL]
    assert remote == ["node-1", "node-2", "node-3", "node-1"]
    stats = console["merge_pod_stats"](snap, LOCAL)
    assert {v[2] for v in stats.values()} == {"node-0", "node-1", "node-2", "node-3"}


def test_two_instances_share_one_fetch(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    console = _console()
    kubectl = _Kubectl(3)
    monkeypatch.setattr(subprocess, "run", kubectl)
    t0 = time.time()
    results: list[dict] = []

    def instance() -> None:
        results.append(console["shared_kube_snapshot"](LOCAL, now=t0))

    threads = [threading.Thread(target=instance) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 2 and results[0]["ts"] == results[1]["ts"]
    assert len(kubectl.argvs) <= 5, "the second instance must read the first's snapshot"


def test_a_dead_writers_lock_does_not_block(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """flock dies with its holder: a lock file left behind is no lock."""
    console = _console()
    kubectl = _Kubectl(1)
    monkeypatch.setattr(subprocess, "run", kubectl)
    run_dir.mkdir(parents=True)
    (run_dir / "kube-snapshot.lock").write_text("")
    snap = console["shared_kube_snapshot"](LOCAL, now=time.time())
    assert snap["nodes"] and kubectl.argvs


def test_failures_back_off(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    console = _console()
    kubectl = _Kubectl(3, healthy=False)
    monkeypatch.setattr(subprocess, "run", kubectl)
    assert [console["snapshot_interval"](f) for f in range(6)] == [5, 10, 20, 40, 60, 60]
    t0 = time.time()
    rounds = []
    for i in range(24):  # two minutes of 5 s tiers
        before = len(kubectl.argvs)
        console["shared_kube_snapshot"](LOCAL, now=t0 + i * 5.0 + 0.001)
        rounds.append(len(kubectl.argvs) - before)
    refreshes = sum(1 for r in rounds if r)
    assert refreshes <= 6, f"a failing apiserver was retried {refreshes} times in 120 s"


def test_recovery_returns_to_the_normal_interval(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    console = _console()
    kubectl = _Kubectl(2, healthy=False)
    monkeypatch.setattr(subprocess, "run", kubectl)
    t0 = time.time()
    for i in range(3):
        console["shared_kube_snapshot"](LOCAL, now=t0 + i * 100)
    kubectl.healthy = True
    snap = console["shared_kube_snapshot"](LOCAL, now=t0 + 400)
    assert snap["fails"] == 0 and console["snapshot_interval"](snap["fails"]) == 5


@pytest.mark.parametrize("unit", ["spatium-console.service", "spatium-console@.service"])
def test_the_units_cap_and_deprioritise_the_dashboard(unit: str) -> None:
    text = (UNITS / unit).read_text()
    lines = {ln.strip() for ln in text.splitlines()}
    assert "CPUQuota=25%" in lines
    assert "CPUWeight=20" in lines
    assert "Nice=10" in lines
    assert "RuntimeDirectory=spatium-console" in lines
    assert "RuntimeDirectoryPreserve=yes" in lines


def test_the_per_node_fan_out_is_gone() -> None:
    assert "def cluster_pod_stats" not in CONSOLE.read_text()
