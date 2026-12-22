"""named gets ``-n`` from the container's CPU quota, not the host's count (#5975)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9


def _spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]) -> list[str]:
    """Start named against a fake cgroup tree and return the argv it got."""
    cgroup = tmp_path / "cgroup"
    cgroup.mkdir()
    for rel, body in files.items():
        (cgroup / rel).parent.mkdir(parents=True, exist_ok=True)
        (cgroup / rel).write_text(body)
    real_quota = bind9._cgroup_cpu_quota
    monkeypatch.setattr(bind9, "_cgroup_cpu_quota", lambda: real_quota(cgroup))
    monkeypatch.setattr(bind9.os, "sched_getaffinity", lambda _pid: set(range(64)))
    monkeypatch.setattr(bind9, "find_running_daemon", lambda comm: None)
    monkeypatch.setattr(bind9, "wait_for_daemon", lambda comm, pid, timeout_s=5.0: True)
    spawned: list[list[str]] = []

    class _Popen:
        pid = 4242

        def __init__(self, cmd: list[str], *a: Any, **kw: Any) -> None:
            spawned.append(list(cmd))

    monkeypatch.setattr(bind9.subprocess, "Popen", _Popen)
    conf = tmp_path / "rendered" / "named.conf"
    conf.parent.mkdir()
    conf.write_text("options {};\n")
    bind9.Bind9Driver(state_dir=tmp_path).start_daemon()
    assert len(spawned) == 1
    assert spawned[0][:4] == ["named", "-f", "-c", str(conf)]
    return spawned[0][4:]


@pytest.mark.parametrize(
    ("files", "extra"),
    [
        # cgroup v2: 0.5, 1 and 2.5 CPUs.
        ({"cpu.max": "50000 100000\n"}, ["-n", "1"]),
        ({"cpu.max": "100000 100000\n"}, ["-n", "1"]),
        ({"cpu.max": "250000 100000\n"}, ["-n", "3"]),
        # cgroup v1.
        ({"cpu/cpu.cfs_quota_us": "150000\n", "cpu/cpu.cfs_period_us": "100000\n"}, ["-n", "2"]),
        # A quota above the CPUs named can run on does not raise the count.
        ({"cpu.max": "12800000 100000\n"}, ["-n", "64"]),
        # No quota: unchanged, named decides.
        ({"cpu.max": "max 100000\n"}, []),
        ({"cpu/cpu.cfs_quota_us": "-1\n", "cpu/cpu.cfs_period_us": "100000\n"}, []),
        ({}, []),
    ],
)
def test_named_worker_threads_follow_the_cpu_quota(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, str],
    extra: list[str],
) -> None:
    assert _spawn(tmp_path, monkeypatch, files) == extra
