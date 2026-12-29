"""#6941: Redis has a new master in less than a minute also when a vote for one was split.

When the node of the master is lost, two Sentinels are left, and it takes both votes to make
another copy the master. Now and then both begin at the same moment and each votes for itself.
Nobody has a majority, and each tries again after two times its ``failover-timeout``. That was
two minutes for both, so Redis had no master for as long, and the next vote could be split like
the first one.

These tests run the real init script with the chart's own templates, once for each pod, and do
the sum that Sentinel does with the number in its ``sentinel.conf`` (``sentinel.c`` of Redis
8.10.2).

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_chart_redis_split_vote.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
from itertools import combinations
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts" / "spatiumddi"
PLAIN = ROOT / "k8s" / "ha" / "redis-sentinel.yaml"

# Seconds. The first four are Sentinel's own.
FIRST_TRY_S = 7  # after the loss, at the latest: down-after (5), and the other one's word for it
RANDOM_S = 1  # up to this is added to the time of a try, on each Sentinel for itself
GIVES_UP_S = 10  # a try that has no majority by then is over
LOOKS_AGAIN_S = 15  # it tries a pod's last address for so long before it looks the name up
CHOSEN_S = 2  # from the vote to the new master, 0.9 as a rule and 1.3 at the most in 180
BACK_S = 2  # Redis in the old master's pod, once that has seen that nobody was chosen

needs_helm = pytest.mark.skipif(
    shutil.which("helm") is None and not os.environ.get("CI"), reason="helm not installed"
)


def _run(script: str, pod: str, tmp_path: Path, **env: str) -> int:
    """The failover-timeout that the script writes for that pod, in ms, when nobody answers."""
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "clock").write_text("1000")
    for name, text in {
        "redis-cli": "exit 1\n",
        "sleep": 'echo $(($(cat "$FAKE/clock") + $1)) > "$FAKE/clock"\n',
        "date": 'cat "$FAKE/clock"\n',
    }.items():
        (fake / name).write_text(f"#!/bin/sh\n{text}")
        (fake / name).chmod(0o755)
    data = tmp_path / pod
    data.mkdir()
    out = subprocess.run(
        ["sh", "-c", script.replace("/data/", f"{data}/")], capture_output=True, text=True,
        timeout=60, env={"PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "FAKE": str(fake),
                         "HOSTNAME": pod, "DATA_DIR": str(data), **env})
    assert out.returncode == 0 and not out.stderr, out.stderr
    (line,) = [ln.split() for ln in (data / "sentinel.conf").read_text().splitlines()
               if "failover-timeout" in ln]
    assert line[:3] == ["sentinel", "failover-timeout", "mymaster"]
    return int(line[3])


def _chart(tmp_path: Path, *args: str) -> list[int]:
    """The number of each pod, with the chart's defaults and ``args``."""
    out = subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "redis.kind=sentinel",
         "-s", "templates/redis-sentinel.yaml", *args],
        capture_output=True, text=True, check=True,
    ).stdout
    docs = {d["kind"]: d for d in yaml.safe_load_all(out) if d}
    (tmpl := tmp_path / "tmpl").mkdir()
    for name, text in docs["ConfigMap"]["data"].items():
        (tmpl / name).write_text(text)
    spec = docs["StatefulSet"]["spec"]
    (init,) = [c for c in spec["template"]["spec"]["initContainers"]
               if c["name"] == "render-config"]
    env = {e["name"]: e["value"] for e in init["env"] if e.get("value")}
    env["REDIS_DISCOVERY_SECONDS"] = "1"  # nobody answers, so do not ask for a minute
    name = docs["StatefulSet"]["metadata"]["name"]
    return [_run(init["command"][-1], f"{name}-{i}", tmp_path, TMPL_DIR=str(tmpl), **env)
            for i in range(spec["replicas"])]


def _plain(tmp_path: Path) -> list[int]:
    """The same for the manifests without Helm."""
    docs = {d["kind"]: d for d in yaml.safe_load_all(PLAIN.read_text())}
    (conf := tmp_path / "config").mkdir()
    for name, text in docs["ConfigMap"]["data"].items():
        (conf / name).write_text(text)
    spec = docs["StatefulSet"]["spec"]
    (init,) = spec["template"]["spec"]["initContainers"]
    script = init["command"][-1].replace("/config/", f"{conf}/")
    return [_run(script, f"redis-{i}", tmp_path) for i in range(spec["replicas"])]


@needs_helm
@pytest.mark.parametrize("replicas", [3, 5])
def test_no_two_sentinels_try_again_at_the_same_moment(tmp_path, replicas):
    of = _chart(tmp_path, "--set", f"redis.sentinel.replicas={replicas}")
    assert len(of) == replicas
    for a, b in combinations(of, 2):
        # Two tries that split a vote began within a fraction of a second.
        assert 2 * abs(a - b) / 1000 - RANDOM_S >= 1, of
    # The one that gave its vote away does not begin beside the other one, which may take its
    # own number of seconds until the chosen copy is the master.
    assert 2 * min(of) > max(of)


@needs_helm
def test_there_is_a_master_in_less_than_a_minute_after_a_split_vote(tmp_path):
    for a, b in combinations(_chart(tmp_path), 2):  # whichever two are left
        assert FIRST_TRY_S + RANDOM_S + 2 * min(a, b) / 1000 + CHOSEN_S < 60


@needs_helm
def test_a_master_that_was_only_restarted_is_seen_again_before_the_next_try(tmp_path):
    """Its pod waits until the try is over (#6935), and starts as the master when the vote was
    split. The next try must not replace it then."""
    assert 2 * min(_chart(tmp_path)) / 1000 >= GIVES_UP_S + BACK_S + LOOKS_AGAIN_S + 10


@needs_helm
def test_an_operators_own_number_is_kept(tmp_path):
    assert _chart(tmp_path, "--set", "redis.sentinel.failoverTimeoutMs=60000") == [
        60000, 61000, 62000]


@needs_helm
def test_the_manifests_without_helm_have_the_same_numbers(tmp_path):
    (tmp_path / "chart").mkdir()
    assert _plain(tmp_path) == _chart(tmp_path / "chart")
