"""A first join that etcd refuses with "member count is unequal" (#6397).

The peer etcd asked had not applied the joiner's member add yet. k3s stopped,
the runner rolled back and recorded "k3s did not come Ready within 180s",
though it had waited 20 to 41 seconds. It now starts k3s once more on the same
identity, and records what happened if that is refused too.

These drive the real ``do_join`` against a tmp tree with k3s and systemctl
stubbed: each ``systemctl start k3s`` takes the next outcome, and the journal
holds what that start logged.

HOW TO RUN (from the repo root or this directory):
    python3 -m pytest appliance/tests/test_cluster_join_member_list_6397.py -v
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

SCRIPT = (
    Path(__file__).parent.parent / "mkosi.extra" / "usr" / "local" / "bin" / "spatium-cluster-join"
)

# The issue's line, inside k3s's shutdown message.
REFUSED = (
    'level=error msg="Shutdown request received: \\"etcd cluster join failed: error '
    "validating peerURLs {ClusterID:1 Members:[a b] RemovedMemberIDs:[]}: member count "
    'is unequal\\""'
)
# What k3s logs on a start that finds its member already added, before etcd runs.
STARTING_JOIN = 'level=info msg="Starting etcd to join cluster with members [a b c]"'
OTHER_EXIT = 'level=info msg="something unremarkable"'
RETRIED = "member count is unequal): the join is retried by itself"


def _join(
    tmp_path: Path,
    starts: list[tuple[int, str]],
    ready: int = 0,
    etcd_config: Path | None = None,
) -> tuple[int, str, str, int]:
    """Run do_join. ``starts`` is (exit status, journal) per ``systemctl start
    k3s``. Returns (rc, state line, runner log, number of starts)."""
    rs = tmp_path / "release-state"
    rs.mkdir()
    (rs / "cluster-join-pending").write_text(
        "SPATIUMDDI-CLUSTER-JOIN-CONFIRM-V1\nhttps://10.0.0.1:6443\nK10seed::server:s\n"
    )
    config = tmp_path / "config.yaml"
    config.write_text("cluster-init: true\n")
    for n, (rc, journal) in enumerate(starts, 1):
        (tmp_path / f"start{n}.rc").write_text(str(rc))
        (tmp_path / f"start{n}.log").write_text(journal + "\n")
    driver = f"""
        source "{SCRIPT}"
        n=0
        systemctl() {{
            case "$1" in stop|start) echo "$1" >> "{tmp_path}/calls" ;; esac
            [ "$1" != is-active ] || return 3
            [ "$1" = start ] || return 0
            n=$((n + 1))
            cp "{tmp_path}/start$n.log" "{tmp_path}/journal"
            return "$(cat "{tmp_path}/start$n.rc")"
        }}
        wait_ready() {{ return {ready}; }}
        clean_k3s_runtime() {{ echo clean >> "{tmp_path}/calls"; }}
        _k3s_log_since() {{ cat "{tmp_path}/journal" 2>/dev/null; }}
        trap 'echo "$n" > "{tmp_path}/count"' EXIT
        do_join
    """
    env = {
        **os.environ,
        "SPATIUM_CLUSTER_JOIN_LIB": "1",
        "SPATIUM_MEMBER_LIST_RETRY_DELAY": "0",
        "SPATIUM_RELEASE_STATE": str(rs),
        "SPATIUM_LOG_DIR": str(tmp_path / "log"),
        "SPATIUM_K3S_CONFIG": str(config),
        "SPATIUM_K3S_DROPIN_DIR": str(tmp_path / "dropin"),
        "SPATIUM_K3S_SERVER_DIR": str(tmp_path / "server"),
        "SPATIUM_K3S_AGENT_DIR": str(tmp_path / "agent"),
        "SPATIUM_K3S_NODE_PASSWORD": str(tmp_path / "node-password"),
        "SPATIUM_K3S_KUBECONFIG": str(tmp_path / "k3s.yaml"),
        "SPATIUM_FLANNEL_SUBNET_ENV": str(tmp_path / "subnet.env"),
        "SPATIUM_CNI_NETWORKS_DIR": str(tmp_path / "cni"),
        "SPATIUM_ETCD_CONFIG_FILE": str(etcd_config or tmp_path / "no-etcd-config"),
        "SPATIUM_ETCD_MEMBER_SIDECAR": str(tmp_path / "no-member-marker"),
    }
    proc = subprocess.run(
        ["bash", "-c", driver], env=env, capture_output=True, text=True, check=False
    )
    state = (rs / "cluster-join.state").read_text().strip()
    return proc.returncode, state, proc.stderr, int((tmp_path / "count").read_text())


def test_a_refused_join_is_started_once_more_and_succeeds(tmp_path: Path) -> None:
    rc, state, log, starts = _join(tmp_path, [(1, REFUSED), (0, STARTING_JOIN)])
    assert rc == 0, log
    assert state == "ready\thttps://10.0.0.1:6443"
    assert starts == 2
    assert "rolling back" not in log
    assert (tmp_path / "dropin" / "spatium-cluster.yaml").exists()


def test_a_second_refusal_rolls_back_and_says_why(tmp_path: Path) -> None:
    """The second start logs "Starting etcd to join ..." before etcd refuses:
    that must not count as membership, and there is no third start by hand (the
    third is the rollback's own, on the node's standalone identity)."""
    rc, state, log, starts = _join(
        tmp_path, [(1, REFUSED), (1, f"{STARTING_JOIN}\n{REFUSED}"), (0, "")]
    )
    assert rc == 1, log
    assert state.startswith("failed\t") and state.endswith(RETRIED), state
    assert starts == 3
    assert "rolling back" in log and "NOT rolling back" not in log
    assert not (tmp_path / "dropin" / "spatium-cluster.yaml").exists()
    assert "cluster-init: true" in (tmp_path / "config.yaml").read_text()


def test_a_k3s_that_stopped_is_not_reported_as_a_180s_wait(tmp_path: Path) -> None:
    rc, state, log, starts = _join(tmp_path, [(1, OTHER_EXIT), (0, "")])
    assert rc == 1, log
    assert state == "failed\tk3s stopped before the node was Ready"
    assert starts == 2, "only the member-list refusal is started again"


def test_a_real_ready_timeout_keeps_its_wording(tmp_path: Path) -> None:
    rc, state, log, starts = _join(tmp_path, [(0, OTHER_EXIT), (0, "")], ready=1)
    assert rc == 1, log
    assert state == "failed\tk3s did not come Ready within 180s"


def test_a_refusal_logged_by_a_k3s_that_did_start_changes_nothing(tmp_path: Path) -> None:
    """systemd restarts a k3s that exits, so an old refusal can sit in the log
    of a start that succeeded."""
    rc, state, log, starts = _join(tmp_path, [(0, f"{REFUSED}\n{OTHER_EXIT}")])
    assert rc == 0, log
    assert starts == 1
    assert state.startswith("ready\t")


def _assert_k3s_is_stopped_at_every_cleanup(tmp_path: Path) -> None:
    """``clean_k3s_runtime`` is only safe on a stopped k3s: the last thing done
    to the unit before every cleanup must be a stop."""
    calls = (tmp_path / "calls").read_text().split()
    assert "clean" in calls
    last = None
    for call in calls:
        if call == "clean":
            assert last != "start", calls
            assert last == "stop", calls
        else:
            last = call


def test_k3s_is_stopped_at_every_cleanup_of_a_twice_refused_join(tmp_path: Path) -> None:
    _join(tmp_path, [(1, REFUSED), (1, REFUSED), (0, "")])
    _assert_k3s_is_stopped_at_every_cleanup(tmp_path)


def test_a_redriven_member_stops_an_activating_k3s_before_cleaning(tmp_path: Path) -> None:
    """``is-active`` is false for a k3s that is starting or between two
    restarts, not only for a stopped one."""
    (tmp_path / "dropin").mkdir()
    (tmp_path / "dropin" / "spatium-cluster.yaml").write_text("server: https://10.0.0.1:6443\n")
    (tmp_path / "etcd-config").write_text("name: x\n")
    rc, state, log, _ = _join(
        tmp_path, [(0, "")], etcd_config=tmp_path / "etcd-config"
    )
    assert rc == 0, log
    assert "re-driving without an identity wipe" in log
    _assert_k3s_is_stopped_at_every_cleanup(tmp_path)
