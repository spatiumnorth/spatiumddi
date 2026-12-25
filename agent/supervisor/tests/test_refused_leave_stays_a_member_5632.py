"""A member whose leave was refused is still a member (#5632).

A demoted node's leave runner (``spatium-cluster-join leave``) refuses when
nothing shows that the node's etcd member was removed: it wipes nothing, starts
k3s again and writes ``failed<TAB>leave refused: ...`` to the join-state
sidecar. The node is still a k3s server and a voter of the shared cluster. Its
supervisor took membership to be "the sidecar reads ``ready``", so from the
refusal on it removed ``spatium.io/role-control-plane`` from its own node and
never put it back: no control-plane pod could be placed there, and a Postgres
instance whose local volume is on that node could not run anywhere. On a
three-node install the instance was still Pending when the rig was removed.

These tests write the real sidecar, and retire it through the real
``mark_cluster_join_state_consumed``, instead of stubbing the accessor. The
heartbeat that reports the refusal is also the one that retires it, and after
that ``read_cluster_join_state`` answers nothing at all: a fix that asked it
would give the label back for one heartbeat at most.

The contract: a refused leave leaves the node everything a member has (the
label, the in-cluster api, the shared chart), reports ``failed`` with its reason
exactly as before, and changes nothing for any other state. #1750's gate still
holds for a join or a leave in flight, a failed join, a node that left, and a
node that was wiped and did not come back.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from spatium_supervisor import appliance_state, heartbeat, k8s_api, service_lifecycle
from spatium_supervisor.config import SupervisorConfig

from .test_role_chart_keeps_other_nodes_agents import (
    MEMBER_1,
    MEMBER_2,
    NO_ROLES,
    SEED_ROLES,
    Cluster,
    _apply,
    _member,
    _seed,
)

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "appliance/mkosi.extra/usr/local/bin/spatium-cluster-join"
LABEL = "spatium.io/role-control-plane"
EXTERNAL_URL = "https://192.0.2.10/"
SEED_URL = "https://192.0.2.10:6443"
_REAL_READ = appliance_state.read_cluster_join_state


def _runner_failures() -> list[str]:
    """Every reason the runner writes with ``failed``, as the script spells it:
    the literals, what its join classifier prints, and what the join says when
    the classifier knows nothing."""
    text = RUNNER.read_text(encoding="utf-8")
    written = re.findall(r'write_state failed "([^"]*)"', text)
    classifier = text[text.index("classify_join_failure() {") : text.index("_k3s_log_since() {")]
    printed = [r for r in re.findall(r"printf '%s' \"([^\"]*)\"", classifier) if r]
    fallback = re.findall(r'\breason="([^"$][^"]*)"', text)
    assert "$reason" in written and printed and fallback, "the runner's failure texts moved"
    return [r for r in written if r != "$reason"] + printed + fallback


def _is_refusal(reason: str) -> bool:
    return reason.startswith(appliance_state._CLUSTER_LEAVE_REFUSED_PREFIX)


REFUSED_NOW = [r for r in _runner_failures() if _is_refusal(r)]
# What the runner wrote in every release that refuses a leave (#1541) before
# #5632: the text on the disk of a node that is already stuck.
REFUSED_SHIPPED = (
    "leave refused: this node's etcd member removal was not confirmed by the cluster, "
    "so the node was not reset (see etcd-evict.log)"
)
REFUSALS = sorted({*REFUSED_NOW, REFUSED_SHIPPED})
# Every other word the runner can leave behind: not a member, whatever is said.
NOT_MEMBERS = [
    f"joining\t{SEED_URL}",
    "leaving\t",
    "left\t",
    "failed\t",
    *(f"failed\t{r}" for r in _runner_failures() if not _is_refusal(r)),
]


class Sidecar:
    """The node's own join-state files, written as the host runner writes them."""

    def __init__(self, root: Path) -> None:
        self.state = root / "cluster-join.state"
        self.consumed = root / "cluster-join.state.consumed"
        self._tick = 0

    def runner_writes(self, line: str) -> None:
        """One ``write_state``: new content under a new mtime."""
        self._tick += 1
        self.state.write_text(f"{line}\n", encoding="utf-8")
        os.utime(self.state, ns=(0, self._tick * 1_000_000_000))

    def retire(self) -> None:
        """The control plane answered with no desired role."""
        appliance_state.mark_cluster_join_state_consumed()


@pytest.fixture()
def sidecar(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Sidecar:
    files = Sidecar(tmp_path)
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "detect_appliance_variant", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "_CLUSTER_JOIN_STATE_SIDECAR", files.state)
    monkeypatch.setattr(appliance_state, "_CLUSTER_JOIN_STATE_CONSUMED", files.consumed)
    return files


@pytest.fixture()
def label_writes(monkeypatch: pytest.MonkeyPatch) -> list[str | None]:
    """What each label PATCH of this node does to the control-plane label."""
    seen: list[str | None] = []

    def _patch(node: str, diff: dict[str, str | None]) -> tuple[bool, str | None]:
        assert node == MEMBER_1
        seen.append(diff[LABEL])
        return True, None

    monkeypatch.setattr(k8s_api, "patch_node_labels", _patch)
    monkeypatch.setenv("NODE_NAME", MEMBER_1)
    return seen


def _cfg(tmp_path: Path) -> SupervisorConfig:
    return SupervisorConfig(
        control_plane_url=EXTERNAL_URL,
        hostname=MEMBER_1,
        state_dir=tmp_path,
        bootstrap_pairing_code="",
        heartbeat_interval_seconds=30,
        k8s_proxy_enabled=False,
        in_pod_firewall_enabled=False,
    )


@pytest.fixture(autouse=True)
def _local_api_up() -> None:
    heartbeat._local_api.update(failures=0, last_failure=0.0, fallback_logged=False)


def _shared_cluster(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Cluster:
    """Three nodes: the seed serves dhcp + dns-bind9 and wrote the role chart,
    both members joined with no role."""
    cluster = Cluster()
    _seed(monkeypatch, cluster)
    assert _apply(tmp_path, SEED_ROLES).state == "ready"
    for name in (MEMBER_1, MEMBER_2):
        _member(monkeypatch, cluster, name=name)
        assert _apply(tmp_path, NO_ROLES).state == "ready"
    return cluster


def _become_member_1(monkeypatch: pytest.MonkeyPatch, cluster: Cluster) -> None:
    """Member-1's supervisor, reading its own sidecar and not a stubbed state."""
    _member(monkeypatch, cluster, name=MEMBER_1)
    monkeypatch.setattr(appliance_state, "read_cluster_join_state", _REAL_READ)


# ---- the contract with the runner --------------------------------------------------


def test_the_runner_refuses_with_the_text_the_supervisor_reads() -> None:
    """One ``write_state failed`` in the script means "still a member", and it is
    the one in the branch that does not wipe."""
    assert len(REFUSED_NOW) == 1
    text = RUNNER.read_text(encoding="utf-8")
    start = text.index('log "LEAVE refused')
    branch = text[start : text.index("exit 1", start)]
    assert "not wiping" in branch and "systemctl start k3s" in branch
    assert f'write_state failed "{REFUSED_NOW[0]}"' in branch
    assert "backup_and_wipe_identity" not in branch


# ---- a refused leave ---------------------------------------------------------------


@pytest.mark.parametrize("consumed", [False, True], ids=["reported", "consumed"])
@pytest.mark.parametrize("reason", REFUSALS)
def test_a_member_whose_leave_was_refused_is_still_a_member(
    sidecar: Sidecar, tmp_path: Path, reason: str, consumed: bool
) -> None:
    sidecar.runner_writes(f"failed\t{reason}")
    if consumed:
        sidecar.retire()
        assert appliance_state.read_cluster_join_state() == (None, None)
    assert appliance_state.is_control_plane_member()
    assert "control-plane" in service_lifecycle.desired_role_set([])
    # What follows membership: the in-cluster api for its own heartbeat and for
    # the role agents on it.
    url = heartbeat._effective_control_plane_url(_cfg(tmp_path))
    assert url.startswith(heartbeat._LOCAL_URLS)
    assert service_lifecycle.role_control_plane_url({"CONTROL_PLANE_URL": EXTERNAL_URL}) == ""


def test_the_label_comes_back_after_a_refusal_and_stays(
    sidecar: Sidecar, label_writes: list[str | None]
) -> None:
    """REGRESSION (#5632), as the heartbeats saw it: a member, its leave in
    flight, the refusal, and the heartbeats after the control plane took note of
    it. The label used to go at the first and never come back."""
    for line in (f"ready\t{SEED_URL}", "leaving\t", f"failed\t{REFUSED_NOW[0]}"):
        sidecar.runner_writes(line)
        assert service_lifecycle.reconcile_node_labels([])[0]
    assert label_writes == ["true", None, "true"]
    sidecar.retire()
    for _ in range(3):
        assert service_lifecycle.reconcile_node_labels([])[0]
        sidecar.retire()
    assert label_writes[3:] == ["true", "true", "true"]


def test_the_refusal_is_reported_as_it_was(sidecar: Sidecar) -> None:
    """The control plane clears the demote and shows the reason on the row from
    this report, and the report is retired so that it cannot clear the node's
    next promote (#590). Membership moves neither."""
    sidecar.runner_writes(f"failed\t{REFUSED_NOW[0]}")
    assert appliance_state.read_cluster_join_state() == ("failed", REFUSED_NOW[0])
    sidecar.retire()
    assert appliance_state.read_cluster_join_state() == (None, None)


@pytest.mark.parametrize("consumed", [False, True], ids=["reported", "consumed"])
def test_a_member_whose_leave_was_refused_writes_a_members_chart(
    monkeypatch: pytest.MonkeyPatch, sidecar: Sidecar, tmp_path: Path, consumed: bool
) -> None:
    """It may write the chart the cluster shares, because what it renders is a
    member's again: the seed's agents kept on, and the in-cluster api. The write
    changes nothing."""
    cluster = _shared_cluster(monkeypatch, tmp_path)
    seed_chart = cluster.values_content
    writes = len(cluster.writes)
    cluster.labels[MEMBER_1].clear()
    _become_member_1(monkeypatch, cluster)
    sidecar.runner_writes(f"failed\t{REFUSED_NOW[0]}")
    if consumed:
        sidecar.retire()
    result = _apply(tmp_path, NO_ROLES)
    assert result.state == "ready" and not result.deferred
    assert len(cluster.writes) == writes + 1
    assert cluster.values_content == seed_chart
    assert cluster.labels[MEMBER_1] == {LABEL: "true"}


def test_a_leave_that_goes_through_after_a_refusal_ends_the_membership(
    sidecar: Sidecar, label_writes: list[str | None]
) -> None:
    """The refusal is the runner's last word only until it writes again."""
    sidecar.runner_writes(f"failed\t{REFUSED_NOW[0]}")
    sidecar.retire()
    for line in ("leaving\t", "left\t"):
        sidecar.runner_writes(line)
        assert not appliance_state.is_control_plane_member()
        assert service_lifecycle.reconcile_node_labels([])[0]
    assert label_writes == [None, None]


# ---- every other state, unchanged --------------------------------------------------


@pytest.mark.parametrize("consumed", [False, True], ids=["reported", "consumed"])
@pytest.mark.parametrize("line", NOT_MEMBERS)
def test_no_other_state_is_a_member(
    monkeypatch: pytest.MonkeyPatch,
    sidecar: Sidecar,
    tmp_path: Path,
    line: str,
    consumed: bool,
) -> None:
    """#1750 holds for a join or leave in flight, a failed join, a node that
    left, and one that was wiped and did not come Ready: no label, the
    configured URL, and not one write to the chart its cluster shares."""
    cluster = _shared_cluster(monkeypatch, tmp_path)
    seed_chart = cluster.values_content
    writes = len(cluster.writes)
    _become_member_1(monkeypatch, cluster)
    sidecar.runner_writes(line)
    if consumed:
        sidecar.retire()
    assert not appliance_state.cluster_leave_refused()
    assert not appliance_state.is_control_plane_member()
    assert "control-plane" not in service_lifecycle.desired_role_set([])
    assert heartbeat._effective_control_plane_url(_cfg(tmp_path)) == EXTERNAL_URL
    result = _apply(tmp_path, NO_ROLES)
    assert result.state == "idle" and result.deferred
    assert len(cluster.writes) == writes
    assert cluster.values_content == seed_chart


def test_a_node_with_no_sidecar_is_not_a_member(sidecar: Sidecar) -> None:
    assert not appliance_state.cluster_leave_refused()
    assert not appliance_state.is_control_plane_member()


def test_only_an_appliance_reads_the_sidecar(
    monkeypatch: pytest.MonkeyPatch, sidecar: Sidecar
) -> None:
    sidecar.runner_writes(f"failed\t{REFUSED_NOW[0]}")
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "docker")
    assert not appliance_state.cluster_leave_refused()
