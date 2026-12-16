"""#5582: a demoted member leaves only once the Postgres primary runs on a node
that stays.

A demote cordons its nodes, and CloudNativePG's operator then moves the primary off
them: a switchover of seconds. A leave stops its node's k3s within a second of the
demote's answer, in the middle of it. Nobody could sign in for 110 s when the
operator ran on a leaving node and went with it, and for 85 s when it ran on the
node that stays and waited for the instances that had gone.
"""

from __future__ import annotations

import json

import pytest
from spatium_supervisor import appliance_state as st
from spatium_supervisor import heartbeat as hb
from spatium_supervisor import k8s_api
from structlog.testing import capture_logs

# The seed fixture of the node-loss tests: one tick, every other step stubbed.
from .test_heartbeat_node_loss_3020 import seed  # noqa: F401  (a fixture)

PG = "spatium-control-spatiumddi-postgresql"
ME, OTHER, SEED = "cp-2", "cp-3", "cp-1"


class FakeKube:
    """Three nodes with one Postgres instance each, as a demote to one node
    finds them: both leavers cordoned, ``PG-1`` on the seed. Serves GETs only and
    keeps every request."""

    def __init__(self, primary: str, *, instances: int = 3) -> None:
        self.nodes = {SEED: False, ME: True, OTHER: True}  # name -> cordoned
        self.pods = {f"{PG}-1": SEED, f"{PG}-2": ME, f"{PG}-3": OTHER}
        self.spec: dict = {"instances": instances}
        self.status: dict = {"currentPrimary": primary, "targetPrimary": primary}
        self.role_label = "cnpg.io/instanceRole"
        self.labelled = primary
        self.broken: BaseException | tuple[int, bytes] | None = None
        self.seen: list[tuple[str, str]] = []
        #: called before each read of the Cluster with its number, to move the primary
        self.on_look = lambda look: None

    def moved_to(self, instance: str) -> None:
        self.status = {"currentPrimary": instance, "targetPrimary": instance}
        self.labelled = instance

    @property
    def looks(self) -> int:
        return sum(1 for _m, path in self.seen if "/clusters/" in path)

    def request(self, method, path, body=None, content_type=None):
        self.seen.append((method, path))
        assert method == "GET", "the gate only reads"
        if isinstance(self.broken, BaseException):
            raise self.broken
        if self.broken:
            return self.broken
        name = path.rsplit("/", 1)[1]
        if "/clusters/" in path:
            self.on_look(self.looks)
            return 200, json.dumps({"spec": self.spec, "status": self.status}).encode()
        if "/pods/" in path and name in self.pods:
            role = "primary" if name == self.labelled else "replica"
            pod = {
                "metadata": {"name": name, "labels": {self.role_label: role}},
                "spec": {"nodeName": self.pods[name]},
            }
            return 200, json.dumps(pod).encode()
        if "/nodes/" in path and name in self.nodes:
            node = {"spec": {"unschedulable": True} if self.nodes[name] else {}}
            return 200, json.dumps(node).encode()
        return 404, b"{}"


def _kube(monkeypatch: pytest.MonkeyPatch, primary: str, **kw: object) -> FakeKube:
    kube = FakeKube(primary, **kw)  # type: ignore[arg-type]
    monkeypatch.setattr(k8s_api, "_request", kube.request)
    monkeypatch.setenv("NODE_NAME", ME)
    return kube


# --- why the leave must wait --------------------------------------------------


def test_a_primary_on_a_node_that_stays_holds_nothing(monkeypatch) -> None:
    _kube(monkeypatch, f"{PG}-1")
    assert k8s_api.cnpg_primary_must_move(ME) == ""


def test_the_primary_on_this_node_has_to_move_first(monkeypatch) -> None:
    kube = _kube(monkeypatch, f"{PG}-2")
    kube.nodes[ME] = False  # a cordon that did not land
    assert "this node" in k8s_api.cnpg_primary_must_move(ME)


def test_the_primary_on_the_other_leaving_node_holds_this_one_too(monkeypatch) -> None:
    """The operator that moves it may run here."""
    _kube(monkeypatch, f"{PG}-3")
    reason = k8s_api.cnpg_primary_must_move(ME)
    assert OTHER in reason and "cordoned" in reason


def test_a_move_under_way_holds(monkeypatch) -> None:
    kube = _kube(monkeypatch, f"{PG}-3")
    kube.status["targetPrimary"] = f"{PG}-1"
    assert f"{PG}-3 to {PG}-1" in k8s_api.cnpg_primary_must_move(ME)
    kube.status["targetPrimary"] = "pending"  # a failover that has no target yet
    assert k8s_api.cnpg_primary_must_move(ME)


@pytest.mark.parametrize("label", ["cnpg.io/instanceRole", "role"])
def test_the_service_must_lead_to_the_new_primary(monkeypatch, label: str) -> None:
    """The role label is the operator's last step, and the read-write Service
    follows it: a promoted primary without it gets no client."""
    kube = _kube(monkeypatch, f"{PG}-1")
    kube.role_label, kube.labelled = label, f"{PG}-3"
    assert "label" in k8s_api.cnpg_primary_must_move(ME)
    kube.labelled = f"{PG}-1"
    assert k8s_api.cnpg_primary_must_move(ME) == ""


def test_the_other_instances_need_not_be_healthy_again(monkeypatch) -> None:
    kube = _kube(monkeypatch, f"{PG}-1")
    kube.status.update(instances=3, readyInstances=1, phase="Switchover in progress")
    assert k8s_api.cnpg_primary_must_move(ME) == ""


@pytest.mark.parametrize(("instances", "ever_led"), [(1, True), (3, False)])
def test_one_instance_or_none_that_ever_led_has_nothing_to_move(
    monkeypatch, instances: int, ever_led: bool
) -> None:
    kube = _kube(monkeypatch, f"{PG}-2", instances=instances)
    if not ever_led:
        kube.status = {}
    assert k8s_api.cnpg_primary_must_move(ME) == ""
    assert len(kube.seen) == 1


def test_no_cluster_holds_nothing(monkeypatch) -> None:
    kube = _kube(monkeypatch, f"{PG}-2")
    kube.broken = (404, b"not found")
    assert k8s_api.cnpg_primary_must_move(ME) == ""


@pytest.mark.parametrize(
    "broken",
    [
        RuntimeError("refused"),
        OSError("reset"),
        (503, b"etcd"),
        (403, b"forbidden"),
        (200, b"<html>"),
    ],
)
def test_an_api_that_does_not_answer_is_a_reason_to_wait(monkeypatch, broken) -> None:
    """A right that is missing (403) must not switch the gate off in silence."""
    kube = _kube(monkeypatch, f"{PG}-1")
    kube.broken = broken
    assert k8s_api.cnpg_primary_must_move(ME)


def test_a_primary_whose_pod_or_node_is_gone_is_a_reason_to_wait(monkeypatch) -> None:
    kube = _kube(monkeypatch, f"{PG}-1")
    del kube.nodes[SEED]
    assert SEED in k8s_api.cnpg_primary_must_move(ME)
    del kube.pods[f"{PG}-1"]
    assert f"{PG}-1" in k8s_api.cnpg_primary_must_move(ME)


# --- the wait is short, and bounded -------------------------------------------


class Clock:
    """Time that moves only when the gate sleeps."""

    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def _gate() -> tuple[hb._LeavePrimaryGate, Clock]:
    clock = Clock()
    return hb._LeavePrimaryGate(clock=clock, sleep=clock.sleep), clock


def _hold(gate: hb._LeavePrimaryGate, since: float | None = None) -> bool:
    return gate.hold(hb.structlog.get_logger(), since=since)


def test_the_leave_goes_within_a_second_of_the_move_in_the_same_tick(monkeypatch) -> None:
    kube = _kube(monkeypatch, f"{PG}-3")
    gate, clock = _gate()
    kube.on_look = lambda look: kube.moved_to(f"{PG}-1") if clock.t >= 1008.5 else None
    with capture_logs() as logs:
        assert _hold(gate) is False
    assert clock.t == 1009.0
    assert [e["event"] for e in logs] == ["supervisor.heartbeat.primary_leave_held"]
    assert OTHER in logs[0]["reason"]


def test_a_slow_move_is_waited_for_over_several_ticks(monkeypatch) -> None:
    """One tick does not wait longer than ``TICK_WAIT_S``: the node goes on
    reporting, and the next heartbeat takes the wait up again."""
    kube = _kube(monkeypatch, f"{PG}-3")
    gate, clock = _gate()
    with capture_logs() as logs:
        assert _hold(gate) is True
        assert clock.t == 1000.0 + gate.TICK_WAIT_S
        clock.t += 5
        kube.moved_to(f"{PG}-1")
        assert _hold(gate) is False
    assert len(logs) == 1


def _ticks_until_the_leave_goes(
    gate: hb._LeavePrimaryGate, clock: Clock, apart: float = 2.0
) -> float:
    """Heartbeats ``apart`` seconds apart until one lets the leave go; the seconds
    that took."""
    started = clock.t
    for _tick in range(20):
        if not _hold(gate):
            return clock.t - started
        clock.t += apart
    raise AssertionError("the demote is wedged")


@pytest.mark.parametrize("apart", [2.0, 30.0])
def test_the_bound_is_kept_to_within_one_heartbeat(monkeypatch, apart: float) -> None:
    """2 s apart after a held heartbeat, a whole interval after one that was
    answered at once (``next_heartbeat_delay``), and nobody looks in between."""
    _kube(monkeypatch, f"{PG}-3")
    gate, clock = _gate()
    waited = _ticks_until_the_leave_goes(gate, clock, apart)
    assert gate.MAX_HOLD_S <= waited <= gate.MAX_HOLD_S + apart


@pytest.mark.parametrize("broken", [None, RuntimeError("refused")])
def test_a_primary_that_never_moves_cannot_wedge_a_demote(monkeypatch, broken) -> None:
    kube = _kube(monkeypatch, f"{PG}-3")
    kube.broken = broken
    gate, clock = _gate()
    with capture_logs() as logs:
        waited = _ticks_until_the_leave_goes(gate, clock)
        assert gate.MAX_HOLD_S <= waited <= gate.MAX_HOLD_S + 2
        looked = len(kube.seen)
        assert _hold(gate) is False  # given up once, it does not start over
    assert len(kube.seen) == looked
    assert [(e["event"], e["log_level"]) for e in logs] == [
        ("supervisor.heartbeat.primary_leave_held", "info"),
        ("supervisor.heartbeat.primary_leave_unheld", "warning"),
    ]


def test_both_gates_share_one_bound(monkeypatch) -> None:
    """80 s already went to the synchronous gate: 10 are left."""
    _kube(monkeypatch, f"{PG}-3")
    gate, clock = _gate()
    assert _hold(gate, since=clock.t - 80.0) is False
    assert clock.t == 1010.0


def test_the_next_demote_starts_a_new_wait(monkeypatch) -> None:
    _kube(monkeypatch, f"{PG}-3")
    gate, clock = _gate()
    _ticks_until_the_leave_goes(gate, clock)
    gate.clear()
    clock.t = 5000.0
    assert _hold(gate) is True


# --- in the heartbeat ---------------------------------------------------------


@pytest.fixture
def leaver(seed, monkeypatch: pytest.MonkeyPatch):  # noqa: F811
    """One heartbeat of a demoted member, its answer naming the leave. ``log``
    holds the cluster's reads, the synchronous block's lowering and the leave, in
    order."""
    kube = _kube(monkeypatch, f"{PG}-3")
    log: list[str] = []
    real = kube.request

    def request(method, path, body=None, content_type=None):
        log.append("look" if "/clusters/" in path else "read")
        return real(method, path, body, content_type)

    monkeypatch.setattr(k8s_api, "_request", request)
    monkeypatch.setattr(
        k8s_api,
        "lower_cnpg_synchronous_with_retry",
        lambda target: log.append("sync") or (False, None),
    )
    monkeypatch.setattr(st, "detect_appliance_variant", lambda: "appliance")
    monkeypatch.setattr(st, "cluster_leave_pending", lambda: "leave" not in log)
    monkeypatch.setattr(
        st, "maybe_fire_cluster_leave", lambda role: log.append("leave") or True
    )
    clock = Clock()
    gate = hb._LeavePrimaryGate(clock=clock, sleep=clock.sleep)
    monkeypatch.setattr(hb, "_leave_primary_gate", gate)
    # One clock for both gates, as in the product: the tick hands the start of the
    # synchronous gate's wait to the other one. The machine's own clock is no match
    # for ``clock``: it counts from the boot, so it reads two minutes on a CI runner.
    sync_gate = hb._LeaveSyncGate()
    sync_hold = sync_gate.hold
    monkeypatch.setattr(
        sync_gate, "hold", lambda body, log_: sync_hold(body, log_, now=clock())
    )
    monkeypatch.setattr(hb, "_leave_sync_gate", sync_gate)
    seed.answer.update(
        desired_cluster_role="none",
        control_plane_size=3,
        control_plane_size_target=1,
        desired_postgres_synchronous={"enabled": True, "method": "any", "number": 1},
    )
    seed.kube, seed.log, seed.clock, seed.gate = kube, log, clock, gate
    return seed


def test_a_leaver_waits_for_the_other_leavers_primary(leaver) -> None:
    kube, clock = leaver.kube, leaver.clock
    kube.on_look = lambda look: kube.moved_to(f"{PG}-1") if clock.t >= 1006.0 else None
    assert leaver.tick() is True
    assert leaver.log[0] == "sync"  # the synchronous block first, as before
    assert leaver.log[-1] == "leave" and leaver.log.count("leave") == 1
    assert leaver.log.count("look") == 7
    assert leaver.clock.t == 1006.0


def test_a_leaver_is_not_held_when_the_primary_already_stays(leaver) -> None:
    leaver.kube.moved_to(f"{PG}-1")
    assert leaver.tick() is True
    assert leaver.log == ["sync", "look", "read", "read", "leave"]
    assert leaver.clock.t == 1000.0


def test_a_leaver_with_the_primary_waits_even_without_its_cordon(leaver) -> None:
    """The cordon is best effort, so the node also knows itself by its name."""
    leaver.kube.moved_to(f"{PG}-2")
    leaver.kube.nodes[ME] = False
    assert leaver.tick() is True
    assert "leave" not in leaver.log


def test_no_leave_is_fired_while_the_primary_has_not_moved(leaver) -> None:
    assert leaver.tick() is True
    assert "leave" not in leaver.log
    # The database is back and the next heartbeat is answered: now it goes.
    leaver.kube.moved_to(f"{PG}-1")
    assert leaver.tick() is True
    assert leaver.log[-1] == "leave"


def test_the_synchronous_gates_wait_counts_into_the_same_bound(leaver, monkeypatch) -> None:
    """The two gates together hold a leave no longer than one of them may."""
    monkeypatch.setattr(hb._leave_sync_gate, "since", leaver.clock.t - 85.0)
    assert leaver.tick() is True
    assert leaver.log[-1] == "leave"
    assert leaver.clock.t == 1005.0


def test_a_leave_under_way_asks_nothing(leaver) -> None:
    leaver.log.append("leave")
    assert leaver.tick() is True
    assert "look" not in leaver.log and "sync" not in leaver.log


def test_a_settled_demote_forgets_the_wait(leaver) -> None:
    assert leaver.tick() is True
    assert leaver.gate.since == 1000.0  # from the synchronous gate, on the same clock
    leaver.answer["desired_cluster_role"] = None
    assert leaver.tick() is True
    assert leaver.gate.since is None
