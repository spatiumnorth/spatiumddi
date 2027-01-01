"""One failed request does not end the check after a node, or leave a node held (#7249).

Two places of a rolling upgrade still took one failed request to the API server as
the last word:

* The check after a node asks for the control plane's Deployments every 3 seconds.
  One 403 ended the run. An API server that has just started gives one for a moment
  (#7149).
* A node whose upgrade failed is given back: it is uncordoned, and the database's
  maintenance window ends. Each was tried once. The API server that was away when
  the step failed is often still away a second later, and the node stayed held.

Now the 403 is asked again twice, and giving a node back for one minute. That minute
comes late, when the run's Lease may have run out and another drive may have the node.
So every try first looks who holds the Lease, and a second uncordon first looks at the
node: the one before may have got through, and only its answer was lost.

The API server's answers are scripted, on a clock that only waiting moves. The helpers
in ``k8s.py`` and everything above them run as they are.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services.appliance import k8s
from app.services.appliance.slot_image_target import SlotImageTarget
from app.services.upgrades import alerts, kubeapi_retry, mutex, orchestrator, per_node, preflight

REFUSED = "[Errno 111] Connection refused"
TIMED_OUT = "The read operation timed out"  # said after the whole socket timeout
LOST = "answer lost"  # the server did it, and nobody heard
PASSING = [REFUSED, TIMED_OUT, 408, 409, 429, 500, 503, 403]

BUDGET_S = 60.0  # to give a node back, the cordon and the window together
QUESTION_S = 10.0  # the longest that one request takes
ME = "worker-0_aaaa"
OTHER = "worker-1_bbbb"


class _Cluster:
    """node-1, held by a run whose step has failed, behind an API server with bad
    moments."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.cordoned = True
        self.window = True
        # The run's Lease: who holds it, and when it was last renewed.
        self.holder: str | None = ME
        self.renewed_at = self.now
        self.asked: list[str] = []
        self.done: list[str] = []
        # What is wrong with a request ("lease", "node", "uncordon", "window" or
        # "deployments") right now, if anything.
        self.fails: Callable[[str], int | str | None] = lambda _request: None
        # What happens beside the drive, and when.
        self.later: list[tuple[float, Callable[[], None]]] = []
        self.deployments: list[int] = []

    def request(self, method: str, path: str, **_kwargs: Any) -> tuple[int, bytes]:
        self._catch_up()
        what = {
            "leases": "renewal" if method == "PATCH" else "lease",
            "clusters": "window",
            "deployments": "deployments",
            "nodes": "uncordon" if method == "PATCH" else "node",
        }[path.split("?")[0].rstrip("/").split("/")[-1 if "?" in path else -2]]
        self.asked.append(what)
        failure = self.fails(what)
        if failure in (TIMED_OUT, LOST):
            self.now += QUESTION_S
        if failure == LOST:
            self._answer(what)
        if isinstance(failure, str):
            raise k8s.KubeapiUnavailableError(f"kubeapi {method} {path}: {failure}")
        if failure is not None:
            return failure, b"no"
        return self._answer(what)

    def _answer(self, what: str) -> tuple[int, bytes]:
        if what == "uncordon":
            self.cordoned = False
            self.done.append(what)
        if what == "window":
            self.window = False
            self.done.append(what)
        if what == "renewal":
            self.renewed_at = self.now
        if what == "lease" and self.holder is None:
            return 404, b"no"
        renewed = datetime.now(UTC) - timedelta(seconds=self.now - self.renewed_at)
        body: dict[str, Any] = {
            "lease": {
                "metadata": {"resourceVersion": "7"},
                "spec": {
                    "holderIdentity": self.holder,
                    "leaseDurationSeconds": int(orchestrator.LEASE_DURATION_S),
                    "renewTime": renewed.isoformat(),
                },
            },
            "node": {"spec": {"unschedulable": True} if self.cordoned else {}},
            "deployments": {"items": [_deployment(self.deployments)]},
        }.get(what, {})
        return 200, json.dumps(body).encode()

    def _catch_up(self) -> None:
        for at, change in [event for event in self.later if event[0] <= self.now]:
            self.later.remove((at, change))
            change()

    def away(self, start: float, end: float, how: int | str = REFUSED) -> None:
        """Every request between these two moments fails."""
        began = self.now
        self.fails = lambda _r: how if start <= self.now - began < end else None

    def after(self, delay_s: float, **state: Any) -> None:
        """Something else changes this in the cluster, so many seconds from now."""
        at = self.now + delay_s
        self.later.append((at, lambda: self.__dict__.update({**state})))

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, delay_s: float) -> None:
        self.now += delay_s
        self._catch_up()


def _deployment(available: list[int]) -> dict[str, Any]:
    ready = available.pop(0) if available else 1
    return {
        "metadata": {"name": "api", "generation": 1},
        "spec": {"replicas": 1},
        "status": {
            "observedGeneration": 1,
            "updatedReplicas": 1,
            "availableReplicas": ready,
            "replicas": 1,
        },
    }


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch) -> _Cluster:
    server = _Cluster()
    config = k8s._Config(host="k", port=443, token="t", ca_path="/ca", namespace="spatium")
    monkeypatch.setattr(k8s, "get_config", lambda: config)
    monkeypatch.setattr(k8s, "_request", server.request)
    monkeypatch.setattr(per_node, "time", server)
    monkeypatch.setattr(kubeapi_retry, "time", server)
    monkeypatch.setattr(asyncio, "sleep", server.sleep)
    return server


async def _give_back(
    cluster: _Cluster, *, holder: str | None = ME, skip: str | None = None
) -> tuple[per_node.StepResult, float]:
    """The release of node-1, and how long it took."""
    began = cluster.now
    step = await per_node._step_release_node(
        "node-1", "pg", "spatium", clear_window=True, uncordon_skip_reason=skip, lease_holder=holder
    )
    return step, cluster.now - began


def _held(step: per_node.StepResult) -> list[str]:
    """What the alert and the console say is still held."""
    failure = alerts.release_failure([step])
    return failure[1] if failure is not None else []


# ── giving the node back ─────────────────────────────────────────────


@pytest.mark.parametrize("request_", ["lease", "uncordon", "window"])
@pytest.mark.parametrize("failure", PASSING)
async def test_a_node_is_given_back_past_one_failed_request(
    cluster: _Cluster, failure: int | str, request_: str
) -> None:
    cluster.fails = lambda r: failure if (r, cluster.asked.count(r)) == (request_, 1) else None
    step, _took = await _give_back(cluster)
    assert step.ok, step.error
    assert (cluster.cordoned, cluster.window) == (False, False)
    assert cluster.done == ["uncordon", "window"]
    assert step.detail["uncordon_ok"] and step.detail["maintenance_window_cleared"]


@pytest.mark.parametrize("how", [REFUSED, TIMED_OUT, 503])
async def test_a_node_is_given_back_when_the_api_server_returns(
    cluster: _Cluster, how: int | str
) -> None:
    cluster.away(0.0, 35.0, how)
    step, took = await _give_back(cluster)
    assert step.ok, step.error
    assert cluster.done == ["uncordon", "window"]
    assert 35 <= took < 35 + QUESTION_S


@pytest.mark.parametrize("how", [REFUSED, TIMED_OUT, 503])
async def test_an_api_server_that_stays_away_ends_the_release_and_both_are_named(
    cluster: _Cluster, how: int | str
) -> None:
    cluster.away(0.0, 3600.0, how)
    step, took = await _give_back(cluster)
    assert step.ok is False
    assert BUDGET_S - 2 * QUESTION_S < took <= BUDGET_S
    assert step.error is not None and step.error.startswith("compensating uncordon failed: ")
    assert str(how) in step.error  # its last words
    assert _held(step) == ["cordon", "maintenance_window"]
    assert step.detail["uncordon_ok"] is False


async def test_the_cordon_and_the_window_share_one_minute(cluster: _Cluster) -> None:
    # The uncordon gets through after 30 s. The database's operator never answers.
    cluster.fails = lambda r: 500 if r == "window" or cluster.now < 1030 else None
    step, took = await _give_back(cluster)
    assert step.ok is False
    assert BUDGET_S - 2 * QUESTION_S < took <= BUDGET_S
    assert (cluster.cordoned, cluster.window) == (False, True)
    assert step.error is not None
    assert step.error.startswith("uncordon ok, compensating maintenance-window clear failed: ")
    assert _held(step) == ["maintenance_window"]
    assert step.detail["uncordon_ok"] is True


async def test_the_window_is_always_tried_once(cluster: _Cluster) -> None:
    # The uncordon took the whole minute.
    cluster.away(0.0, 48.0)
    step, took = await _give_back(cluster)
    assert step.ok, step.error
    assert took >= 48 and cluster.done == ["uncordon", "window"]


async def test_a_node_that_an_operator_had_cordoned_stays_so_and_the_window_ends(
    cluster: _Cluster,
) -> None:
    cluster.away(0.0, 20.0)
    step, _took = await _give_back(cluster, skip="the node was already cordoned before the upgrade")
    assert step.ok, step.error
    assert (cluster.cordoned, cluster.window) == (True, False)


# ── a considered no ──────────────────────────────────────────────────


@pytest.mark.parametrize("status", [401, 404, 422])
async def test_a_node_that_is_gone_is_not_asked_for_again(cluster: _Cluster, status: int) -> None:
    cluster.fails = lambda r: status if r == "uncordon" else None
    step, took = await _give_back(cluster)
    assert (step.ok, cluster.asked.count("uncordon"), took) == (False, 1, 0.0)
    assert step.error is not None
    assert step.error.startswith(f"compensating uncordon failed: kubeapi status {status}")
    assert _held(step) == ["cordon", "maintenance_window"]


@pytest.mark.parametrize("request_", ["lease", "uncordon"])
async def test_a_403_that_stays_is_said_soon(cluster: _Cluster, request_: str) -> None:
    cluster.fails = lambda r: 403 if r == request_ else None
    step, took = await _give_back(cluster)
    assert (step.ok, cluster.asked.count(request_), took) == (False, 3, 6.0)
    assert step.error is not None
    assert step.error.startswith("compensating uncordon failed: kubeapi status 403")


async def test_a_403_is_counted_once_for_both(cluster: _Cluster) -> None:
    cluster.fails = lambda r: (
        403 if r == "window" or (r, cluster.asked.count(r)) == ("uncordon", 1) else None
    )
    step, took = await _give_back(cluster)
    assert (step.ok, cluster.asked.count("window"), took) == (False, 2, 6.0)
    assert _held(step) == ["maintenance_window"]


# ── whose node it is ─────────────────────────────────────────────────


@pytest.mark.parametrize("holder", [OTHER, None, ""])
async def test_a_run_that_lost_its_lease_leaves_the_node_alone(
    cluster: _Cluster, holder: str | None
) -> None:
    cluster.holder = holder
    step, took = await _give_back(cluster)
    assert (step.ok, cluster.done, took) == (False, [], 0.0)
    assert step.error is not None and f"held by {holder or 'nobody'}" in step.error
    assert _held(step) == ["cordon", "maintenance_window"]


async def test_a_node_that_another_drive_took_meanwhile_is_not_uncordoned(
    cluster: _Cluster,
) -> None:
    # The API server is away for 30 s. Another drive has the run when it returns,
    # and is in the middle of draining this node.
    cluster.away(0.0, 30.0)
    cluster.after(29.0, holder=OTHER, renewed_at=1029.0)
    step, took = await _give_back(cluster)
    assert (step.ok, cluster.done) == (False, [])
    assert took < 40
    assert step.error is not None and f"held by {OTHER}" in step.error


async def test_a_window_that_another_drive_needs_is_not_ended(cluster: _Cluster) -> None:
    cluster.fails = lambda r: 500 if (r, cluster.asked.count(r)) == ("window", 1) else None
    cluster.after(2.0, holder=OTHER)
    step, _took = await _give_back(cluster)
    assert cluster.done == ["uncordon"] and cluster.window
    assert _held(step) == ["maintenance_window"]


async def test_a_lease_that_ran_out_is_waited_for_until_the_run_has_renewed_it(
    cluster: _Cluster,
) -> None:
    # The API server was away for longer than the Lease lives, and is back. Until the
    # renewal lands, which goes on beside the drive, any other drive may take it.
    cluster.renewed_at = cluster.now - orchestrator.LEASE_DURATION_S - 1
    cluster.after(14.0, renewed_at=cluster.now + 14)
    step, took = await _give_back(cluster)
    assert step.ok, step.error
    assert cluster.done == ["uncordon", "window"]
    assert 14 <= took <= 17


class _VirtualTime(asyncio.SelectorEventLoop):
    """Its clock jumps to the next thing that is due: tasks beside each other keep
    their order, and nobody waits."""

    now = 0.0

    def time(self) -> float:
        return self.now

    def _run_once(self) -> None:
        due = [timer.when() for timer in self._scheduled if not timer.cancelled()]
        if due and not self._ready:
            self.now = max(self.now, min(due))
        super()._run_once()


@pytest.mark.parametrize("how", [REFUSED, TIMED_OUT])
def test_the_runs_own_renewal_takes_such_a_lease_back_in_time(
    monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    # The product's renewal beside the release. The API server was away for longer than
    # the Lease lives and is back as the release begins, at every moment of the
    # renewal's round: 15 s between two tries, and 10 s for one that hangs.
    async def _inline(work: Callable[..., Any], *args: Any) -> Any:
        return work(*args)

    async def _drive(cluster: _Cluster, away_s: float) -> tuple[per_node.StepResult, float]:
        stop, done = asyncio.Event(), asyncio.Event()
        renewal = asyncio.create_task(orchestrator._lease_renewal_loop(stop, ME, done, cluster.now))
        cluster.away(0.0, away_s, how)
        await asyncio.sleep(away_s)
        assert cluster.now - cluster.renewed_at > orchestrator.LEASE_DURATION_S
        released = await _give_back(cluster)
        done.set()
        await renewal
        return released

    config = k8s._Config(host="k", port=443, token="t", ca_path="/ca", namespace="spatium")
    monkeypatch.setattr(k8s, "get_config", lambda: config)
    monkeypatch.setattr(asyncio, "to_thread", _inline)
    for second in range(26):
        with asyncio.Runner(loop_factory=_VirtualTime) as runner:
            loop = runner.get_loop()
            clock = MagicMock(monotonic=loop.time)

            class _Beside(_Cluster):
                now = property(lambda _self: loop.now, lambda _self, at: setattr(loop, "now", at))

            cluster = _Beside()
            monkeypatch.setattr(k8s, "_request", cluster.request)
            monkeypatch.setattr(orchestrator, "_monotonic", loop.time)
            monkeypatch.setattr(per_node, "time", clock)
            monkeypatch.setattr(kubeapi_retry, "time", clock)
            step, took = runner.run(_drive(cluster, 700.0 + second))
        assert step.ok, (second, step.error)
        assert took <= 15 + QUESTION_S + 3, second


async def test_a_lease_that_ran_out_for_good_ends_the_release(cluster: _Cluster) -> None:
    cluster.renewed_at = cluster.now - orchestrator.LEASE_DURATION_S - 1
    step, took = await _give_back(cluster)
    assert (step.ok, cluster.done) == (False, [])
    assert took <= BUDGET_S
    assert step.error is not None and "run out" in step.error


async def test_a_cordon_that_somebody_has_set_since_is_left_alone(cluster: _Cluster) -> None:
    # The node is given back, but the answer is lost. While the run is still busy with
    # the window, an operator cordons the node.
    cluster.fails = lambda r: (
        {"uncordon": LOST, "window": 500}.get(r) if cluster.now < 1030 else None
    )
    cluster.after(20.0, cordoned=True)
    step, _took = await _give_back(cluster)
    assert step.ok, step.error
    assert cluster.cordoned  # by the operator
    assert cluster.asked.count("uncordon") == 1


async def test_a_second_uncordon_waits_until_the_node_can_be_looked_at(cluster: _Cluster) -> None:
    cluster.fails = lambda r: (
        LOST
        if (r, cluster.asked.count(r)) == ("uncordon", 1)
        else 503 if r == "node" and cluster.now < 1030 else None
    )
    step, _took = await _give_back(cluster)
    assert step.ok, step.error
    assert cluster.asked.count("uncordon") == 1


async def test_an_uncordon_that_did_not_land_is_sent_again(cluster: _Cluster) -> None:
    cluster.fails = lambda r: 503 if r == "uncordon" and cluster.now < 1010 else None
    step, _took = await _give_back(cluster)
    assert step.ok, step.error
    assert not cluster.cordoned and cluster.asked.count("node") == 4


# ── what a longer release must not break ─────────────────────────────


@pytest.mark.parametrize("helper", ["get_lease", "uncordon_node", "patch_cnpg_maintenance_window"])
async def test_a_request_that_hangs_does_not_hold_up_the_renewal_of_the_lease(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, helper: str
) -> None:
    # The run's Lease is renewed by a task beside the drive, on the same loop.
    renewed = threading.Event()
    real = getattr(k8s, helper)

    def _hangs(*args: Any, **kwargs: Any) -> Any:
        assert renewed.wait(5), "the loop stood still"
        return real(*args, **kwargs)

    async def _renew() -> None:
        renewed.set()

    monkeypatch.setattr(k8s, helper, _hangs)
    (step, _took), _ = await asyncio.gather(_give_back(cluster), _renew())
    assert step.ok, step.error


@pytest.mark.parametrize(("taken_by", "given_back"), [(None, True), (OTHER, False)])
async def test_the_chain_gives_the_node_back_only_under_its_own_lease(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, taken_by: str | None, given_back: bool
) -> None:
    async def _ok(*_args: Any, **_kwargs: Any) -> per_node.StepResult:
        return per_node.StepResult(name="cordon", started_at="t").finish(True)

    async def _drain(_node: str) -> per_node.StepResult:
        return per_node.StepResult(name="drain", started_at="t").finish(False, error="pods stayed")

    for step in per_node.CHAIN:
        if hasattr(per_node, f"_step_{step}"):
            monkeypatch.setattr(per_node, f"_step_{step}", _ok)
    monkeypatch.setattr(per_node, "_step_drain", _drain)
    cluster.away(0.0, 20.0)
    if taken_by is not None:
        cluster.after(10.0, holder=taken_by)
    result = await per_node.single_node_upgrade(
        MagicMock(commit=AsyncMock()),
        node_name="node-1",
        target_version="1.1.2",
        slot_image=SlotImageTarget(url="http://mirror/x.raw.xz"),
        cnpg_cluster_name="pg",
        cnpg_namespace="spatium",
        lease_holder=ME,
    )
    assert (result.failed_at, result.error) == ("drain", "pods stayed")
    assert result.steps[-1].name == "release_node"
    assert result.steps[-1].ok is given_back
    assert (cluster.cordoned, cluster.window) == (not given_back, not given_back)


# ── the check after a node ───────────────────────────────────────────


@pytest.fixture
def checked(cluster: _Cluster, monkeypatch: pytest.MonkeyPatch) -> _Cluster:
    ok = MagicMock(level="ok")
    monkeypatch.setattr(preflight, "check_replication_lag", AsyncMock(return_value=ok))
    monkeypatch.setattr(preflight, "check_quorum", MagicMock(return_value=ok))
    return cluster


async def _check(cluster: _Cluster) -> tuple[per_node.StepResult, float]:
    began = cluster.now
    step = await per_node._step_cluster_verify("1.1.2", control_plane_release="spatium")
    return step, cluster.now - began


@pytest.mark.parametrize("answers", [[403], [403, 403], [403, REFUSED, 503, 403]])
async def test_the_check_after_a_node_gets_past_a_403_of_the_first_moments(
    checked: _Cluster, answers: list[int | str]
) -> None:
    checked.fails = lambda _r: answers.pop(0) if answers else None
    step, _took = await _check(checked)
    assert step.ok, step.error


async def test_a_403_that_stays_ends_the_check_soon_in_the_same_words(checked: _Cluster) -> None:
    checked.fails = lambda _r: 403
    step, took = await _check(checked)
    assert (step.ok, len(checked.asked), took) == (False, 3, 6.0)
    selector = per_node.control_plane_selector("spatium")
    assert step.error == (
        f"control-plane Deployments: kubeapi answered 403 listing Deployments ({selector}); "
        "check the api ServiceAccount's RBAC (deployments: list) and the release namespace"
    )


async def test_the_403s_of_a_whole_check_are_counted_together(checked: _Cluster) -> None:
    # Good answers between them do not start the count again.
    checked.deployments = [0] * 100
    checked.fails = lambda _r: 403 if len(checked.asked) % 2 else None
    step, _took = await _check(checked)
    assert (step.ok, len(checked.asked)) == (False, 5)


@pytest.mark.parametrize("status", [401, 404])
async def test_a_401_and_a_404_still_end_the_check_at_once(checked: _Cluster, status: int) -> None:
    checked.fails = lambda _r: status
    step, took = await _check(checked)
    assert (step.ok, len(checked.asked), took) == (False, 1, 0.0)
    assert step.error is not None and f"kubeapi answered {status}" in step.error


# ── who holds the Lease ──────────────────────────────────────────────


def test_the_holder_of_a_lease_that_is_not_there_is_nobody(cluster: _Cluster) -> None:
    cluster.holder = None
    with pytest.raises(mutex.LeaseLostError, match="held by nobody"):
        mutex.confirm_held(ME)


def test_a_deployment_without_a_lease_has_none_to_lose(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(k8s, "get_config", lambda: None)
    mutex.confirm_held(ME)
