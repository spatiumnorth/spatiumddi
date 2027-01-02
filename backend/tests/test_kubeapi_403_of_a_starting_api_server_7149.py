"""A 403 of an API server that has just started is tried again, twice (#7149).

An API server begins to serve before its access rules are in its cache, and it
looks for them nowhere else. Until they are there it answers 403 to every
service account. Two drills in which two control-plane nodes came back together
saw that for 0.1 s and for 0.4 s. A plan that fell into it was refused with
"node list returned 403", and one that fell into it at its first read was made
without the CNPG maintenance window. A step of the rolling run failed the run.

* Every read of the plan and the pre-flight, the look before a reboot, and the
  three steps that retry a write get past such a 403.
* A 403 that stays is a broken installation. It is said in the same words as
  before, and soon: after two more tries, which a whole request shares, not
  after the time a server that does not answer is given.
* A 401 is no part of this: an API server that does not have the service account
  in its cache reads it from its store, so its start alone does not give one.

The API server's own answers are scripted, one a request. The helpers in
``k8s.py`` and everything above them run as they are.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.services.appliance import k8s
from app.services.appliance.slot_image_target import SlotImageTarget
from app.services.upgrades import (
    control_plane_outage,
    kubeapi_retry,
    mutex,
    orchestrator,
    per_node,
    preflight,
)
from tests.test_upgrades_orchestrator import _build_mock_db_for_plan

OK = 200
REFUSED = "[Errno 111] Connection refused"
FORBIDDEN_BODY = json.dumps(
    {
        "kind": "Status",
        "status": "Failure",
        "message": 'nodes is forbidden: User "system:serviceaccount:spatium:api" cannot list '
        'resource "nodes" in API group "" at the cluster scope',
        "reason": "Forbidden",
        "code": 403,
    }
).encode()
NODES_BODY = json.dumps(
    {
        "items": [
            {
                "metadata": {"name": f"node-{letter}"},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            }
            for letter in "abc"
        ]
    }
).encode()

# The five reads a plan makes, in their order.
CNPG, LEASE, COPIES, QUORUM, NODE_LIST = range(5)


class _ApiServer:
    """What the API server answers, one request after the other (the last answer
    stays), and a clock that only the pauses between the tries move."""

    def __init__(self) -> None:
        self.answers: list[int | str] = [OK]
        self.asked: list[str] = []
        self.now = 1000.0
        self.pauses: list[float] = []

    def request(self, method: str, path: str, **_kwargs: Any) -> tuple[int, bytes]:
        self.asked.append(f"{method} {path.partition('?')[0]}")
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, str):
            raise k8s.KubeapiUnavailableError(f"kubeapi {method} {path}: {answer}")
        if answer == 403:
            return 403, FORBIDDEN_BODY
        if answer != OK:
            return answer, b"{}"
        if "/leases/" in path:
            return 404, b"{}"  # nobody holds the upgrade's Lease
        return 200, NODES_BODY if path.startswith("/api/v1/nodes?") else b"{}"

    def monotonic(self) -> float:
        return self.now

    def sleep(self, delay_s: float) -> None:
        self.pauses.append(delay_s)
        self.now += delay_s

    async def asleep(self, delay_s: float) -> None:
        self.sleep(delay_s)


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> _ApiServer:
    server = _ApiServer()
    config = k8s._Config(host="k", port=443, token="t", ca_path="/ca", namespace="spatium")
    monkeypatch.setattr(k8s, "get_config", lambda: config)
    monkeypatch.setattr(k8s, "_request", server.request)
    monkeypatch.setattr(kubeapi_retry, "time", server)
    monkeypatch.setattr(kubeapi_retry, "_sleep", server.asleep)
    monkeypatch.setattr(per_node, "_db_retry_clock", server.monotonic)
    monkeypatch.setattr(per_node, "_db_retry_sleep", server.asleep)
    return server


@pytest.fixture
def _only_the_cluster_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pre-flight's checks of anything but the API server say yes."""
    fine = preflight.PreflightResult(name="x", level="ok", message="fine", detail={})
    for check in (
        "check_replication_lag",
        "check_node_disk_headroom",
        "check_mirror_disk_headroom",
        "check_kea_ha_version_skew",
        "check_powerdns_lmdb_migration",
        "check_etcd_snapshot_freshness",
        "check_pre_upgrade_backup",
    ):
        monkeypatch.setattr(preflight, check, AsyncMock(return_value=fine))
    monkeypatch.setattr(preflight, "check_version_path", lambda **_k: fine)
    monkeypatch.setattr(preflight, "_slot_image_size", AsyncMock(return_value=None))
    monkeypatch.setattr(
        orchestrator.settings, "database_url", "postgresql+asyncpg://u:p@pg-rw/spatium"
    )


async def _plan() -> tuple[orchestrator.PlanResult, dict[str, Any]]:
    """The plan of three nodes, and what is stored of it for the run."""
    db = _build_mock_db_for_plan(appliance_rows=[])
    planned = await orchestrator.plan_upgrade(
        db, target_version="2.0.0", slot_image=SlotImageTarget(url="http://mirror/x.raw.xz")
    )
    return planned, db.add.call_args_list[0].args[0].plan


# ── the plan and its pre-flight ──────────────────────────────────────


@pytest.mark.usefixtures("_only_the_cluster_is_read")
@pytest.mark.parametrize("met_by", [CNPG, LEASE, COPIES, QUORUM, NODE_LIST])
async def test_a_plan_is_made_when_one_of_its_reads_meets_a_403(
    api: _ApiServer, met_by: int
) -> None:
    api.answers = [OK] * met_by + [403, OK]
    planned, stored = await _plan()
    assert planned.node_order == ["node-a", "node-b", "node-c"]
    assert planned.preflight_overall == "ok"
    assert stored["cnpg_cluster_name"] == "pg"  # and its maintenance window is in the plan
    assert api.pauses == [3.0]


@pytest.mark.usefixtures("_only_the_cluster_is_read")
async def test_a_plan_is_made_when_two_api_servers_start_one_after_the_other(
    api: _ApiServer,
) -> None:
    # Every new connection may go to another API server: refused, then "not
    # ready", then the 403, and later the same from the second one.
    api.answers = [REFUSED, 503, 403, OK, REFUSED, 403, OK]
    planned, stored = await _plan()
    assert planned.preflight_overall == "ok" and stored["cnpg_cluster_name"] == "pg"


@pytest.mark.usefixtures("_only_the_cluster_is_read")
async def test_a_403_that_stays_refuses_the_plan_soon_and_in_its_own_words(
    api: _ApiServer,
) -> None:
    # The service account may read everything but the nodes.
    api.answers = [OK] * QUORUM + [403]
    with pytest.raises(orchestrator.OrchestratorError) as refused:
        await _plan()
    assert str(refused.value) == "node list returned 403"
    # Two more tries for the whole request: the pre-flight's read of the nodes
    # had them, so the plan's own is asked once and nobody waits for it again.
    assert api.pauses == [3.0, 3.0]
    assert api.asked[QUORUM:] == ["GET /api/v1/nodes"] * 4


@pytest.mark.usefixtures("_only_the_cluster_is_read")
async def test_a_403_everywhere_costs_a_plan_two_pauses_and_every_read_is_still_made(
    api: _ApiServer,
) -> None:
    api.answers = [403]
    with pytest.raises(orchestrator.OrchestratorError, match="inflight_conflict"):
        await _plan()
    assert api.pauses == [3.0, 3.0]
    assert len({path for path in api.asked}) == 3  # the CNPG Cluster, the Lease, the nodes


@pytest.mark.usefixtures("_only_the_cluster_is_read")
async def test_what_a_403_took_is_not_missing_when_an_api_server_does_not_answer(
    api: _ApiServer,
) -> None:
    # The last word is the true one: the 403 passed, the connection did not come back.
    api.answers = [OK] * QUORUM + [403, OK, REFUSED]
    with pytest.raises(orchestrator.OrchestratorError, match="^kubeapi unreachable: .*refused$"):
        await _plan()
    spent = sum(api.pauses)
    assert kubeapi_retry.PLAN_DEADLINE_S - kubeapi_retry.SOCKET_TIMEOUT_S - 3.0 < spent
    assert spent <= kubeapi_retry.PLAN_DEADLINE_S - kubeapi_retry.SOCKET_TIMEOUT_S


async def test_a_read_after_a_403_that_stays_is_made_with_little_time_left(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A server that says 403 is there. The next read must not be given up for
    # it, as it is after one that did not answer.
    monkeypatch.setattr(
        orchestrator.settings, "database_url", "postgresql+asyncpg://u:p@pg-rw/spatium"
    )
    api.answers = [403, 403, 403, OK]
    with kubeapi_retry.request_deadline(17.0):
        with pytest.raises(k8s.KubeapiUnavailableError, match="kubeapi status 403"):
            await kubeapi_retry.read_with_retry(
                lambda: (0, orchestrator.detect_cnpg_cluster_name(raise_unavailable=True)),
                what="detect_cnpg_cluster",
            )
        api.now += 5.0
        status, nodes = await kubeapi_retry.read_with_retry(k8s.list_nodes, what="list_nodes")
    assert (status, api.asked[-1]) == (200, "GET /api/v1/nodes")


@pytest.mark.usefixtures("_only_the_cluster_is_read")
async def test_the_preflight_before_each_node_gets_past_a_403_of_the_lease(
    api: _ApiServer,
) -> None:
    # The run asks again before every node, just after the last one's reboot. A
    # 403 there read as "another upgrade is in flight" and failed the run.
    api.answers = [403, OK]
    report = await preflight.run_all(target_version="2.0.0", own_holder="this-run")
    assert report.overall == "ok"


def test_start_takes_the_lease_after_a_403(api: _ApiServer) -> None:
    api.answers = [403, OK]
    assert mutex.acquire(holder="this-run", retry_budget_s=30.0) == (True, None)
    assert api.asked[-1].startswith("POST ")


# ── the look before a reboot ─────────────────────────────────────────


async def test_the_look_before_a_reboot_gets_past_a_403(api: _ApiServer) -> None:
    api.answers = [403, OK]
    assert await control_plane_outage._etcd_members() == dict.fromkeys(
        ["node-a", "node-b", "node-c"], True
    )


async def test_the_look_before_a_reboot_still_says_403_inside_its_budget(api: _ApiServer) -> None:
    api.answers = [403]
    with pytest.raises(k8s.KubeapiUnavailableError, match="^kubeapi list nodes status 403$"):
        await control_plane_outage._etcd_members()
    assert api.pauses == [1.0, 1.0]  # of the 8 s a click may wait


# ── the steps that retry a write ─────────────────────────────────────

STEPS: dict[str, Callable[[], Awaitable[per_node.StepResult]]] = {
    "cnpg_maintenance_on": lambda: per_node._step_cnpg_maintenance_on("pg", "spatium"),
    "cordon": lambda: per_node._step_cordon("node-a", pre_cordon={"was_unschedulable": False}),
    "uncordon": lambda: per_node._step_uncordon("node-a", "pg", "spatium"),
}


async def _step(name: str) -> per_node.StepResult:
    return await per_node._run_step_riding_db_failover(
        AsyncMock(),
        name,  # type: ignore[arg-type]
        "node-a",
        STEPS[name],
    )


@pytest.mark.parametrize("name", sorted(STEPS))
async def test_a_step_gets_past_a_403(api: _ApiServer, name: str) -> None:
    api.answers = [403, OK]
    result = await _step(name)
    assert result.ok, result.error
    assert api.pauses == [3.0]


async def test_a_403_of_the_maintenance_window_after_the_uncordon_is_tried_again(
    api: _ApiServer,
) -> None:
    api.answers = [OK, 403, OK]
    assert (await _step("uncordon")).ok
    # One that stays is still told as the window's, with the node back in use.
    api.answers = [OK, 403, OK, 403, OK, 403]
    result = await _step("uncordon")
    assert result.detail["uncordon_ok"] is True
    assert result.error is not None
    assert result.error.startswith(
        "uncordon ok, maintenance-window clear failed: kubeapi status 403: "
    )


@pytest.mark.parametrize("name", sorted(STEPS))
async def test_a_403_that_stays_fails_the_step_soon_and_in_its_own_words(
    api: _ApiServer, name: str
) -> None:
    api.answers = [403]
    result = await _step(name)
    assert result.ok is False
    assert result.error == f"kubeapi status 403: {FORBIDDEN_BODY!r}"
    assert api.pauses == [3.0, 3.0]  # not the five minutes of a 5xx


async def test_a_step_that_waits_for_a_5xx_does_not_wait_longer_for_a_403(
    api: _ApiServer,
) -> None:
    api.answers = [503, 403, 503, 403, 403]
    result = await _step("cordon")
    assert result.error == f"kubeapi status 403: {FORBIDDEN_BODY!r}"
    assert api.pauses == [15.0, 3.0, 15.0, 3.0]


# ── what stays as it was ─────────────────────────────────────────────


@pytest.mark.usefixtures("_only_the_cluster_is_read")
async def test_a_401_is_taken_at_its_word(api: _ApiServer) -> None:
    api.answers = [OK, OK, OK, 401]
    with pytest.raises(orchestrator.OrchestratorError, match="^node list returned 401$"):
        await _plan()
    assert api.pauses == []


def test_a_read_with_no_time_to_wait_is_made_once(api: _ApiServer) -> None:
    # The run's own reads of its Lease have their own rhythm (#1713).
    api.answers = [403, OK]
    assert mutex.get_state().holder == "<rbac-missing>"
    assert api.pauses == [] and len(api.asked) == 1
