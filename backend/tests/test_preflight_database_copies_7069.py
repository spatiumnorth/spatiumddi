"""The preflight says no while a copy of the database is missing (#7069).

``replication_lag`` judged the standbys that are connected to the primary. A
stuck one is not, so a three-node cluster with one stuck copy read "1
replica(s) streaming + caught up": Plan and Start were taken, two nodes
rebooted, and the run failed at the step that waits for every copy. The line
``database_copies`` asks what that step asks, and names the copy; and in a run
that step waits for a copy that is Ready and does not replicate too.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from app.services.appliance import k8s, postgres_instances
from app.services.upgrades import kubeapi_retry, orchestrator, per_node, preflight, safety

PG = "spatium-control-spatiumddi-postgresql"
P1, P2, P3 = (f"{PG}-{n}" for n in (1, 2, 3))
NODES = {P1: "seed", P2: "member-1", P3: "member-2"}


def _pod(name: str, *, ready: bool = True, owner: str = "Cluster", phase: str = "Running") -> dict:
    return {
        "metadata": {
            "name": name,
            "namespace": "spatium",
            "labels": {"cnpg.io/cluster": PG, "app.kubernetes.io/component": "database"},
            "ownerReferences": [{"kind": owner, "controller": True}],
        },
        "spec": {"nodeName": NODES.get(name, "member-2")},
        "status": {
            "phase": phase,
            "containerStatuses": [{"name": "postgres", "ready": ready}],
            "conditions": [{"type": "Ready", "status": str(ready)}],
        },
    }


def _cluster(*, wanted: int = 3, ready: int = 3, primary: str = P1, target: str = P1, **st) -> dict:
    return {
        "metadata": {"name": PG},
        "spec": {"instances": wanted},
        "status": {
            "readyInstances": ready,
            "currentPrimary": primary,
            "targetPrimary": target,
            "instanceNames": [P1, P2, P3],
            **st,
        },
    }


ALL = {P2: "streaming", P3: "streaming"}


@contextlib.contextmanager
def _live(
    *,
    cluster: Any = None,
    pods: list[dict] | None = None,
    walsenders: dict[str, str | None] | None = ALL,
    verdicts: dict[str, dict] | None = None,
    status: int = 200,
    config: Any = object(),
):
    """A cluster as the API and the database show it to the api pod."""
    pods = [_pod(P1), _pod(P2), _pod(P3)] if pods is None else pods
    with (
        patch.object(k8s, "get_config", return_value=config),
        patch.object(k8s, "get_cnpg_cluster", return_value=(status, cluster)),
        patch.object(k8s, "list_pods", return_value=pods),
        patch.object(postgres_instances, "read_walsenders", AsyncMock(return_value=walsenders)),
        patch.object(
            postgres_instances, "read_supervisor_verdicts", AsyncMock(return_value=verdicts or {})
        ),
    ):
        yield


async def _check(**kw: Any) -> preflight.PreflightResult:
    with _live(**kw):
        return await preflight.check_database_copies(cluster_name=PG)


async def test_every_copy_there() -> None:
    r = await _check(cluster=_cluster())
    assert (r.name, r.level) == ("database_copies", "ok")
    assert r.message == (
        "3 of 3 database instances are Ready and every copy streams from the primary"
    )


async def test_a_copy_without_a_wal_sender_is_named() -> None:
    """The report: CNPG counts three Ready, one has no line in pg_stat_replication."""
    r = await _check(cluster=_cluster(), walsenders={P2: "streaming"})
    assert r.level == "fail"
    assert r.detail["reason"] == (
        "a copy of the database does not follow the primary: "
        f"{P3} on member-2 is not streaming: the primary ({P1}) has no WAL sender for it"
    )
    assert r.message.startswith(r.detail["reason"] + ". A rolling upgrade waits for every copy")
    assert "never rejoins" in r.message


async def test_no_copy_at_all_is_no_single_node() -> None:
    r = await _check(cluster=_cluster(), walsenders={})
    assert r.level == "fail"
    assert f"{P2} on member-1 is not streaming" in r.message
    assert f"{P3} on member-2 is not streaming" in r.message


async def test_a_copy_that_is_not_ready_is_named() -> None:
    r = await _check(
        cluster=_cluster(ready=2),
        pods=[_pod(P1), _pod(P2), _pod(P3, ready=False)],
        walsenders={P2: "streaming"},
    )
    assert r.level == "fail"
    assert r.detail["reason"] == (
        f"only 2 of 3 database instances are Ready: {P3} on member-2 is not Ready"
    )


@pytest.mark.parametrize(
    "extra", [[], [_pod(f"{P3}-join", owner="Job")], [_pod(P3, phase="Failed")]]
)
async def test_a_copy_without_a_pod_is_named(extra: list[dict]) -> None:
    """A join Job's pod and an ended one are no copy."""
    r = await _check(
        cluster=_cluster(ready=2),
        pods=[_pod(P1), _pod(P2), *extra],
        walsenders={P2: "streaming"},
    )
    assert r.level == "fail"
    assert r.detail["reason"] == (f"only 2 of 3 database instances are Ready: {P3} is not running")


async def test_a_pod_of_another_cluster_is_no_copy_of_this_one() -> None:
    other = _pod("reports-1", ready=False)
    other["metadata"]["labels"]["cnpg.io/cluster"] = "reports"
    r = await _check(cluster=_cluster(), pods=[_pod(P1), _pod(P2), _pod(P3), other])
    assert r.level == "ok"
    assert [i["name"] for i in r.detail["instances"]] == [P1, P2, P3]


async def test_too_few_ready_is_enough_when_nobody_knows_which() -> None:
    r = await _check(
        cluster=_cluster(ready=2, instanceNames=[]),
        pods=[_pod(P1), _pod(P2)],
        walsenders={P2: "streaming"},
    )
    assert r.level == "fail"
    assert r.detail["reason"] == "only 2 of 3 database instances are Ready"
    assert "never rejoins" in r.message


async def test_a_copy_the_supervisor_calls_stuck_is_named() -> None:
    r = await _check(cluster=_cluster(), verdicts={P3: {"verdict": "stuck", "detail": "no WAL"}})
    assert r.level == "fail"
    assert f"{P3} on member-2 was reported by the supervisor as stuck (no WAL)" in r.message


async def test_a_copy_kept_aside_keeps_its_own_advice() -> None:
    """#6609: nobody is told to rebuild a copy that may hold what the primary lacks."""
    r = await _check(
        cluster=_cluster(ready=2),
        pods=[_pod(P1), _pod(P2)],
        walsenders={P2: "streaming"},
        verdicts={P3: {"verdict": "extra", "node": "member-1", "beside": P2}},
    )
    assert r.level == "fail"
    assert f"{P3} on member-1 is kept aside: its node runs {P2}" in r.message
    assert "Look at the audit log before you delete anything" in r.message
    assert "never rejoins" not in r.message


async def test_nothing_is_said_of_streaming_while_the_primary_moves() -> None:
    r = await _check(cluster=_cluster(target=P2), walsenders={P3: "streaming"})
    assert (r.level, r.message) == ("ok", "3 of 3 database instances are Ready")


async def test_a_state_the_role_may_not_see_is_no_fault() -> None:
    """Without pg_monitor the WAL sender is there and its state is not (#1445)."""
    r = await _check(cluster=_cluster(), walsenders={P2: None, P3: None})
    assert (r.level, r.message) == ("ok", "3 of 3 database instances are Ready")


async def test_unknown_is_neither_whole_nor_broken() -> None:
    r = await _check(cluster=_cluster(), walsenders=None)
    assert r.level == "warn"
    assert "could not be read whether every copy follows the primary" in r.message


async def test_a_database_that_does_not_answer_leaves_the_count() -> None:
    with (
        _live(cluster=_cluster()),
        patch.object(preflight, "AsyncSessionLocal", side_effect=OSError("no route")),
    ):
        r = await preflight.check_database_copies(cluster_name=PG)
    assert r.level == "warn"
    with (
        _live(cluster=_cluster(ready=2)),
        patch.object(preflight, "AsyncSessionLocal", side_effect=OSError("no route")),
    ):
        r = await preflight.check_database_copies(cluster_name=PG)
    assert r.level == "fail"


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"config": None}, "docker-compose / single-instance shape — no copies to check"),
        ({"status": 404}, "no CNPG Cluster — no copies to check"),
        (
            {"cluster": _cluster(wanted=1, ready=1)},
            "a single database instance — no copies to check",
        ),
    ],
)
async def test_nothing_to_wait_for(kw: dict, message: str) -> None:
    r = await _check(**kw)
    assert (r.level, r.message) == ("ok", message)


async def test_a_cluster_that_cannot_be_read_is_a_warning(monkeypatch) -> None:
    monkeypatch.setattr(kubeapi_retry, "READ_RETRY_BUDGET_S", 0.0)
    r = await _check(status=403)
    assert r.level == "warn" and "answered 403" in r.message
    with (
        _live(cluster=_cluster()),
        patch.object(k8s, "list_pods", side_effect=k8s.KubeapiUnavailableError("status 403")),
    ):
        r = await preflight.check_database_copies(cluster_name=PG)
    assert r.level == "warn" and "could not check the copies of the database" in r.message


async def test_the_cluster_is_found_by_the_database_url_and_read_once(monkeypatch) -> None:
    monkeypatch.setattr(
        orchestrator.settings, "database_url", f"postgresql+asyncpg://u:p@{PG}-rw.spatium.svc/db"
    )
    with _live(cluster=_cluster(), walsenders={P2: "streaming"}):
        r = await preflight.check_database_copies()
        assert r.level == "fail"
        k8s.get_cnpg_cluster.assert_called_once_with(PG, namespace=None)
    monkeypatch.setattr(orchestrator.settings, "database_url", "postgresql+asyncpg://u:p@db/x")
    with _live(cluster=_cluster()):
        assert (await preflight.check_database_copies()).message == (
            "no CNPG Cluster — no copies to check"
        )
        k8s.get_cnpg_cluster.assert_not_called()


# ── in the list, and at Plan ─────────────────────────────────────────


@contextlib.contextmanager
def _other_checks_fine():
    fine = preflight.PreflightResult("other", "ok", "fine", {})
    names = [n for n in vars(preflight) if n.startswith("check_") and n != "check_database_copies"]
    with contextlib.ExitStack() as stack:
        for name in names:
            is_async = name not in (
                "check_inflight_conflict",
                "check_disk_headroom",
                "check_version_path",
                "check_quorum",
            )
            stack.enter_context(
                patch.object(preflight, name, AsyncMock(return_value=fine))
                if is_async
                else patch.object(preflight, name, return_value=fine)
            )
        yield


async def test_the_list_says_no_and_the_run_waits_for_itself(monkeypatch) -> None:
    monkeypatch.setattr(
        orchestrator.settings, "database_url", f"postgresql+asyncpg://u:p@{PG}-rw/db"
    )
    with _other_checks_fine(), _live(cluster=_cluster(), walsenders={P2: "streaming"}):
        report = await preflight.run_all(target_version="99.0.0")
        in_a_run = await preflight.run_all(target_version="99.0.0", own_holder="upgrade-1")
    assert (report.overall, report.can_start) == ("fail", False)
    assert [r.name for r in report.results if r.level == "fail"] == ["database_copies"]
    json.dumps(report.to_dict())
    assert in_a_run.can_start
    assert "database_copies" not in [r.name for r in in_a_run.results]


async def test_plan_is_refused_and_says_which_copy() -> None:
    """Of the Cluster the operator named, in the namespace they named."""
    with _other_checks_fine(), _live(cluster=_cluster(), walsenders={P2: "streaming"}):
        with pytest.raises(orchestrator.OrchestratorError) as refused:
            await orchestrator.plan_upgrade(
                AsyncMock(),
                target_version="99.0.0",
                slot_image=orchestrator.SlotImageTarget(url="http://mirror/x.raw.xz"),
                cnpg_cluster_name="their-own",
                cnpg_namespace="databases",
            )
        k8s.get_cnpg_cluster.assert_called_once_with("their-own", namespace="databases")
        k8s.list_pods.assert_called_once_with("databases")
    assert str(refused.value) == (
        "preflight failed; refusing to plan: database_copies (a copy of the database does not "
        f"follow the primary: {P3} on member-2 is not streaming: the primary ({P1}) has no WAL "
        "sender for it)"
    )


# ── in a run ─────────────────────────────────────────────────────────


@contextlib.contextmanager
def _a_run(answers: list[preflight.PreflightResult], monkeypatch):
    """CNPG counts every instance Ready; the copies answer one after the other."""
    monkeypatch.setattr(per_node, "_POLL_INTERVAL_S", 0.0)
    count = safety.VerificationCheck(
        "cnpg_instances", "ok", "3/3", {"ready_instances": 3, "spec_instances": 3}
    )
    with (
        patch.object(safety, "check_cnpg_instances_ready", return_value=count),
        patch.object(preflight, "check_database_copies", AsyncMock(side_effect=answers)) as asked,
    ):
        yield asked


def _said(level: str) -> preflight.PreflightResult:
    return preflight.PreflightResult(
        "database_copies", level, "the message of the list", {"reason": f"{P3} is not streaming"}
    )


async def test_a_run_waits_until_the_copy_follows_again(monkeypatch) -> None:
    with _a_run([_said("fail"), _said("fail"), _said("ok")], monkeypatch) as asked:
        ok, detail = await per_node._wait_cnpg_instances_ready(PG, "spatium", timeout_s=30)
    assert ok and asked.await_count == 3
    assert detail == {"cnpg_ready_instances": 3, "cnpg_spec_instances": 3}
    asked.assert_awaited_with(cluster_name=PG, namespace="spatium")


async def test_a_run_says_which_copy_it_waited_for(monkeypatch) -> None:
    with _a_run([_said("fail")], monkeypatch):
        ok, detail = await per_node._wait_cnpg_instances_ready(PG, None, timeout_s=0)
    assert not ok
    assert detail == {"cnpg_wait_error": f"{P3} is not streaming", "cnpg_wait_timeout_s": 0}


async def test_a_run_goes_on_where_the_copies_cannot_be_read(monkeypatch) -> None:
    with _a_run([_said("warn")], monkeypatch):
        ok, _ = await per_node._wait_cnpg_instances_ready(PG, None, timeout_s=0)
    assert ok


async def test_the_copies_are_not_asked_while_the_count_is_short(monkeypatch) -> None:
    short = safety.VerificationCheck("cnpg_instances", "fail", "only 2/3 CNPG instances ready", {})
    with (
        _a_run([], monkeypatch) as asked,
        patch.object(safety, "check_cnpg_instances_ready", return_value=short),
    ):
        ok, detail = await per_node._wait_cnpg_instances_ready(PG, None, timeout_s=0)
    assert not ok and detail["cnpg_wait_error"] == "only 2/3 CNPG instances ready"
    asked.assert_not_awaited()
