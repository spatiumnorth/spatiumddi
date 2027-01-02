"""#6609: the console names a copy of the database that is kept aside, and what to do.

It has no pod, so it is not among the row's instances: without this the row says 2/3 and
no reason. The supervisors report such a copy with their heartbeat.
"""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.services import alerts as alerts_svc
from app.services.appliance import postgres_instances as pgi
from tests.test_postgres_instance_health_2856 import (
    PG1,
    PG2,
    PG3,
    _alert_env,
    _Clock,
    _events,
    _patch_kube,
    _pg_pod,
    _rule,
    _three,
)

SECOND = {"instance": PG3, "verdict": "extra", "node": "d2-cp2", "beside": PG2}
NO_NODE = {"instance": PG3, "verdict": "no-node"}
CASES = pytest.mark.parametrize("told", [SECOND, NO_NODE], ids=["second copy", "no node"])


async def _tells(
    db: AsyncSession, *told: Any, ago: timedelta = timedelta(), role: str | None = "member"
) -> None:
    der = os.urandom(32)
    db.add(
        Appliance(
            hostname=f"cp-{der.hex()[:6]}",
            public_key_der=der,
            public_key_fingerprint=hashlib.sha256(der).hexdigest(),
            session_token_hash=hashlib.sha256(der).hexdigest(),
            state=APPLIANCE_STATE_APPROVED,
            deployment_kind="appliance",
            appliance_variant="control-plane",
            cluster_role=role,
            cluster_health={"postgres_instances": list(told)},
            last_seen_at=datetime.now(UTC) - ago,
        )
    )
    await db.commit()


def _two_of_three(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_kube(monkeypatch, _three()[:2], wanted=3, ready=2)


async def _findings(db: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """As the Cluster screen gets them."""
    from app.api.v1.appliance import cluster as cluster_router

    async def _walsenders(_: AsyncSession) -> dict[str, str | None]:
        return {PG2: "streaming", PG3: "streaming"}

    monkeypatch.setattr(pgi, "read_walsenders", _walsenders)
    out = await cluster_router.cluster_health(db=db)
    row = next(w for w in out.workloads if w.component == "database")
    assert row.status == ("degraded" if row.findings else "healthy")
    return row.findings or []


async def test_a_second_copy_is_named_with_its_node(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _two_of_three(monkeypatch)
    await _tells(db_session, SECOND)
    await _tells(db_session, SECOND)  # every member tells the same
    [found] = await _findings(db_session, monkeypatch)
    assert (found.instance, found.node, found.kind) == (PG3, "d2-cp2", pgi.KIND_SECOND_COPY)
    assert found.detail == f"is kept aside: its node runs {PG2}"
    assert found.advice.startswith("Look at the audit log before you delete anything")
    assert "Nothing was deleted" in found.advice
    assert "A node has two copies of the database" in found.advice


async def test_one_that_was_set_aside_by_hand_has_nothing_beside_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _two_of_three(monkeypatch)
    await _tells(db_session, SECOND | {"beside": None})
    [found] = await _findings(db_session, monkeypatch)
    assert (found.node, found.detail) == ("d2-cp2", "is kept aside")


async def test_a_copy_that_waits_for_a_node_says_so(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _two_of_three(monkeypatch)
    await _tells(db_session, NO_NODE)
    [found] = await _findings(db_session, monkeypatch)
    assert (found.instance, found.node, found.kind) == (PG3, None, pgi.KIND_NO_NODE)
    assert "no node is free" in found.detail and "by itself" in found.advice


@CASES
async def test_it_is_said_once_while_the_pod_is_still_listed(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, told: dict[str, Any]
) -> None:
    _patch_kube(monkeypatch, _three(pg3=False), wanted=3, ready=2)
    await _tells(db_session, told)
    [found] = await _findings(db_session, monkeypatch)
    assert found.instance == PG3 and found.advice


@CASES
@pytest.mark.parametrize("why", ["it runs again", "an old report", "not a report"])
async def test_what_is_not_so_any_more_is_not_said(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, told: dict[str, Any], why: str
) -> None:
    _patch_kube(monkeypatch, _three(), wanted=3, ready=3)
    if why == "it runs again":
        await _tells(db_session, told)
    else:
        _patch_kube(monkeypatch, [_pg_pod(PG1, "d2-cp1", role="primary")], wanted=1, ready=1)
        if why == "an old report":
            await _tells(db_session, told, ago=timedelta(minutes=6))
            await _tells(db_session)  # another member is heard, and has nothing to tell
        else:
            await _tells(db_session, "x", {"instance": 3, "verdict": "extra"})
    assert await _findings(db_session, monkeypatch) == []


@CASES
async def test_silence_is_not_a_recovery(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, told: dict[str, Any]
) -> None:
    """After a power cut no member has been heard yet, but an appliance that is none has."""
    _two_of_three(monkeypatch)
    stuck = {"instance": PG2, "verdict": "stuck"}
    await _tells(db_session, told, stuck, ago=timedelta(minutes=6))
    await _tells(db_session, role=None)
    await _tells(db_session, SECOND | {"instance": PG1}, ago=timedelta(days=3), role=None)
    [found] = await _findings(db_session, monkeypatch)
    assert found.instance == PG3 and found.advice


async def _looks(db: AsyncSession, rule: Any) -> list[Any]:
    """One look of the alert engine; the events that are open after it."""
    await alerts_svc.evaluate_all(db)
    return [e for e in await _events(db, rule) if e.resolved_at is None]


@pytest.fixture
async def alert(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The rule as it is seeded, and the clock of its instances."""
    _two_of_three(monkeypatch)
    clock = _Clock()
    _alert_env(monkeypatch, {PG2: "streaming"}, clock)
    rule = _rule()
    db_session.add(rule)
    await db_session.commit()
    return rule, clock


async def test_a_second_copy_raises_an_alert_at_once(db_session: AsyncSession, alert: Any) -> None:
    rule, clock = alert
    await _tells(db_session, SECOND)
    [event] = await _looks(db_session, rule)
    assert event.severity == "warning"
    assert event.subject_display == f"{PG3} (d2-cp2)"
    assert event.message.startswith(
        f"PostgreSQL instance {PG3} on node d2-cp2 is kept aside: its node runs {PG2}, since "
    )
    assert "Look at the audit log before you delete anything" in event.message
    assert "one failure from losing writes" not in event.message
    [name] = clock.data
    clock.data[name] = datetime.now(UTC) - timedelta(minutes=16)
    [event] = await _looks(db_session, rule)
    assert event.severity == "critical" and ", for 16 min (since " in event.message


async def test_a_copy_without_a_node_raises_one_after_five_minutes(
    db_session: AsyncSession, alert: Any
) -> None:
    rule, clock = alert
    await _tells(db_session, NO_NODE)
    assert await _looks(db_session, rule) == []
    clock.data[PG3] -= timedelta(minutes=6)
    [event] = await _looks(db_session, rule)
    assert event.severity == "warning"
    assert event.subject_display == f"{PG3} (no node)"
    assert event.message.startswith(
        f"PostgreSQL instance {PG3} is not made yet: no node is free for it, for 6 min (since "
    )
    assert "It is made by itself" in event.message and "audit log" not in event.message


@pytest.mark.parametrize("by_hand", [False, True], ids=["still open", "resolved by hand"])
async def test_it_is_said_again_where_the_copy_was_not_ready_for_weeks(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, alert: Any, by_hand: bool
) -> None:
    """Before the supervisor could tell, the alert only said "is not Ready"."""
    rule, clock = alert
    _patch_kube(monkeypatch, _three(pg3=False), wanted=3, ready=2)
    clock.data[PG3] = datetime.now(UTC) - timedelta(days=9)
    [old] = await _looks(db_session, rule)
    assert "is not Ready" in old.message and old.severity == "critical"
    if by_hand:
        old.resolved_at = datetime.now(UTC)
        old.last_observed_value = {"resolved_by": alerts_svc.MANUAL_RESOLVED_BY}
        await db_session.commit()
    await _tells(db_session, SECOND)
    [new] = await _looks(db_session, rule)
    assert new.id != old.id and "audit log" in new.message
    assert old.resolved_at is not None


async def test_the_alert_goes_once_the_copy_is_deleted(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, alert: Any
) -> None:
    rule, clock = alert
    await _tells(db_session, SECOND)
    assert await _looks(db_session, rule)
    node = await db_session.scalar(select(Appliance))
    node.cluster_health = {"postgres_instances": []}
    await db_session.commit()
    assert await _looks(db_session, rule) == []
    assert clock.data == {}
