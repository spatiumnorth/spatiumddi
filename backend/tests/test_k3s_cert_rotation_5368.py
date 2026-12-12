"""#5368 — the control plane grants k3s certificate renewal one node at a time,
backs a failing node off, and the expiry alert rule exists by default."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertRule
from app.models.audit import AuditLog
from app.models.system_upgrade import SystemUpgradeRun
from app.services import alerts
from app.services.appliance.k3s_cert_rotation import (
    K3S_CERT_ROTATE_BACKOFF,
    K3S_CERT_ROTATE_CLUSTER_SETTLE,
    K3S_CERT_ROTATE_GRANT_TTL,
)
from tests.test_supervisor_request_signing_3631 import (  # noqa: F401
    HEARTBEAT,
    _hb_body,
    _Supervisor,
    _supervisor,
    redis_store,
)

pytestmark = pytest.mark.usefixtures("redis_store")


def _iso(days: float) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


async def _beat(client: AsyncClient, sup: _Supervisor, **extra: Any) -> Any:
    extra.setdefault("capabilities", {"k3s_cert_rotate": True})
    body = _hb_body(sup, **extra)
    return await client.post(HEARTBEAT, content=body, headers=sup.headers(HEARTBEAT, body))


async def _audits(db: AsyncSession, sup: _Supervisor, action: str) -> list[AuditLog]:
    rows = await db.execute(
        select(AuditLog).where(AuditLog.action == action, AuditLog.resource_id == str(sup.row.id))
    )
    return list(rows.scalars())


async def test_a_cert_inside_the_window_is_granted_a_renewal(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    r = await _beat(client, sup, k3s_api_cert_expires_at=_iso(45))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["rotate_k3s_certs"] is True
    await db_session.refresh(sup.row)
    assert sup.row.k3s_cert_rotate_requested_at is not None
    assert out["k3s_cert_rotate_grant"] == int(sup.row.k3s_cert_rotate_requested_at.timestamp())
    assert len(await _audits(db_session, sup, "appliance.k3s_cert_rotation_started")) == 1

    # The same grant rides the next heartbeat (the supervisor fires once per id).
    again = (await _beat(client, sup, k3s_api_cert_expires_at=_iso(45))).json()
    assert again["k3s_cert_rotate_grant"] == out["k3s_cert_rotate_grant"]
    assert len(await _audits(db_session, sup, "appliance.k3s_cert_rotation_started")) == 1


async def test_a_cert_outside_the_window_or_unreported_is_left_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    r = await _beat(client, sup, k3s_api_cert_expires_at=_iso(120))
    assert r.json()["rotate_k3s_certs"] is False
    assert r.json()["k3s_cert_rotate_grant"] is None
    r = await _beat(client, sup)  # no k3s (docker / k8s): nothing reported
    assert r.json()["rotate_k3s_certs"] is False
    await db_session.refresh(sup.row)
    assert sup.row.k3s_cert_rotate_requested_at is None


async def test_one_node_at_a_time_and_the_next_waits_for_the_first(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    first = await _supervisor(db_session)
    second = await _supervisor(db_session)
    assert (await _beat(client, first, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is True
    # Both are due; only the node holding the grant gets the go.
    assert (await _beat(client, second, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is False

    # The first reports a renewed certificate: its grant closes ...
    done = await _beat(client, first, k3s_api_cert_expires_at=_iso(364))
    assert done.json()["rotate_k3s_certs"] is False
    await db_session.refresh(first.row)
    assert first.row.k3s_cert_rotate_requested_at is None
    assert first.row.k3s_cert_rotate_last_error is None
    assert len(await _audits(db_session, first, "appliance.k3s_cert_rotated")) == 1
    # ... and only then does the second get its go.
    assert (await _beat(client, second, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is True


async def test_a_failure_is_recorded_and_backs_the_node_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    grant = (await _beat(client, sup, k3s_api_cert_expires_at=_iso(40))).json()[
        "k3s_cert_rotate_grant"
    ]

    # A result for some other grant (a stale sidecar) is ignored.
    r = await _beat(
        client,
        sup,
        k3s_api_cert_expires_at=_iso(40),
        k3s_cert_rotate_result="failed",
        k3s_cert_rotate_result_grant=grant - 1000,
        k3s_cert_rotate_error="old",
    )
    assert r.json()["k3s_cert_rotate_grant"] == grant

    r = await _beat(
        client,
        sup,
        k3s_api_cert_expires_at=_iso(40),
        k3s_cert_rotate_result="failed",
        k3s_cert_rotate_result_grant=grant,
        k3s_cert_rotate_error="rotate_failed",
    )
    assert r.json()["rotate_k3s_certs"] is False
    await db_session.refresh(sup.row)
    assert sup.row.k3s_cert_rotate_requested_at is None
    assert sup.row.k3s_cert_rotate_last_error == "rotate_failed"
    failed = await _audits(db_session, sup, "appliance.k3s_cert_rotation_failed")
    assert len(failed) == 1 and failed[0].result == "failure"

    # Backed off: the failing node is not granted again (no restart loop) ...
    assert (await _beat(client, sup, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is False
    # ... until the back-off has passed.
    sup.row.k3s_cert_rotate_last_attempt_at = datetime.now(UTC) - K3S_CERT_ROTATE_BACKOFF
    await db_session.commit()
    assert (await _beat(client, sup, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is True


async def test_a_grant_with_no_result_times_out_and_frees_the_slot(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    stuck = await _supervisor(db_session)
    other = await _supervisor(db_session)
    await _beat(client, stuck, k3s_api_cert_expires_at=_iso(40))
    stuck.row.k3s_cert_rotate_requested_at = (
        datetime.now(UTC) - K3S_CERT_ROTATE_GRANT_TTL - timedelta(minutes=1)
    )
    await db_session.commit()

    # A dead node's old grant does not hold the cluster hostage.
    assert (await _beat(client, other, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is True
    # And the stuck node's own heartbeat closes its grant as failed.
    await _beat(client, stuck, k3s_api_cert_expires_at=_iso(40))
    await db_session.refresh(stuck.row)
    assert stuck.row.k3s_cert_rotate_requested_at is None
    assert "no result" in (stuck.row.k3s_cert_rotate_last_error or "")


async def test_no_grant_while_a_rolling_upgrade_runs(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    db_session.add(
        SystemUpgradeRun(kind="rolling", state="running", target_version="1.2.3", plan={})
    )
    await db_session.commit()
    r = await _beat(client, sup, k3s_api_cert_expires_at=_iso(40))
    assert r.json()["rotate_k3s_certs"] is False
    await db_session.refresh(sup.row)
    assert sup.row.k3s_cert_rotate_requested_at is None


async def test_a_malformed_result_is_a_422_not_a_500(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    r = await _beat(client, sup, k3s_cert_rotate_result="maybe")
    assert r.status_code == 422, r.text


async def test_alert_message_names_the_automatic_renewal_and_the_failure(
    db_session: AsyncSession,
) -> None:
    sup = await _supervisor(db_session)
    sup.row.k3s_api_cert_expires_at = datetime.now(UTC) + timedelta(days=20)
    sup.row.k3s_cert_rotate_last_error = "rotate_failed"
    await db_session.commit()
    rule = AlertRule(
        name="r", rule_type="k3s_api_cert_expiring", severity="warning", threshold_days=30
    )
    rows = await alerts._matching_k3s_api_cert_expiring_subjects(
        db_session, rule, datetime.now(UTC)
    )
    msg = next(m for (sid, _d, m, _s) in rows if sid == str(sup.row.id))
    assert "renews it automatically" in msg and "60 days" in msg
    assert "Last renewal attempt failed: rotate_failed" in msg
    assert "restart of k3s.service" not in msg


async def test_a_node_without_the_runner_is_never_granted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A docker / k8s supervisor, or one older than the runner, cannot act on a
    grant: granting it would only time out every few hours and hold the
    fleet's one slot for 30 minutes each time."""
    sup = await _supervisor(db_session)
    r = await _beat(client, sup, k3s_api_cert_expires_at=_iso(40), capabilities={})
    assert r.json()["rotate_k3s_certs"] is False
    other = await _supervisor(db_session)
    assert (await _beat(client, other, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is True


@pytest.mark.parametrize(
    "busy",
    ["reboot", "upgrade", "joining", "restore"],
)
async def test_no_grant_to_a_node_that_is_rebooting_upgrading_or_joining(
    client: AsyncClient, db_session: AsyncSession, busy: str
) -> None:
    sup = await _supervisor(db_session)
    if busy == "reboot":
        sup.row.reboot_requested = True
    elif busy == "upgrade":
        sup.row.desired_appliance_version = "2099.01.01-1"
        sup.row.last_upgrade_state = "in-flight"
    elif busy == "joining":
        sup.row.cluster_join_state = "joining"
    else:
        sup.row.desired_restore_snapshot = "etcd-snapshot-1"
    await db_session.commit()
    r = await _beat(client, sup, k3s_api_cert_expires_at=_iso(40), boot_id="boot-1")
    assert r.json()["rotate_k3s_certs"] is False


async def test_a_failed_upgrade_does_not_block_the_renewal(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    sup.row.desired_appliance_version = "2099.01.01-1"
    sup.row.last_upgrade_state = "failed"
    await db_session.commit()
    r = await _beat(client, sup, k3s_api_cert_expires_at=_iso(40), last_upgrade_state="failed")
    assert r.json()["rotate_k3s_certs"] is True


async def test_a_control_plane_member_waits_for_the_others_to_be_up_and_settled(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    a = await _supervisor(db_session)
    b = await _supervisor(db_session)
    for s in (a, b):
        s.row.cluster_role = "member"
        s.row.last_seen_at = datetime.now(UTC)
    # The other member has just finished its own renewal: its etcd member may
    # still be catching up.
    b.row.k3s_cert_rotate_last_attempt_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    assert (await _beat(client, a, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is False

    # Settled, but the other member is down: a second stop would cost quorum.
    b.row.k3s_cert_rotate_last_attempt_at = (
        datetime.now(UTC) - K3S_CERT_ROTATE_CLUSTER_SETTLE - timedelta(minutes=1)
    )
    b.row.last_seen_at = datetime.now(UTC) - timedelta(hours=1)
    await db_session.commit()
    assert (await _beat(client, a, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is False

    # Up and settled: go.
    b.row.last_seen_at = datetime.now(UTC)
    await db_session.commit()
    assert (await _beat(client, a, k3s_api_cert_expires_at=_iso(40))).json()[
        "rotate_k3s_certs"
    ] is True


async def test_members_with_different_own_dates_are_granted_each_on_their_own_date(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Each member reports its OWN certificates' expiry (not the shared 6443
    one), so dates differ: only a member inside the window is granted, one at a
    time, and one member's renewal does not touch another's date."""
    a = await _supervisor(db_session)
    b = await _supervisor(db_session)
    c = await _supervisor(db_session)
    for s in (a, b, c):
        s.row.cluster_role = "member"
        s.row.last_seen_at = datetime.now(UTC)
    await db_session.commit()

    # a and b are inside the window (b a little later), c is a year out.
    assert (await _beat(client, c, k3s_api_cert_expires_at=_iso(300))).json()[
        "rotate_k3s_certs"
    ] is False
    assert (await _beat(client, a, k3s_api_cert_expires_at=_iso(50))).json()[
        "rotate_k3s_certs"
    ] is True
    assert (await _beat(client, b, k3s_api_cert_expires_at=_iso(52))).json()[
        "rotate_k3s_certs"
    ] is False

    # a renews; b still reports its own, unchanged date and waits out the settle
    # time, then is granted on that date.
    assert (await _beat(client, a, k3s_api_cert_expires_at=_iso(364))).json()[
        "rotate_k3s_certs"
    ] is False
    assert (await _beat(client, b, k3s_api_cert_expires_at=_iso(52))).json()[
        "rotate_k3s_certs"
    ] is False
    a.row.k3s_cert_rotate_last_attempt_at = (
        datetime.now(UTC) - K3S_CERT_ROTATE_CLUSTER_SETTLE - timedelta(minutes=1)
    )
    await db_session.commit()
    assert (await _beat(client, b, k3s_api_cert_expires_at=_iso(52))).json()[
        "rotate_k3s_certs"
    ] is True
    # c is never granted while its own date is out of the window.
    assert (await _beat(client, c, k3s_api_cert_expires_at=_iso(300))).json()[
        "rotate_k3s_certs"
    ] is False


async def test_an_ok_result_whose_certificate_did_not_move_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    assert (await _beat(client, sup, k3s_api_cert_expires_at=_iso(40))).json()["rotate_k3s_certs"]
    sup.row.k3s_cert_rotate_requested_at = (
        datetime.now(UTC) - K3S_CERT_ROTATE_GRANT_TTL - timedelta(minutes=1)
    ).replace(microsecond=0)
    await db_session.commit()
    grant = int(sup.row.k3s_cert_rotate_requested_at.timestamp())
    await _beat(
        client,
        sup,
        k3s_api_cert_expires_at=_iso(40),
        k3s_cert_rotate_result="ok",
        k3s_cert_rotate_result_grant=grant,
    )
    await db_session.refresh(sup.row)
    assert sup.row.k3s_cert_rotate_requested_at is None
    assert "still expires" in (sup.row.k3s_cert_rotate_last_error or "")


def _load_migration() -> Any:
    path = (
        Path(__file__).resolve().parents[1]
        / "alembic/versions/e6b1d8a47c25_k3s_cert_rotation_and_default_rule.py"
    )
    spec = importlib.util.spec_from_file_location("mig_e6b1d8a47c25", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def test_migration_seeds_the_rule_once_and_respects_an_existing_one(
    db_session: AsyncSession,
) -> None:
    mig = _load_migration()

    async def count() -> int:
        return int(
            await db_session.scalar(
                select(func.count())
                .select_from(AlertRule)
                .where(AlertRule.rule_type == "k3s_api_cert_expiring")
            )
            or 0
        )

    async def run_seed() -> None:
        await db_session.execute(mig.SEED_K3S_CERT_RULE_SQL, mig.seed_params())
        await db_session.commit()

    await run_seed()
    await run_seed()
    assert await count() == 1
    rule = await db_session.scalar(
        select(AlertRule).where(AlertRule.rule_type == "k3s_api_cert_expiring")
    )
    assert rule is not None
    assert rule.enabled and rule.threshold_days == 30 and rule.severity == "warning"
    assert rule.notify_syslog and rule.notify_webhook and not rule.notify_smtp

    # An operator's own rule of the type suppresses it.
    await db_session.delete(rule)
    db_session.add(AlertRule(name="mine", rule_type="k3s_api_cert_expiring", severity="critical"))
    await db_session.commit()
    await run_seed()
    assert await count() == 1
