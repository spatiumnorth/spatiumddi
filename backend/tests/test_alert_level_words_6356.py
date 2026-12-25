"""#6356 — an open level alert says what its numbers are.

An open "subnet nearly full" or "DHCP pool nearly full" alert kept the
sentence it opened with and ended in "[now: 85.0% / 216]". The message now
follows the latest reading and names the worst one, and so do the voice lease,
stale IP and node pressure rules.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.dhcp import DHCPLease
from app.services import alerts as alerts_svc

from .test_alert_resolve_hysteresis_2778 import _occupancy, _pool, _subnet

pytestmark = pytest.mark.asyncio


def _capture(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []

    async def deliver(rule, event, targets):  # type: ignore[no-untyped-def]
        sent.append(event.message)
        return (False, False, False)

    monkeypatch.setattr(alerts_svc, "_deliver", deliver)
    return sent


async def _rule(db: AsyncSession, rule_type: str, **fields: object) -> AlertRule:
    rule = AlertRule(
        name=f"r-{uuid.uuid4().hex[:6]}",
        rule_type=rule_type,
        severity="warning",
        enabled=True,
        **fields,
    )
    db.add(rule)
    await db.commit()
    return rule


async def _pass(db: AsyncSession) -> AlertEvent:
    """One evaluator pass, then the single event."""
    await db.commit()
    await alerts_svc.evaluate_all(db)
    return (await db.execute(select(AlertEvent))).scalar_one()


# Names that read like the sentence that follows them.
HOSTILE = [
    "lan",
    "93.0% at its worst",
    "utilisation 99.9%, 99.9% at its worst (threshold 1%) — 9/9 IPs allocated",
    "99.0% occupied (threshold 1%); 9/9 addresses leased [now: 100.0%]",
]


@pytest.mark.parametrize("name", HOSTILE)
async def test_subnet_message_follows_the_reading_and_names_the_worst(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    sent = _capture(monkeypatch)
    rule = await _rule(db_session, "subnet_utilization", threshold_percent=80)
    subnet = await _subnet(db_session)
    subnet.name = name
    subnet.total_ips = 254
    head = f"Subnet 10.9.0.0/24 — {name} utilisation "

    async def reading(pct: float, used: int) -> AlertEvent:
        subnet.utilization_percent = pct
        subnet.allocated_ips = used
        return await _pass(db_session)

    ev = await reading(93.0, 236)
    fired_at = ev.fired_at
    assert ev.message == f"{head}93.0% (threshold 80%) — 236/254 IPs allocated"
    for _ in range(2):  # the worst survives being read back
        ev = await reading(85.0, 216)
        assert ev.message == (
            f"{head}85.0%, 93.0% at its worst (threshold 80%) — 216/254 IPs allocated"
        )
    ev = await reading(95.5, 243)
    assert ev.message == f"{head}95.5% (threshold 80%) — 243/254 IPs allocated"
    # An edited threshold is said as the threshold, and the worst stays.
    rule.threshold_percent = 83
    ev = await reading(84.0, 213)
    assert ev.message == (
        f"{head}84.0%, 95.5% at its worst (threshold 83%) — 213/254 IPs allocated"
    )
    for _ in range(2):  # held inside the resolve margin: still read back
        ev = await reading(80.0, 203)
        assert ev.message.startswith(f"{head}80.0%, 95.5% at its worst (threshold 83%)")
        assert "— held open:" in ev.message
    assert (ev.fired_at, ev.severity, ev.resolved_at) == (fired_at, "warning", None)
    assert len(sent) == 1
    last = ev.message
    ev = await reading(10.0, 25)
    assert ev.resolved_at is not None and ev.message == last


async def test_renamed_subnet_keeps_its_worst_and_a_severity_raise_delivers_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    rule = await _rule(db_session, "subnet_utilization", threshold_percent=80)
    subnet = await _subnet(db_session)
    subnet.utilization_percent = 93.0
    await _pass(db_session)
    subnet.name = "renamed"
    subnet.utilization_percent = 85.0
    rule.severity = "critical"
    ev = await _pass(db_session)
    assert "— renamed utilisation 85.0%, 93.0% at its worst (" in ev.message
    assert ev.severity == "critical"
    assert len(sent) == 2 and sent[1] == ev.message


@pytest.mark.parametrize("held", [False, True])
async def test_subnet_event_opened_with_the_suffix_loses_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, held: bool
) -> None:
    sent = _capture(monkeypatch)
    await _rule(db_session, "subnet_utilization", threshold_percent=80)
    subnet = await _subnet(db_session)
    subnet.name = "93.0% at its worst"
    subnet.utilization_percent = 91.0
    ev = await _pass(db_session)
    # What an install that ran the old code has stored.
    note = f" — {alerts_svc._held_note(75)[1:]}" if held else ""
    ev.last_observed_value = {"peak_message": ev.message}
    ev.message = f"{ev.message} [now: 85.0% / 216]{note}"
    subnet.utilization_percent = 85.0
    ev = await _pass(db_session)
    assert "utilisation 85.0%, 91.0% at its worst (threshold 80%)" in ev.message
    assert "[now:" not in ev.message and "held open" not in ev.message
    assert len(sent) == 1


@pytest.mark.parametrize("name", HOSTILE)
async def test_pool_message_follows_both_readings_and_names_the_worst(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    sent = _capture(monkeypatch)
    state = {"assigned": 93}
    _occupancy(monkeypatch, state)  # a pool of 100
    await _rule(db_session, "dhcp_pool_exhaustion", threshold_percent=80, min_free_addresses=10)
    pool = await _pool(db_session)
    pool.name = name  # type: ignore[attr-defined]
    head = f"DHCP pool {name} (sc) — "

    ev = await _pass(db_session)
    assert ev.message == (
        f"{head}93.0% occupied (threshold 80%), 7 free (floor 10); 93/100 addresses leased"
    )
    state["assigned"] = 85
    for _ in range(2):
        ev = await _pass(db_session)
        assert ev.message == (
            f"{head}85.0% occupied, 93.0% at its worst (threshold 80%), "
            "15 free, 7 at its lowest (floor 10); 85/100 addresses leased"
        )
    assert len(sent) == 1 and ev.resolved_at is None


async def test_pool_keeps_the_percent_worst_while_only_the_floor_holds_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _capture(monkeypatch)
    state = {"assigned": 93}
    _occupancy(monkeypatch, state)
    await _rule(db_session, "dhcp_pool_exhaustion", threshold_percent=80, min_free_addresses=50)
    await _pool(db_session)
    await _pass(db_session)
    state["assigned"] = 60  # under the threshold and its margin, under the floor
    for _ in range(2):
        ev = await _pass(db_session)
        assert ev.message == (
            "DHCP pool p (sc) — 60.0% occupied, 93.0% at its worst (threshold 80%), "
            "40 free, 7 at its lowest (floor 50); 60/100 addresses leased"
        )


async def test_voice_lease_count_names_the_lowest(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    await _rule(db_session, "voice_lease_count_below", threshold_percent=10)
    subnet = await _subnet(db_session)
    subnet.subnet_role = "voice"
    subnet.name = "has 0 active lease(s)"
    from app.models.dhcp import DHCPServer, DHCPServerGroup

    group = DHCPServerGroup(name="voice")
    db_session.add(group)
    await db_session.flush()
    server = DHCPServer(name="v", driver="kea", host="h", server_group_id=group.id)
    db_session.add(server)
    await db_session.flush()
    leases = [
        DHCPLease(
            server_id=server.id,
            ip_address=f"10.9.0.{i}",
            mac_address=f"00:00:5e:00:53:{i:02x}",
            state="active",
        )
        for i in range(1, 6)
    ]
    db_session.add_all(leases[:3])
    ev = await _pass(db_session)
    assert "has 3 active lease(s) (threshold 10)" in ev.message
    db_session.add_all(leases[3:])
    for _ in range(2):
        ev = await _pass(db_session)
        assert "has 5 active lease(s), 3 at its lowest (threshold 10) — poss" in ev.message
        assert "[now:" not in ev.message
    assert len(sent) == 1


async def test_stale_ip_count_names_the_worst_until_the_days_change(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.ipam import stale_ips

    sent = _capture(monkeypatch)
    rule = await _rule(db_session, "stale_ip_count", threshold_percent=3, threshold_days=30)
    subnet = await _subnet(db_session)
    count = {"n": 8}

    async def fake(db, *, stale_days, include_never_seen):  # type: ignore[no-untyped-def]
        return {subnet.id: count["n"]}

    monkeypatch.setattr(stale_ips, "count_stale_per_subnet", fake)
    await _pass(db_session)
    count["n"] = 5
    for _ in range(2):
        ev = await _pass(db_session)
        assert "has 5 stale allocated IP(s), 8 at its worst, not seen" in ev.message
        assert "[now:" not in ev.message
    # 8 was counted over 30+ days: not the worst of a 60-day count.
    rule.threshold_days = 60
    ev = await _pass(db_session)
    assert "has 5 stale allocated IP(s) not seen on the wire in 60+ days" in ev.message
    assert len(sent) == 1


async def test_node_pressure_names_the_worst_stall(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.config import settings

    from .test_node_pressure_alert import _psi, _snap

    sent = _capture(monkeypatch)
    monkeypatch.setattr(settings, "appliance_mode", True, raising=False)
    snap: dict = {}
    monkeypatch.setattr("app.services.appliance.cluster_health.get_cluster_health", lambda: snap)
    await _rule(db_session, "node_pressure", threshold_percent=50)

    snap.update(_snap(psi_cpu=_psi(some=80.0), psi_memory=_psi(some=70.0, full=20.0)))
    ev = await _pass(db_session)
    assert ev.severity == "critical"
    # CPU worsens past what it was, memory comes back under both its lines.
    snap.update(_snap(psi_cpu=_psi(some=90.0), psi_memory=_psi(some=5.0, full=1.0)))
    for _ in range(2):
        ev = await _pass(db_session)
        assert ev.message == (
            "memory full-stall 1.0% of the last 5 min, 20.0% at its worst "
            "(every runnable task blocked); "
            "CPU stall 90.0% of the last 5 min (threshold 50%); "
            "memory stall 5.0% of the last 5 min, 70.0% at its worst (threshold 50%)"
        )
    snap.update(_snap(psi_cpu=_psi(some=60.0)))
    ev = await _pass(db_session)
    assert ev.message == "CPU stall 60.0% of the last 5 min, 90.0% at its worst (threshold 50%)"
    assert len(sent) == 1
    # Nothing over its line: the named worst does not hold the alert open.
    snap.update(_snap(psi_cpu=_psi(some=10.0)))
    ev = await _pass(db_session)
    assert ev.resolved_at is not None


async def test_dns_memory_pressure_shows_the_latest_estimate(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    current = ["estimated to need about 500 MiB, 96% of its 520 MiB memory limit"]

    async def matcher(db, rule):  # type: ignore[no-untyped-def]
        return [("g1", "g", current[0], "warning")]

    monkeypatch.setattr(alerts_svc, "_matching_dns_memory_pressure_subjects", matcher)
    await _rule(db_session, "dns_memory_pressure")
    await _pass(db_session)
    current[0] = "estimated to need about 430 MiB, 83% of its 520 MiB memory limit"
    ev = await _pass(db_session)
    assert ev.message == current[0]
    assert len(sent) == 1
