"""#6350 — a rule that counts over a trailing window says what its numbers are.

An open DHCP packet-loss alert kept the sentence it opened with and ended in
"[now: 2875]": the count of answered DISCOVERs, which read as the current
loss. The message now follows the latest reading and names the worst one.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.dhcp import DHCPDiscoverRate, DHCPServer
from app.models.metrics import DHCPMetricSample, DNSMetricSample
from app.services import alerts as alerts_svc

from .test_alert_dns_query_anomaly import _make_dns_server
from .test_dhcp_discover_flood_4737 import MAC, RELAY, _reading, _world

pytestmark = pytest.mark.asyncio


def _capture(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []

    async def deliver(rule, event, targets):  # type: ignore[no-untyped-def]
        sent.append(event.message)
        return (False, False, False)

    monkeypatch.setattr(alerts_svc, "_deliver", deliver)
    return sent


async def _rule(db: AsyncSession, rule_type: str, **fields: object) -> uuid.UUID:
    rule = AlertRule(
        name=f"r-{uuid.uuid4().hex[:6]}",
        rule_type=rule_type,
        severity="warning",
        enabled=True,
        **fields,
    )
    db.add(rule)
    await db.commit()
    return rule.id


async def _pass(db: AsyncSession, rule_id: uuid.UUID) -> AlertEvent:
    """One evaluator pass, then the rule's single event."""
    await alerts_svc.evaluate_all(db)
    db.expire_all()
    rows = await db.execute(select(AlertEvent).where(AlertEvent.rule_id == rule_id))
    [event] = rows.scalars().all()
    return event


async def _minute(db: AsyncSession, server_id: uuid.UUID, **fields: int) -> uuid.UUID:
    """Age the earlier samples by a minute and add the newest one."""
    rows = (await db.execute(select(DHCPMetricSample))).scalars().all()
    for row in sorted(rows, key=lambda r: r.bucket_at):
        await db.execute(
            update(DHCPMetricSample)
            .where(
                DHCPMetricSample.server_id == row.server_id,
                DHCPMetricSample.bucket_at == row.bucket_at,
            )
            .values(bucket_at=row.bucket_at - timedelta(minutes=1))
        )
    db.add(DHCPMetricSample(server_id=server_id, bucket_at=datetime.now(UTC), **fields))
    await db.commit()
    return server_id


async def _age_out(db: AsyncSession, count: int) -> None:
    """Move the ``count`` oldest samples out of the 15-minute window."""
    rows = (
        (await db.execute(select(DHCPMetricSample).order_by(DHCPMetricSample.bucket_at)))
        .scalars()
        .all()
    )
    for row in rows[:count]:
        await db.execute(
            delete(DHCPMetricSample).where(
                DHCPMetricSample.server_id == row.server_id,
                DHCPMetricSample.bucket_at == row.bucket_at,
            )
        )
    await db.commit()


async def _dhcp_server(db: AsyncSession) -> uuid.UUID:
    server_id, _ = await _world(db)
    return server_id


def _loss(event: AlertEvent) -> str:
    return event.message.split(": the kernel")[0].split(" lost ", 1)[1]


async def test_answered_discovers_move_and_nothing_is_appended(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The live run of the issue: the next minute answers Kea's queue."""
    sent = _capture(monkeypatch)
    server = await _dhcp_server(db_session)
    rule = await _rule(db_session, "dhcp_packets_dropped")
    await _minute(db_session, server, socket_drop=5125, discover=103)
    ev = await _pass(db_session, rule)
    assert _loss(ev) == "5125 packet(s) in the last 15 min"
    assert "It answered 103 DISCOVER(s)" in ev.message
    fired_at, severity = ev.fired_at, ev.severity

    await _minute(db_session, server, socket_drop=0, discover=2772)
    ev = await _pass(db_session, rule)
    assert _loss(ev) == "5125 packet(s) in the last 15 min"
    assert "It answered 2875 DISCOVER(s)" in ev.message
    assert "[now:" not in ev.message and "103 DISCOVER" not in ev.message
    assert "at its worst" not in ev.message
    assert (ev.fired_at, ev.severity, ev.resolved_at) == (fired_at, severity, None)
    assert len(sent) == 1


async def test_worst_loss_is_named_once_the_window_holds_less(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    server = await _dhcp_server(db_session)
    rule = await _rule(db_session, "dhcp_packets_dropped", min_free_addresses=100)
    # The loss spans two minutes: the total is the current loss, not a suffix.
    await _minute(db_session, server, socket_drop=2100, discover=10)
    ev = await _pass(db_session, rule)
    await _minute(db_session, server, socket_drop=3025, discover=10)
    ev = await _pass(db_session, rule)
    assert _loss(ev) == "5125 packet(s) in the last 15 min"
    # It goes on, a little each minute, and never goes away.
    await _minute(db_session, server, socket_drop=100, discover=10)
    await _age_out(db_session, 1)
    ev = await _pass(db_session, rule)
    assert _loss(ev) == "3125 packet(s) in the last 15 min, 5125 at its worst"
    await _age_out(db_session, 1)
    ev = await _pass(db_session, rule)
    # Exactly the floor still fires, and the worst is not forgotten.
    assert _loss(ev) == "100 packet(s) in the last 15 min, 5125 at its worst"
    assert ev.resolved_at is None and "[now:" not in ev.message
    last = ev.message
    await _age_out(db_session, 1)
    ev = await _pass(db_session, rule)
    assert ev.resolved_at is not None and ev.message == last
    assert len(sent) == 1


async def test_renamed_server_with_evictions_keeps_its_worst(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _capture(monkeypatch)
    server = await _dhcp_server(db_session)
    rule = await _rule(db_session, "dhcp_packets_dropped")
    await _minute(db_session, server, socket_drop=0, queue_evicted=4430, discover=300)
    await _pass(db_session, rule)
    row = await db_session.get(DHCPServer, server)
    assert row is not None
    row.name = "kea-renamed"
    await db_session.commit()
    await _age_out(db_session, 1)
    await _minute(db_session, server, socket_drop=0, queue_evicted=7, discover=5)
    ev = await _pass(db_session, rule)
    assert ev.message.startswith(
        "DHCP server kea-renamed lost 7 packet(s) in the last 15 min, 4430 at its worst: "
        "7 read and then evicted"
    )
    assert ev.subject_display == "kea-renamed"


async def test_event_opened_with_the_old_suffix_is_rewritten(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    server = await _dhcp_server(db_session)
    rule = await _rule(db_session, "dhcp_packets_dropped")
    await _minute(db_session, server, socket_drop=5125, discover=103)
    ev = await _pass(db_session, rule)
    # What an install that ran the old code has stored.
    ev.last_observed_value = {"peak_message": ev.message}
    ev.message = f"{ev.message} [now: 2875]"
    await db_session.commit()
    await _age_out(db_session, 1)
    await _minute(db_session, server, socket_drop=2100, discover=40)
    ev = await _pass(db_session, rule)
    assert _loss(ev) == "2100 packet(s) in the last 15 min, 5125 at its worst"
    assert "[now:" not in ev.message and "It answered 40 DISCOVER(s)" in ev.message
    assert len(sent) == 1


async def test_dns_rate_rules_name_the_worst_reading(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    server = await _make_dns_server(db_session)
    rules = [
        await _rule(db_session, "dns_nxdomain_spike", threshold_percent=10, min_free_addresses=100),
        await _rule(db_session, "dns_query_rate_spike", min_free_addresses=100),
        await _rule(db_session, "dns_rate_limit_dropping", min_free_addresses=100),
    ]

    async def reading(queries: int, nxdomain: int, dropped: int) -> list[str]:
        await db_session.execute(delete(DNSMetricSample))
        db_session.add(
            DNSMetricSample(
                server_id=server_id,
                bucket_at=datetime.now(UTC) - timedelta(minutes=1),
                queries_total=queries,
                noerror=queries - nxdomain,
                nxdomain=nxdomain,
                servfail=0,
                recursion=0,
                rate_dropped=dropped,
                rate_slipped=3,
            )
        )
        await db_session.commit()
        return [(await _pass(db_session, rule)).message for rule in rules]

    server_id = server.id
    await reading(1000, 600, 900)
    for _ in range(2):  # the worst survives being read back
        nx, rate, rrl = await reading(400, 200, 150)
        assert "200 NXDOMAIN responses (50% of 400 queries)" in nx
        assert "min, 600 at its worst (threshold 10%" in nx
        assert "400 queries in the last 15 min (1000 at its worst) from a cold" in rate
        assert "min (3 slipped/truncated), 900 dropped at its worst;" in rrl
        assert not any("[now:" in m for m in (nx, rate, rrl))
    assert len(sent) == 3


async def test_discover_flood_names_the_worst_rate(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    server = await _dhcp_server(db_session)
    mac_rule = await _rule(
        db_session, "dhcp_discover_flood", threshold_percent=60, min_free_addresses=20
    )

    async def reading(discovers: int, macs: int) -> dict[str, str]:
        await db_session.execute(delete(DHCPDiscoverRate))
        await _reading(db_session, server, discovers=discovers)
        await _reading(
            db_session,
            server,
            kind="relay",
            subject=RELAY,
            discovers=discovers,
            distinct_macs=macs,
        )
        await alerts_svc.evaluate_all(db_session)
        db_session.expire_all()
        rows = await db_session.execute(select(AlertEvent).where(AlertEvent.rule_id == mac_rule))
        return {e.subject_id.split(":")[0]: e.message for e in rows.scalars().all()}

    await reading(300, 80)
    for _ in range(2):
        got = await reading(90, 30)
        assert f"Client {MAC} sent 90 DHCPDISCOVERs" in got["mac"]
        assert "(90/min, 300 at its worst, threshold 60/min)" in got["mac"]
        assert "for 30 distinct client MACs, 80 at its worst, in 60 s (90" in got["relay"]
        assert not any("[now:" in m for m in got.values())
    assert len(sent) == 2
