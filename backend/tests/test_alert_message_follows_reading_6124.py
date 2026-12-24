"""#6124 — an open alert whose message holds a time shows the latest one.

The #2839 suffix joins the digits that changed with no words, so a moved
timestamp read "[now: 58.986019]". Following the reading is the default; only
``_PEAK_READING_RULES`` keep the message they fired with.
"""

from __future__ import annotations

import inspect
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.ipam import IPAddress, IPBlock, IpMacHistory, IPSpace, Subnet
from app.services import alerts as alerts_svc

pytestmark = pytest.mark.asyncio


async def _address(db: AsyncSession, **fields: object) -> IPAddress:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.61.0.0/16", name="blk")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.61.0.0/24", name="net")
    db.add(subnet)
    await db.flush()
    ip = IPAddress(subnet_id=subnet.id, address="10.61.0.101", **fields)
    db.add(ip)
    await db.flush()
    return ip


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


async def _events(db: AsyncSession, rule_id: uuid.UUID) -> list[AlertEvent]:
    db.expire_all()
    rows = await db.execute(select(AlertEvent).where(AlertEvent.rule_id == rule_id))
    return list(rows.scalars().all())


async def test_free_but_responding_shows_the_latest_answer(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    first = datetime.now(UTC) - timedelta(minutes=5)
    ip = await _address(db_session, status="available", last_seen_at=first, last_seen_method="ping")
    ip_id = ip.id
    rule_id = await _rule(db_session, "ip_free_but_responding")
    await alerts_svc.evaluate_all(db_session)
    [opened] = await _events(db_session, rule_id)
    assert first.isoformat() in opened.message
    opened_id, fired_at = opened.id, opened.fired_at

    later = first + timedelta(seconds=13)
    row = await db_session.get(IPAddress, ip_id)
    assert row is not None
    row.last_seen_at = later
    await db_session.commit()
    await alerts_svc.evaluate_all(db_session)

    [ev] = await _events(db_session, rule_id)
    assert later.isoformat() in ev.message
    assert first.isoformat() not in ev.message
    assert "[now:" not in ev.message
    # Same event, not re-sent, and it still closes.
    assert (ev.id, ev.fired_at, ev.resolved_at) == (opened_id, fired_at, None)
    assert len(sent) == 1
    row = await db_session.get(IPAddress, ip_id)
    assert row is not None
    row.status = "allocated"
    await db_session.commit()
    await alerts_svc.evaluate_all(db_session)
    [ev] = await _events(db_session, rule_id)
    assert ev.resolved_at is not None and len(sent) == 1


async def test_unknown_mac_shows_the_latest_answer_and_heals_a_suffix(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _capture(monkeypatch)
    first = datetime.now(UTC) - timedelta(minutes=30)
    ip = await _address(db_session, status="reserved", mac_address="00:00:5e:00:53:e4")
    history = IpMacHistory(
        ip_address_id=ip.id, mac_address="00:00:5e:00:53:d4", first_seen=first, last_seen=first
    )
    db_session.add(history)
    await db_session.commit()
    history_id = history.id
    rule_id = await _rule(db_session, "unknown_mac_in_static_range")
    await alerts_svc.evaluate_all(db_session)
    [ev] = await _events(db_session, rule_id)

    # What an install that ran the old code has stored.
    ev.message = f"{ev.message} [now: 36 / 50.857520]"
    later = first + timedelta(minutes=4, seconds=7)
    row = await db_session.get(IpMacHistory, history_id)
    assert row is not None
    row.last_seen = later
    await db_session.commit()
    await alerts_svc.evaluate_all(db_session)

    [ev] = await _events(db_session, rule_id)
    assert later.isoformat() in ev.message
    assert "[now:" not in ev.message
    assert len(sent) == 1


async def test_route_flap_shows_the_latest_flap(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rule whose matcher we stand in for: the evaluator is what is tested."""
    _capture(monkeypatch)
    times = [datetime(2026, 12, 22, 10, 55, 45, tzinfo=UTC)]
    times.append(times[0] + timedelta(seconds=13))
    current = list(times)

    async def matcher(db, rule, now):  # type: ignore[no-untyped-def]
        return [("r1", "route", f"flapped 6 times, most recently {current[0].isoformat()}")]

    monkeypatch.setattr(alerts_svc, "_matching_bgp_lg_route_flap_subjects", matcher)
    rule_id = await _rule(db_session, "bgp_lg_route_flap")
    await alerts_svc.evaluate_all(db_session)
    current.pop(0)
    await alerts_svc.evaluate_all(db_session)
    [ev] = await _events(db_session, rule_id)
    assert ev.message == f"flapped 6 times, most recently {times[1].isoformat()}"


async def test_a_hold_keeps_the_message(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A backup run in progress holds the event with an empty message."""
    sent = _capture(monkeypatch)
    failed = "the run started 2026-12-22 10:00 UTC did not complete"
    current = [("t1", "nightly", failed, None)]

    async def matcher(db, rule, now):  # type: ignore[no-untyped-def]
        return current

    monkeypatch.setattr(alerts_svc, "_matching_backup_failed_subjects", matcher)
    rule_id = await _rule(db_session, "backup_failed")
    await alerts_svc.evaluate_all(db_session)
    current = [("t1", "nightly", "", "warning")]
    await alerts_svc.evaluate_all(db_session)
    [ev] = await _events(db_session, rule_id)
    assert (ev.message, ev.resolved_at) == (failed, None)

    # A severity raise during the run delivers the finding, not an empty text.
    rule = await db_session.get(AlertRule, rule_id)
    assert rule is not None
    rule.severity = "critical"
    await db_session.commit()
    current = [("t1", "nightly", "", "critical")]
    await alerts_svc.evaluate_all(db_session)
    [ev] = await _events(db_session, rule_id)
    assert (ev.severity, ev.message) == ("critical", failed)
    assert sent == [failed, failed]


# ── Guard ───────────────────────────────────────────────────────────

# The matcher behind each rule that keeps its opening message.
_PEAK_MATCHERS = {
    "subnet_utilization": "_matching_subnet_subjects",
    "voice_lease_count_below": "_matching_voice_lease_count_below_subjects",
    "dhcp_pool_exhaustion": "_matching_dhcp_pool_exhaustion_subjects",
    "stale_ip_count": "_matching_stale_ip_count_subjects",
    "dns_nxdomain_spike": "_matching_dns_nxdomain_spike_subjects",
    "dns_query_rate_spike": "_matching_dns_query_rate_spike_subjects",
    "dns_rate_limit_dropping": "_matching_dns_rate_limit_dropping_subjects",
    "dns_tunneling_suspected": "_matching_dns_tunneling_subjects",
    "dns_beaconing_suspected": "_matching_dns_beaconing_subjects",
    "dns_dga_suspected": "_matching_dns_dga_subjects",
    "dhcp_discover_flood": "_matching_dhcp_discover_flood_subjects",
    "dhcp_packets_dropped": "_matching_dhcp_packets_dropped_subjects",
    "dns_memory_pressure": "_matching_dns_memory_pressure_subjects",
    "node_pressure": "_matching_node_pressure_subjects",
    "appliance_storage_degraded": "_matching_appliance_storage_subjects",
    "appliance_disk_smart_failing": "_matching_appliance_disk_health_subjects",
    "appliance_disk_wear_high": "_matching_appliance_disk_health_subjects",
    "appliance_disk_usage": "_matching_appliance_disk_usage_subjects",
}

_PRINTS_A_TIME = re.compile(r"isoformat|strftime|_fmt_utc|format_age|_ago\(|:%[YmdHMS]")

# The one time a peak rule prints: "last heartbeat: ..." in the sentence that
# replaces the reading when there is none. Its wording differs from every
# reading, so the suffix carries it whole, never as bare digits.
_ALLOWED = {"_matching_appliance_disk_usage_subjects": ["since = seen.isoformat()"]}


async def test_no_rule_that_keeps_its_message_prints_a_time() -> None:
    assert set(_PEAK_MATCHERS) == set(alerts_svc._PEAK_READING_RULES)
    for rule_type, name in _PEAK_MATCHERS.items():
        source = inspect.getsource(getattr(alerts_svc, name))
        for allowed in _ALLOWED.get(name, []):
            source = source.replace(allowed, "")
        assert not _PRINTS_A_TIME.search(source), (
            f"{rule_type}: its message prints a time, so it must not be in "
            "_PEAK_READING_RULES (#6124)"
        )
