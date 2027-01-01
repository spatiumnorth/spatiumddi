"""An open DNS threat alert does not close because nobody has looked (#7121).

The three rules look for a scored hour above their threshold in the last six
hours. An hour that nobody scored has no row, so they also find nothing when the
rollup stands still, when query logging was switched off, or when the DNS server
is gone. The open alert was resolved then, with an ``alert.resolved`` for every
webhook that asked for it, while the client may have gone on.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.dns_threat import DNSClientWindow
from app.models.dns_threat_mute import DNSThreatMute
from app.services.alerts import MANUAL_RESOLVED_BY, evaluate_all
from app.services.dns_threat.aggregate import floor_hour
from tests.test_dns_threat import _enable_module

HOUR = timedelta(hours=1)
SUSPECT, QUIET = "10.0.0.9", "10.0.0.5"
SCORE_OF = {
    "dns_tunneling_suspected": "tunnel_score",
    "dns_beaconing_suspected": "beacon_score",
    "dns_dga_suspected": "dga_score",
}


class _Alert:
    """One rule, and scored hours written as the rollup writes them."""

    def __init__(self, db: AsyncSession, rule_type: str) -> None:
        self.db, self.rule_type, self.rule_id = db, rule_type, uuid.uuid4()

    async def start(self) -> None:
        await _enable_module(self.db)
        self.db.add(
            AlertRule(
                id=self.rule_id,
                name=f"r-{self.rule_id.hex[:8]}",
                rule_type=self.rule_type,
                severity="critical",
                enabled=True,
                notify_syslog=False,
                notify_webhook=False,
                notify_smtp=False,
            )
        )
        await self.scored(0, SUSPECT, found=True)

    async def scored(self, hours_ago: int, client: str, *, found: bool = False) -> None:
        start = floor_hour(datetime.now(UTC)) - hours_ago * HOUR
        self.db.add(
            DNSClientWindow(
                client_ip=client,
                window_start=start,
                window_end=start + HOUR,
                query_count=300,
                distinct_qnames=300,
                distinct_parents=1,
                **({SCORE_OF[self.rule_type]: 95.0} if found else {}),
            )
        )
        await self.db.commit()

    async def hours_go_by(self, hours: int) -> None:
        """Nothing is scored for so many hours."""
        await self.db.execute(
            update(DNSClientWindow).values(
                window_start=DNSClientWindow.window_start - hours * HOUR,
                window_end=DNSClientWindow.window_end - hours * HOUR,
            )
        )
        await self.db.commit()

    async def looks(self) -> list[AlertEvent]:
        """One pass of the evaluator, and every event the rule has after it."""
        await evaluate_all(self.db)
        self.db.expire_all()
        events = select(AlertEvent).where(AlertEvent.rule_id == self.rule_id)
        return list((await self.db.scalars(events.order_by(AlertEvent.fired_at))).all())


@pytest.fixture(params=sorted(SCORE_OF))
def rule_type(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.mark.asyncio
async def test_open_alert_stays_open_while_nobody_scores(
    db_session: AsyncSession, rule_type: str
) -> None:
    alert = _Alert(db_session, rule_type)
    await alert.start()
    (opened,) = await alert.looks()
    said = opened.message
    assert opened.resolved_at is None

    await alert.hours_go_by(7)
    until = floor_hour(datetime.now(UTC)) - 7 * HOUR
    for _ in range(2):
        (event,) = await alert.looks()
        assert event.resolved_at is None, "resolved, although no hour was scored since"
        # It says why it does not close, and what it is waiting for.
        assert event.message == (
            f"{said} — held open until something newer than {until:%Y-%m-%d %H:%M} UTC is scored"
        )


@pytest.mark.asyncio
async def test_alert_closes_when_an_hour_was_scored_without_it(
    db_session: AsyncSession, rule_type: str
) -> None:
    alert = _Alert(db_session, rule_type)
    await alert.start()
    await alert.looks()
    await alert.hours_go_by(7)
    await alert.looks()

    await alert.scored(0, QUIET)

    (event,) = await alert.looks()
    assert event.resolved_at is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("goes_on", [True, False])
async def test_one_alert_over_a_break_that_is_filled_in(
    db_session: AsyncSession, goes_on: bool
) -> None:
    """The scoring comes back after seven hours. It fills the gap from the oldest
    hour to the newest, and the alerts are looked at in between."""
    alert = _Alert(db_session, "dns_tunneling_suspected")
    await alert.start()
    (first,) = await alert.looks()
    await alert.hours_go_by(7)

    for hours_ago in (6, 5, 4, 3, 2):
        await alert.scored(hours_ago, QUIET)
        if goes_on and hours_ago > 2:
            await alert.scored(hours_ago, SUSPECT, found=True)
        (event,) = await alert.looks()
        assert event.id == first.id
        assert event.resolved_at is None, f"closed when the hour {hours_ago} back was scored"
    await alert.scored(1, QUIET)
    await alert.scored(0, QUIET)

    (event,) = await alert.looks()
    # A tunnel of the last six hours keeps it open, an older one does not.
    assert (event.resolved_at is None) is goes_on
    if goes_on:
        assert "held open" not in event.message


@pytest.mark.asyncio
async def test_another_client_still_opens_an_alert(db_session: AsyncSession) -> None:
    """The rule goes on with what was scored. Only closing waits."""
    alert = _Alert(db_session, "dns_tunneling_suspected")
    await alert.start()
    await alert.looks()
    await alert.hours_go_by(7)
    await alert.scored(3, "10.0.0.8", found=True)

    events = {event.subject_id: event for event in await alert.looks()}

    assert set(events) == {SUSPECT, "10.0.0.8"}
    assert all(event.resolved_at is None for event in events.values())


@pytest.mark.asyncio
async def test_muting_the_client_closes_its_alert(db_session: AsyncSession) -> None:
    """Somebody has looked at a muted client, so nothing is left to wait for."""
    alert = _Alert(db_session, "dns_tunneling_suspected")
    await alert.start()
    await alert.looks()
    await alert.hours_go_by(7)
    db_session.add(DNSThreatMute(client_ip=SUSPECT, reason="reviewed", muted_until=None))
    await db_session.commit()

    (event,) = await alert.looks()
    assert event.resolved_at is not None


@pytest.mark.asyncio
async def test_alert_resolved_by_hand_does_not_come_back(db_session: AsyncSession) -> None:
    """Resolving by hand holds until the client is seen to have stopped (#2498).
    Hours that nobody scored do not show that either."""
    alert = _Alert(db_session, "dns_tunneling_suspected")
    await alert.start()
    (event,) = await alert.looks()
    event.resolved_at = datetime.now(UTC)
    event.last_observed_value = {"resolved_by": MANUAL_RESOLVED_BY}
    await db_session.commit()
    await alert.hours_go_by(7)
    await alert.looks()

    await alert.scored(0, SUSPECT, found=True)

    assert len(await alert.looks()) == 1, "the same tunnel opened a second alert"


@pytest.mark.asyncio
async def test_alert_does_not_outlive_the_scores(db_session: AsyncSession) -> None:
    """The scored hours are kept for 30 days. With the last of them gone, nothing
    is left that the alert could stand on."""
    alert = _Alert(db_session, "dns_tunneling_suspected")
    await alert.start()
    await alert.looks()
    await db_session.execute(delete(DNSClientWindow))
    await db_session.commit()

    (event,) = await alert.looks()
    assert event.resolved_at is not None
