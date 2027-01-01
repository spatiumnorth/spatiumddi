"""Only an answer of RIPEstat changes what the hijack monitor says (#6993, #6994).

RIPEstat is answered at the HTTP level, in the shape of the real one, so what
counts as an answer is tested with it. ``Clock.later`` lets hours pass for the
detections and for the memory of the process, and runs the hourly poll, as in a
real outage.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.db import task_session
from app.models.alerts import AlertEvent, AlertRule
from app.models.asn import ASN, ASNRpkiRoa
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.bgp_monitor import BGPHijackDetection, BGPTrackedPrefix
from app.models.settings import PlatformSettings
from app.services import alerts as alerts_svc
from app.services.ai import operations_writes as copilot
from app.services.bgp import cache, ripestat, ris_live
from app.services.bgp import hijack_monitor as hm
from app.tasks import bgp_hijack_poll as poll_mod

pytestmark = pytest.mark.asyncio

# The package's own ``router`` attribute shadows the module of that name.
asns_routes = importlib.import_module("app.api.v1.asns.router")

OURS, STRANGER, PROVIDER = 64500, 64511, 64510
P, OTHER, PLAIN = "192.0.2.0/25", "192.0.2.128/25", "203.0.113.0/24"


class RipeStat:
    """stat.ripe.net: who announces what, and what it does not answer."""

    def __init__(self) -> None:
        self.answers: dict[tuple[str, str], Any] = {}
        self.silent: set[str] = set()
        self.asked: list[tuple[str, str]] = []
        # What happens elsewhere while a question is out.
        self.meanwhile: Callable[[str, str], Awaitable[None]] | None = None

    def announces(self, asn: int, *prefixes: str) -> None:
        self.answers["announced-prefixes", f"AS{asn}"] = {
            "prefixes": [{"prefix": p, "timelines": []} for p in prefixes]
        }

    def routed(self, prefix: str, *origins: int, by: str | None = None) -> None:
        """Who originates ``prefix``; ``by``: only this wider prefix is announced."""
        self.answers["prefix-overview", prefix] = {
            "resource": by or prefix,
            "is_less_specific": by is not None,
            "announced": bool(origins),
            "asns": [{"asn": o, "holder": f"AS{o}"} for o in origins],
        }

    def inside(self, prefix: str, *more_specific: tuple[str, int]) -> None:
        self.answers["related-prefixes", prefix] = {
            "prefixes": [
                {"prefix": p, "origin_asn": o, "relationship": "Overlap - More Specific"}
                for p, o in more_specific
            ]
        }

    async def answer(self, request: httpx.Request) -> httpx.Response:
        call = request.url.path.split("/")[2]
        resource = request.url.params["resource"]
        self.asked.append((call, resource))
        if self.meanwhile is not None:
            await self.meanwhile(call, resource)
        if {"*", call, resource} & self.silent:
            raise httpx.ReadTimeout("no answer", request=request)
        empty = {"asns": []} if call == "prefix-overview" else {"prefixes": []}
        data = self.answers.get((call, resource), empty)
        if isinstance(data, httpx.Response):
            return data
        return httpx.Response(200, json={"status": "ok", "data": data})


@pytest.fixture
def ripe(monkeypatch: pytest.MonkeyPatch) -> RipeStat:
    stat = RipeStat()
    real = httpx.AsyncClient

    def _client(**kwargs: Any) -> httpx.AsyncClient:
        return real(transport=httpx.MockTransport(stat.answer), **kwargs)

    monkeypatch.setattr(ripestat.httpx, "AsyncClient", _client)
    cache.clear()
    yield stat
    cache.clear()


class Clock:
    """One AS of ours, the monitor switched on, and its time."""

    def __init__(self, db: AsyncSession, asn_id: uuid.UUID) -> None:
        self.db, self.asn_id = db, asn_id

    async def pass_hours(self, hours: float) -> None:
        for key, (at, answer) in list(cache._cache.items()):
            cache._cache[key] = (at - hours * 3600, answer)
        await self.db.execute(update(BGPTrackedPrefix).values(next_check_at=None))
        await self.db.execute(
            update(BGPHijackDetection)
            .where(BGPHijackDetection.resolved_at.is_(None))
            .values(last_seen_at=BGPHijackDetection.last_seen_at - timedelta(hours=hours))
        )
        await self.db.commit()

    async def later(self, hours: float = 0, times: int = 1) -> dict[str, Any]:
        """``hours`` pass, then the hourly poll runs; ``times`` over."""
        for _ in range(times):
            await self.pass_hours(hours)
            result = await poll_mod._run_poll()
        self.db.expire_all()
        return result

    async def detections(self, *, is_open: bool) -> list[tuple[str, int, str]]:
        resolved = BGPHijackDetection.resolved_at
        rows = await self.db.execute(
            select(
                BGPHijackDetection.observed_prefix,
                BGPHijackDetection.observed_origin_asn,
                BGPHijackDetection.detection_kind,
            )
            .where(resolved.is_(None) if is_open else resolved.is_not(None))
            .order_by(BGPHijackDetection.observed_prefix, BGPHijackDetection.detection_kind)
        )
        return [(str(p), int(o), k) for p, o, k in rows]

    async def open(self) -> list[tuple[str, int, str]]:
        return await self.detections(is_open=True)

    async def tracked(self) -> dict[str, BGPTrackedPrefix]:
        rows = (await self.db.execute(select(BGPTrackedPrefix))).scalars().all()
        return {str(r.prefix): r for r in rows}


@pytest.fixture
async def clock(db_session: AsyncSession, ripe: RipeStat) -> Clock:
    asn = ASN(number=OURS, name="ours", kind="public", registry="ripe")
    db_session.add_all([asn, PlatformSettings(id=1, bgp_monitoring_enabled=True)])
    await db_session.commit()
    return Clock(db_session, asn.id)


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"admin-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


HIJACK = (P, STRANGER, hm.KIND_PREFIX_HIJACK)


async def _hijacked(ripe: RipeStat, clock: Clock, *others: str) -> None:
    """A stranger announces ``P`` beside us, and the poll has opened its detection."""
    ripe.announces(OURS, P, *others)
    ripe.routed(P, OURS, STRANGER)
    for other in others:
        ripe.routed(other, OURS)
    await clock.later()
    assert await clock.open() == [HIJACK]


# ── #6993: a detection ends when an answer shows that it is over ──────


async def test_a_hijack_that_displaced_our_announcement_stays_open(
    ripe: RipeStat, clock: Clock, db_session: AsyncSession
) -> None:
    rule = AlertRule(
        name="hijack",
        rule_type=alerts_svc.RULE_TYPE_BGP_PREFIX_HIJACK,
        severity="warning",
        enabled=True,
        notify_syslog=False,
        notify_webhook=False,
        notify_smtp=False,
    )
    db_session.add(rule)
    await _hijacked(ripe, clock, OTHER)
    await alerts_svc.evaluate_all(db_session)

    # Ours drops out of the table and out of RIPEstat's list; the stranger stays.
    ripe.announces(OURS, OTHER)
    ripe.routed(P, STRANGER)
    await clock.later(6, times=3)
    assert await clock.open() == [HIJACK]
    await alerts_svc.evaluate_all(db_session)
    event = (await db_session.execute(select(AlertEvent))).scalars().one()
    assert event.resolved_at is None

    # Then the stranger is gone too, and answers for more than twelve hours
    # have shown it.
    assert (await clock.tracked())[P].last_seen_origins == [STRANGER]
    ripe.routed(P)
    await clock.later(6)
    assert await clock.open() == [HIJACK]
    assert (await clock.tracked())[P].last_seen_origins == []
    await clock.later(6, times=2)
    assert await clock.open() == []
    # Nobody names the prefix any more, and nothing is open on it: it goes.
    await clock.later(6)
    assert set(await clock.tracked()) == {OTHER}


async def test_the_only_prefix_of_an_as_is_looked_at_until_the_hijack_ends(
    ripe: RipeStat, clock: Clock
) -> None:
    await _hijacked(ripe, clock)
    ripe.announces(OURS)
    ripe.routed(P, STRANGER)
    await clock.later(6, times=3)
    assert await clock.open() == [HIJACK]
    ripe.routed(P)
    await clock.later(6, times=3)
    assert await clock.open() == []


async def test_an_answer_for_another_prefix_closes_nothing(ripe: RipeStat, clock: Clock) -> None:
    await _hijacked(ripe, clock, OTHER)
    looked = {p: r.last_checked_at for p, r in (await clock.tracked()).items()}
    ripe.silent = {P}
    await clock.later(6, times=3)
    assert await clock.open() == [HIJACK]
    # "Last checked" is the last look that was answered.
    now = {p: r.last_checked_at for p, r in (await clock.tracked()).items()}
    assert now[P] == looked[P]
    assert now[OTHER] > looked[OTHER]

    ripe.silent = set()
    ripe.routed(P, OURS)
    assert (await clock.later(6))["detections_resolved"] == 1
    assert await clock.open() == []


async def test_a_stranger_that_only_ris_live_still_sees_keeps_it_open(
    ripe: RipeStat, clock: Clock
) -> None:
    """RIPEstat's own table can be hours old, or too few of its peers have the route."""
    await _hijacked(ripe, clock)
    ripe.routed(P, OURS)
    index = await ris_live._load_tracked_index()
    seen = {"type": "UPDATE", "path": [PROVIDER, STRANGER], "announcements": [{"prefixes": [P]}]}
    for _ in range(3):
        await clock.pass_hours(6)
        # The same detection, not one more.
        message = json.dumps({"type": "ris_message", "data": seen})
        assert await ris_live._handle_message(message, index) == 0
        await clock.later()
        assert await clock.open() == [HIJACK]

    # RIS Live does not see it any more either.
    await clock.later(6, times=3)
    assert await clock.open() == []


@pytest.mark.parametrize("silent", ["prefix-overview", "related-prefixes"])
async def test_each_kind_waits_for_the_answer_that_names_it(
    ripe: RipeStat, clock: Clock, silent: str
) -> None:
    """The exact prefix and the ones inside it are two questions."""
    inside = ("192.0.2.64/26", STRANGER)
    ripe.inside(P, inside)
    await_exact = HIJACK
    await_inside = (*inside, hm.KIND_MORE_SPECIFIC)
    ripe.announces(OURS, P)
    ripe.routed(P, OURS, STRANGER)
    await clock.later()
    assert set(await clock.open()) == {await_exact, await_inside}

    ripe.routed(P, OURS)
    ripe.inside(P)
    ripe.silent = {silent}
    await clock.later(6, times=3)
    left = await_exact if silent == "prefix-overview" else await_inside
    assert await clock.open() == [left]
    ripe.silent = set()
    await clock.later(6)
    assert await clock.open() == []


async def test_check_bgp_now_without_an_answer_closes_nothing(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    await _hijacked(ripe, clock)
    looked = (await clock.tracked())[P].last_checked_at
    headers = await _admin(db_session)
    url = f"/api/v1/asns/{clock.asn_id}/refresh-bgp"
    await clock.pass_hours(13)
    ripe.silent = {"*"}
    r = await client.post(url, headers=headers)
    assert (r.status_code, r.json()["detections_resolved"]) == (200, 0)
    assert (r.json()["prefixes_evaluated"], r.json()["prefixes_unanswered"]) == (1, 1)
    db_session.expire_all()
    assert await clock.open() == [HIJACK]
    assert (await clock.tracked())[P].last_checked_at == looked

    # The same press with an answer: the stranger is gone, and it is over.
    ripe.silent = set()
    ripe.routed(P, OURS)
    r = await client.post(url, headers=headers)
    assert (r.status_code, r.json()["detections_resolved"]) == (200, 1)
    assert r.json()["prefixes_unanswered"] == 0
    db_session.expire_all()
    assert await clock.open() == []


@pytest.mark.parametrize(
    "body",
    [
        {"status": "error", "data": {}},
        {"status": "maintenance", "data": {"asns": [], "prefixes": []}},
        {"status": "ok", "data": {}},
        {"status": "ok", "data": None},
        {"status": "ok"},
    ],
)
async def test_a_200_without_the_list_is_no_answer(
    ripe: RipeStat, clock: Clock, body: dict[str, Any]
) -> None:
    await _hijacked(ripe, clock)
    for call in ("prefix-overview", "related-prefixes"):
        ripe.answers[call, P] = httpx.Response(200, json=body)
    await clock.later(6, times=3)
    assert await clock.open() == [HIJACK]
    # Nor is it kept for the six hours that an answer is.
    asked = ripe.asked.count(("prefix-overview", P))
    assert (await ripestat.fetch_prefix_overview(P))["available"] is False
    assert ripe.asked.count(("prefix-overview", P)) == asked + 1


async def test_the_providers_wider_prefix_is_not_the_stranger(ripe: RipeStat, clock: Clock) -> None:
    """Asked for a prefix that nobody announces, RIPEstat answers for the wider
    one around it and says so. That ends the hijack and is not a new one."""
    await _hijacked(ripe, clock)
    ripe.announces(OURS)
    ripe.routed(P, PROVIDER, by="192.0.0.0/16")
    await clock.later(6, times=3)
    assert await clock.open() == []
    assert await clock.detections(is_open=False) == [HIJACK]


async def test_a_detection_whose_prefix_an_older_version_deleted_ends_too(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    await _hijacked(ripe, clock)
    ripe.announces(OURS)
    ripe.routed(P, STRANGER)
    await db_session.execute(BGPTrackedPrefix.__table__.delete())  # what it did
    await db_session.commit()

    await clock.later(6)
    row = (await clock.tracked())[P]
    detection = (await db_session.execute(select(BGPHijackDetection))).scalars().one()
    assert detection.tracked_prefix_id == row.id
    assert await clock.open() == [HIJACK]
    # So "Allowlist" finds the prefix it is for.
    url = f"/api/v1/asns/bgp/hijacks/{detection.id}/allowlist-origin"
    assert (await client.post(url, headers=await _admin(db_session))).status_code == 200
    db_session.expire_all()
    assert (await clock.tracked())[P].allowed_origins == [STRANGER]

    ripe.routed(P)
    await clock.later(6, times=3)
    assert await clock.open() == []


async def test_stop_tracking_closes_what_nobody_looks_at_any_more(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    await _hijacked(ripe, clock, OTHER)
    ripe.announces(OURS, OTHER)
    ripe.routed(P, STRANGER)
    ripe.routed(OTHER, OURS, STRANGER)
    await clock.later(6)
    assert len(await clock.open()) == 2

    row = (await clock.tracked())[P]
    r = await client.delete(
        f"/api/v1/asns/bgp/tracked-prefixes/{row.id}", headers=await _admin(db_session)
    )
    assert r.status_code == 204
    db_session.expire_all()
    audit = select(AuditLog.new_value).where(AuditLog.resource_type == "bgp_tracked_prefix")
    assert (await db_session.execute(audit)).scalars().all() == [{"detections_resolved": 1}]
    others = [(OTHER, STRANGER, hm.KIND_PREFIX_HIJACK)]
    assert await clock.open() == others
    # And the next poll does not bring it back.
    await clock.later(6)
    assert set(await clock.tracked()) == {OTHER}
    assert await clock.open() == others


# ── #6993: "last checked: just now" means that somebody has asked now ─


async def test_a_check_asks_again_although_the_process_remembers(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    """All is well at the first press. Five minutes later a stranger announces
    the prefix, and five more minutes later somebody presses again."""
    check = await _button(clock, client)
    ripe.announces(OURS, P)
    ripe.routed(P, OURS)
    assert (await check())["detections_opened"] == 0
    asked = len(ripe.asked)
    # Two presses in a row are one question.
    await check()
    assert len(ripe.asked) == asked

    ripe.routed(P, OURS, STRANGER)
    await clock.pass_hours(1 / 6)
    assert (await check())["detections_opened"] == 1
    assert len(ripe.asked) == 2 * asked
    # RIPEstat falls silent: that is what the next press says.
    ripe.silent = {"*"}
    await clock.pass_hours(1 / 6)
    after = await check()
    assert (after["announced_list_answered"], after["prefixes_unanswered"]) == (False, 1)


async def test_the_footprint_page_keeps_its_six_hours(ripe: RipeStat, clock: Clock) -> None:
    """It shows what a prefix looked like lately. The monitor's question that
    got no answer does not take that away from it."""
    ripe.announces(OURS, P)
    ripe.routed(P, OURS)
    await clock.later()
    ripe.silent = {"*"}
    await clock.later(1)
    asked = len(ripe.asked)
    assert (await ripestat.fetch_prefix_overview(P))["available"] is True
    assert (await ripestat.fetch_announced_prefixes(OURS))["available"] is True
    assert len(ripe.asked) == asked
    await clock.pass_hours(6)
    assert (await ripestat.fetch_prefix_overview(P))["available"] is False


@pytest.mark.parametrize(("listed", "left"), [(999, 0), (1000, 1)])
async def test_a_list_that_ripestat_cuts_closes_nothing(
    ripe: RipeStat, clock: Clock, listed: int, left: int
) -> None:
    """It sends 1,000 more specific prefixes at most, and does not say so. One
    that is not among them may still be announced."""
    wide, taken = "10.0.0.0/8", "10.255.0.0/16"
    ripe.announces(OURS, wide)
    ripe.routed(wide, OURS)
    ripe.inside(wide, (taken, STRANGER))
    await clock.later()
    assert await clock.open() == [(taken, STRANGER, hm.KIND_MORE_SPECIFIC)]

    ripe.inside(wide, *((f"10.{n // 256}.{n % 256}.0/24", OURS) for n in range(listed)))
    looked = (await clock.tracked())[wide].last_checked_at
    await clock.later(6, times=3)
    assert len(await clock.open()) == left
    # RIPEstat did answer, so the prefix was looked at.
    assert (await clock.tracked())[wide].last_checked_at > looked


# ── #6993: a check takes minutes, and nobody waits for it ─────────────


async def _button(clock: Clock, client: AsyncClient) -> Callable[[], Awaitable[dict[str, Any]]]:
    """ "Check BGP now". It runs in the api, the hourly check in a worker."""
    headers = await _admin(clock.db)

    async def press() -> dict[str, Any]:
        r = await client.post(f"/api/v1/asns/{clock.asn_id}/refresh-bgp", headers=headers)
        assert r.status_code == 200, r.text
        return dict(r.json())

    return press


async def _somebody(route: Callable[..., Awaitable[Any]], row_id: uuid.UUID) -> None:
    """A person uses a route while a check runs, so over a second session."""
    async with task_session() as db:
        user = (await db.execute(select(User))).scalars().first()
        await route(row_id, db=db, user=user)


def _roa(asn_id: uuid.UUID, prefix: str) -> ASNRpkiRoa:
    return ASNRpkiRoa(
        asn_id=asn_id, prefix=prefix, max_length=25, trust_anchor="ripe", state="valid"
    )


BOTH_WAYS = pytest.mark.parametrize("by", ["hourly", "button"])


@BOTH_WAYS
async def test_no_row_is_held_while_ripestat_is_asked(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession, by: str
) -> None:
    """One question can take ten seconds, and a check asks hundreds. Whoever
    allows an origin or stops tracking a prefix meanwhile does not wait."""
    await _hijacked(ripe, clock, OTHER, PLAIN)
    check = poll_mod._run_poll if by == "hourly" else await _button(clock, client)
    # A second AS, and a ROA for each prefix, so there is something to write
    # for every one of them, and before the next list is asked for.
    db_session.add(ASN(number=64496, name="second", kind="public", registry="ripe"))
    db_session.add_all(_roa(clock.asn_id, prefix) for prefix in (P, OTHER, PLAIN))
    await clock.pass_hours(6)
    held: list[tuple[str, str, str]] = []

    async def write_everything(call: str, resource: str) -> None:
        async with task_session() as db:
            for model in (BGPTrackedPrefix, BGPHijackDetection):
                try:
                    await db.execute(select(model.id).with_for_update(nowait=True))
                except DBAPIError:
                    held.append((model.__tablename__, call, resource))
                await db.rollback()

    ripe.meanwhile = write_everything
    assert (await check())["prefixes_evaluated"] == 3
    assert held == []


async def test_the_button_and_the_hourly_check_at_once(
    ripe: RipeStat,
    clock: Clock,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both see the same stranger in the same moment. Neither waits for the
    other for longer than it writes, and there is one detection."""
    ripe.announces(OURS, P, OTHER, PLAIN)
    for prefix in (P, OTHER, PLAIN):
        ripe.routed(prefix, OURS)
    await clock.later()
    press = await _button(clock, client)
    ripe.routed(P, OURS, STRANGER)
    await clock.pass_hours(6)
    # Two processes: neither has the memory of the other.
    monkeypatch.setattr(ripestat, "cache_get", lambda *_args: None)
    both = asyncio.Barrier(2)

    async def meet(call: str, resource: str) -> None:
        if (call, resource) == ("related-prefixes", P):
            await both.wait()

    ripe.meanwhile = meet
    async with asyncio.timeout(30):
        polled, pressed = await asyncio.gather(poll_mod._run_poll(), press())
    assert (polled["prefixes_evaluated"], polled["errors"]) == (3, 0)
    assert (pressed["prefixes_evaluated"], pressed["prefixes_unanswered"]) == (3, 0)
    assert polled["detections_opened"] + pressed["detections_opened"] == 1
    assert await clock.open() == [HIJACK]


@BOTH_WAYS
@pytest.mark.parametrize("moment", ["before its turn", "it asks", "it writes"])
async def test_stop_tracking_during_a_check_is_the_last_word(
    ripe: RipeStat,
    clock: Clock,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    by: str,
    moment: str,
) -> None:
    """The check would find a stranger on the prefix. It opens nothing that
    nobody would look at again, and goes on with the others."""
    ripe.announces(OURS, OTHER)
    ripe.routed(OTHER, OURS)
    db_session.add(
        BGPTrackedPrefix(
            asn_id=clock.asn_id,
            prefix=P,
            expected_origin_asn=OURS,
            source="manual",
            enabled=True,
            # Due, and after the other one, which was never looked at.
            next_check_at=datetime.now(UTC) - timedelta(hours=1),
        )
    )
    await db_session.commit()
    check = poll_mod._run_poll if by == "hourly" else await _button(clock, client)
    if by == "hourly":
        await _admin(db_session)
    row = (await clock.tracked())[P]
    ripe.routed(P, OURS, STRANGER)
    stopped: list[asyncio.Task[None]] = []

    async def stop() -> None:
        stopped.append(asyncio.create_task(_somebody(asns_routes.delete_tracked_prefix, row.id)))
        # Done, or waiting for the check to finish with this row.
        await asyncio.wait(stopped, timeout=1)

    if moment != "it writes":
        about = P if moment == "it asks" else OTHER

        async def on_question(call: str, resource: str) -> None:
            if (call, resource) == ("prefix-overview", about):
                await stop()

        ripe.meanwhile = on_question
    else:
        real = hm.derive_rpki_status

        async def on_write(*args: Any) -> str:
            await stop()
            return await real(*args)

        monkeypatch.setattr(hm, "derive_rpki_status", on_write)

    result = await check()
    assert result.get("errors", 0) == 0
    await asyncio.gather(*stopped)
    assert len(stopped) == 1
    db_session.expire_all()
    assert await clock.open() == []
    tracked = await clock.tracked()
    assert set(tracked) == {OTHER}
    assert tracked[OTHER].last_checked_at is not None


async def test_an_origin_allowed_during_a_check_is_allowed(
    ripe: RipeStat, clock: Clock, db_session: AsyncSession
) -> None:
    await _hijacked(ripe, clock)
    await _admin(db_session)
    detection = (await db_session.execute(select(BGPHijackDetection))).scalars().one()
    ripe.inside(P, ("192.0.2.64/26", STRANGER))

    async def allow(call: str, resource: str) -> None:
        if call == "related-prefixes":
            await _somebody(asns_routes.allowlist_bgp_hijack_origin, detection.id)

    ripe.meanwhile = allow
    assert (await clock.later(6))["errors"] == 0
    assert (await clock.tracked())[P].allowed_origins == [STRANGER]
    assert await clock.open() == [HIJACK]


async def _allow_by_copilot(row_id: uuid.UUID, *, db: AsyncSession, user: User) -> None:
    args = copilot.AllowlistBgpOriginArgs(detection_id=row_id)
    await copilot._apply_allowlist_bgp_origin(db, user, args)


@pytest.mark.parametrize("allow", [asns_routes.allowlist_bgp_hijack_origin, _allow_by_copilot])
async def test_two_origins_allowed_at_once_are_both_allowed(
    ripe: RipeStat,
    clock: Clock,
    db_session: AsyncSession,
    allow: Callable[..., Awaitable[Any]],
) -> None:
    await _hijacked(ripe, clock)
    await _admin(db_session)
    detection = (await db_session.execute(select(BGPHijackDetection))).scalars().one()
    row_id = (await clock.tracked())[P].id
    async with task_session() as db:
        row = await db.get_one(BGPTrackedPrefix, row_id, with_for_update=True)
        second = asyncio.create_task(_somebody(allow, detection.id))
        await asyncio.wait([second], timeout=1)
        row.allowed_origins = [PROVIDER]
        await db.commit()
    await second
    db_session.expire_all()
    assert (await clock.tracked())[P].allowed_origins == [PROVIDER, STRANGER]


@BOTH_WAYS
async def test_a_check_that_fails_on_one_prefix_keeps_the_others(
    ripe: RipeStat,
    clock: Clock,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    by: str,
) -> None:
    """The database refuses something for the second of three prefixes."""
    prefixes = (P, OTHER, PLAIN)
    ripe.announces(OURS, *prefixes)
    for prefix in prefixes:
        ripe.routed(prefix, OURS, STRANGER)
    headers = await _admin(db_session)
    real, looks = hm.open_detections, []

    async def refuses(db: AsyncSession, tracked: BGPTrackedPrefix) -> Any:
        looks.append(str(tracked.prefix))
        if len(looks) == 2:
            await db.execute(text("SELECT 1/0"))
        return await real(db, tracked)

    monkeypatch.setattr(hm, "open_detections", refuses)
    start = datetime.now(UTC)
    if by == "hourly":
        result = await clock.later()
        assert (result["prefixes_evaluated"], result["errors"]) == (2, 1)
        kept = {looks[0], looks[2]}
    else:
        # The person sees an error, and the log has what was done before it.
        r = await client.post(f"/api/v1/asns/{clock.asn_id}/refresh-bgp", headers=headers)
        assert r.status_code >= 400
        kept = {looks[0]}
        log = select(AuditLog).where(AuditLog.action == "refresh_bgp")
        entry = (await db_session.execute(log)).scalars().one()
        assert (entry.result, entry.user_display_name) == ("error", "Admin")
        assert entry.new_value is not None
        assert entry.new_value["prefixes_added"] == 3
        assert entry.new_value["prefixes_evaluated"] == 1
        assert entry.new_value["detections_opened"] == 1
    db_session.expire_all()
    assert {p for p, _origin, _kind in await clock.open()} == kept
    rows = await clock.tracked()
    assert {p for p, r in rows.items() if r.last_checked_at} == kept
    if by == "hourly":
        # The one that failed waits for its next turn like the others.
        assert all(r.next_check_at and r.next_check_at > start for r in rows.values())


async def test_a_check_that_a_restart_cuts_off_is_in_the_log(
    ripe: RipeStat,
    clock: Clock,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A long check is cancelled when the API stops. What it wrote by then stays."""
    prefixes = (P, OTHER, PLAIN)
    ripe.announces(OURS, *prefixes)
    for prefix in prefixes:
        ripe.routed(prefix, OURS, STRANGER)
    headers = await _admin(db_session)
    real, looks, at_the_second = hm.open_detections, [], asyncio.Event()

    async def hangs(db: AsyncSession, tracked: BGPTrackedPrefix) -> Any:
        looks.append(str(tracked.prefix))
        if len(looks) == 2:
            at_the_second.set()
            await db.execute(text("SELECT pg_sleep(60)"))
        return await real(db, tracked)

    monkeypatch.setattr(hm, "open_detections", hangs)
    url = f"/api/v1/asns/{clock.asn_id}/refresh-bgp"
    request = asyncio.create_task(client.post(url, headers=headers))
    await asyncio.wait_for(at_the_second.wait(), 20)
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request
    # The request has this test's session, and it was in the middle of a query.
    await db_session.rollback()

    log = select(AuditLog).where(AuditLog.action == "refresh_bgp")
    entry = (await db_session.execute(log)).scalars().one()
    assert (entry.result, entry.user_display_name) == ("error", "Admin")
    assert entry.new_value is not None
    assert (entry.new_value["prefixes_added"], entry.new_value["detections_opened"]) == (3, 1)
    assert {p for p, _origin, _kind in await clock.open()} == {looks[0]}


async def test_an_as_that_fails_does_not_stop_the_others(
    ripe: RipeStat, clock: Clock, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    second = ASN(number=64496, name="second", kind="public", registry="ripe")
    db_session.add(second)
    ripe.announces(OURS, P)
    ripe.announces(64496, OTHER)
    ripe.routed(OTHER, 64496, STRANGER)
    real = poll_mod.refresh_tracked_prefixes_for_asn

    async def refuses(db: AsyncSession, asn: ASN, **kw: Any) -> Any:
        if asn.number == OURS:
            await db.execute(text("SELECT 1/0"))
        return await real(db, asn, **kw)

    monkeypatch.setattr(poll_mod, "refresh_tracked_prefixes_for_asn", refuses)
    result = await clock.later()
    assert (result["asns_refreshed"], result["prefixes_evaluated"]) == (1, 1)
    assert await clock.open() == [(OTHER, STRANGER, hm.KIND_PREFIX_HIJACK)]


# ── #6994: no answer changes nothing, and a person's word stays ───────


async def _allowed(ripe: RipeStat, clock: Clock, client: AsyncClient, db: AsyncSession) -> None:
    """The second origin is a scrubbing provider: somebody allows it for ``P``.
    ``OTHER`` and ``PLAIN`` are ours too, and only RIPEstat's list names them."""
    await _hijacked(ripe, clock, OTHER, PLAIN)
    detection = (await db.execute(select(BGPHijackDetection))).scalars().one()
    url = f"/api/v1/asns/bgp/hijacks/{detection.id}/allowlist-origin"
    assert (await client.post(url, headers=await _admin(db))).status_code == 200
    ripe.routed(P, OURS)
    await clock.later(6, times=3)
    assert await clock.open() == []


async def test_a_list_that_does_not_come_deletes_nothing(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    await _allowed(ripe, clock, client, db_session)
    # OTHER has a ROA as well, and a ROA for a third prefix arrives meanwhile.
    third = "198.51.100.0/24"
    for prefix in (OTHER, third):
        db_session.add(
            ASNRpkiRoa(
                asn_id=clock.asn_id,
                prefix=prefix,
                max_length=25,
                trust_anchor="ripe",
                state="valid",
            )
        )
    await db_session.commit()
    before = {
        OTHER: ("announced", []),
        P: ("announced", [STRANGER]),
        PLAIN: ("announced", []),
    }

    async def rows() -> dict[str, tuple[str, list[int]]]:
        return {p: (r.source, r.allowed_origins) for p, r in (await clock.tracked()).items()}

    assert await rows() == before
    ripe.silent = {"announced-prefixes"}
    await clock.later(6)
    # What a ROA names is known without RIPEstat, so the third one is tracked.
    assert await rows() == {**before, third: ("roa", [])}
    headers = await _admin(db_session)
    r = await client.post(f"/api/v1/asns/{clock.asn_id}/refresh-bgp", headers=headers)
    assert (r.status_code, r.json()["announced_list_answered"]) == (200, False)
    db_session.expire_all()
    assert await rows() == {**before, third: ("roa", [])}

    # The provider is back, and nobody calls it a hijacker; somebody else is caught.
    ripe.silent = set()
    ripe.routed(P, OURS, STRANGER, PROVIDER)
    await clock.later(6)
    assert await clock.open() == [(P, PROVIDER, hm.KIND_PREFIX_HIJACK)]
    assert await rows() == {**before, OTHER: ("both", []), third: ("roa", [])}


async def test_an_empty_list_is_an_answer(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    """The AS announces nothing any more. What nobody decided anything for goes;
    the prefix with an allowed origin stays, like one added by hand."""
    await _allowed(ripe, clock, client, db_session)
    ripe.announces(OURS)
    await clock.later(6)
    assert {p: r.allowed_origins for p, r in (await clock.tracked()).items()} == {P: [STRANGER]}
    ripe.routed(P, STRANGER)
    await clock.later(6)
    assert await clock.open() == []
    r = await client.post(
        f"/api/v1/asns/{clock.asn_id}/refresh-bgp", headers=await _admin(db_session)
    )
    assert r.json()["announced_list_answered"] is True


async def test_the_first_look_without_an_answer_says_so(
    ripe: RipeStat, clock: Clock, client: AsyncClient, db_session: AsyncSession
) -> None:
    ripe.silent = {"*"}
    ripe.announces(OURS, P)
    headers = await _admin(db_session)
    url = f"/api/v1/asns/{clock.asn_id}/refresh-bgp"
    first = (await client.post(url, headers=headers)).json()
    assert (first["prefixes_evaluated"], first["announced_list_answered"]) == (0, False)
    ripe.silent = set()
    second = (await client.post(url, headers=headers)).json()
    assert (second["prefixes_added"], second["announced_list_answered"]) == (1, True)
