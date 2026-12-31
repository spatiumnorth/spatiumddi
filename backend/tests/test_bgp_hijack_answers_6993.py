"""Only an answer of RIPEstat changes what the hijack monitor says (#6993, #6994).

RIPEstat is answered at the HTTP level, in the shape of the real one, so what
counts as an answer is tested with it. ``Clock.later`` lets hours pass for the
detections and runs the hourly poll, as in a real outage.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.alerts import AlertEvent, AlertRule
from app.models.asn import ASN, ASNRpkiRoa
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.bgp_monitor import BGPHijackDetection, BGPTrackedPrefix
from app.models.settings import PlatformSettings
from app.services import alerts as alerts_svc
from app.services.bgp import cache, ripestat
from app.services.bgp import hijack_monitor as hm
from app.tasks import bgp_hijack_poll as poll_mod

pytestmark = pytest.mark.asyncio

OURS, STRANGER, PROVIDER = 64500, 64511, 64510
P, OTHER = "192.0.2.0/25", "192.0.2.128/25"


class RipeStat:
    """stat.ripe.net: who announces what, and what it does not answer."""

    def __init__(self) -> None:
        self.answers: dict[tuple[str, str], Any] = {}
        self.silent: set[str] = set()
        self.asked: list[tuple[str, str]] = []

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

    def __call__(self, request: httpx.Request) -> httpx.Response:
        call = request.url.path.split("/")[2]
        resource = request.url.params["resource"]
        self.asked.append((call, resource))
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
        return real(transport=httpx.MockTransport(stat), **kwargs)

    monkeypatch.setattr(ripestat.httpx, "AsyncClient", _client)
    cache.clear()
    yield stat
    cache.clear()


class Clock:
    """One AS of ours, the monitor switched on, and its time."""

    def __init__(self, db: AsyncSession, asn_id: uuid.UUID) -> None:
        self.db, self.asn_id = db, asn_id

    async def pass_hours(self, hours: int) -> None:
        cache.clear()
        await self.db.execute(update(BGPTrackedPrefix).values(next_check_at=None))
        await self.db.execute(
            update(BGPHijackDetection)
            .where(BGPHijackDetection.resolved_at.is_(None))
            .values(last_seen_at=BGPHijackDetection.last_seen_at - timedelta(hours=hours))
        )
        await self.db.commit()

    async def later(self, hours: int = 0, times: int = 1) -> dict[str, Any]:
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

    # Then he is gone too, and answers for more than twelve hours have shown it.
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

    # The same press with an answer: he is gone, and it is over.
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


async def test_a_cached_answer_is_never_older_than_the_last_sighting() -> None:
    """An answer may come from the cache. One that closes a detection has to be
    newer than the last look that saw the announcement."""
    assert timedelta(seconds=cache.RIPESTAT_TTL_SECONDS) < hm.DEFAULT_DELIST_WINDOW


# ── #6994: no answer changes nothing, and a person's word stays ───────

PLAIN = "203.0.113.0/24"


async def _allowed(ripe: RipeStat, clock: Clock, client: AsyncClient, db: AsyncSession) -> None:
    """The second origin is a scrubbing provider: somebody allows him for ``P``.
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

    # He is back, and nobody calls him a hijacker; somebody else is caught.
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
