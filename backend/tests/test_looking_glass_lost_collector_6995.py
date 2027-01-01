"""A Looking Glass session whose collector is gone is not established (#6995).

A collector is the only one that sees a session. When it falls silent, or is
switched off, the state it sent last says nothing about now. The rule these
tests hold: that state is ``unknown``, not up and not down either, on every
page, in the Copilot and in the alert rule, until the collector reports again.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.alerts import AlertEvent, AlertRule
from app.models.auth import User
from app.models.bgp_looking_glass import BGPLGPeer, LookingGlassCollector
from app.services import alerts as alerts_svc
from app.services.ai.tools.bgp_lg import FindLgSessionsArgs, find_bgp_lg_sessions
from app.tasks.looking_glass import _collector_stale_sweep_async

pytestmark = pytest.mark.asyncio

KEY = "made-up-bootstrap-key"
SILENCE = timedelta(minutes=45)


class Glass:
    """Both sides of the Looking Glass: what collectors send, and what is read."""

    def __init__(self, client: AsyncClient, db: AsyncSession, user: User) -> None:
        self.client, self.db, self.user = client, db, user
        self.admin = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    async def ask(
        self, method: str, path: str, headers: dict[str, str] | None = None, **kw: Any
    ) -> Any:
        url = f"/api/v1/looking-glass{path}"
        resp = await self.client.request(method, url, headers=headers or self.admin, **kw)
        assert resp.status_code < 300, resp.text
        return resp.json()

    async def collector(self, name: str) -> dict[str, Any]:
        me = await self.ask(
            "POST",
            "/agents/register",
            {"X-LG-Agent-Key": KEY},
            json={"hostname": name, "fingerprint": f"fp-{name}", "version": "1.1.1"},
        )
        return {
            "id": me["collector_id"],
            "auth": {"Authorization": f"Bearer {me['agent_token']}"},
        }

    async def peer(self, collector: dict[str, Any], name: str, host: int, **kw: Any) -> str:
        body = {
            "name": name,
            "collector_id": collector["id"],
            "local_asn": 65000,
            "peer_asn": 65001,
            "peer_address": f"192.0.2.{host}",
        }
        return str((await self.ask("POST", "/peers", json=body | kw))["id"])

    async def beat(self, collector: dict[str, Any], states: dict[str, str]) -> None:
        """One heartbeat, with the state of the sessions the collector holds."""
        since = (datetime.now(UTC) - timedelta(hours=3)).isoformat()
        peers = [
            {
                "peer_id": peer,
                "session_state": state,
                "uptime_started_at": since if state == "established" else None,
            }
            for peer, state in states.items()
        ]
        await self.ask("POST", "/agents/heartbeat", collector["auth"], json={"peers": peers})

    async def lose(self, *collectors: dict[str, Any]) -> None:
        """The collectors' machines are switched off. Time goes by, and the
        sweep marks them."""
        ids = [uuid.UUID(c["id"]) for c in collectors]
        await self.db.execute(
            update(LookingGlassCollector)
            .where(LookingGlassCollector.id.in_(ids))
            .values(
                last_seen_at=LookingGlassCollector.last_seen_at - SILENCE,
                modified_at=LookingGlassCollector.modified_at - SILENCE,
            )
        )
        await self.db.execute(
            update(BGPLGPeer)
            .where(BGPLGPeer.collector_id.in_(ids))
            .values(created_at=BGPLGPeer.created_at - SILENCE)
        )
        await self.db.commit()
        assert await _collector_stale_sweep_async() == {"marked_unreachable": len(ids)}
        self.db.expire_all()

    async def switch(self, collector: dict[str, Any], on: bool) -> None:
        await self.ask("PATCH", f"/collectors/{collector['id']}", json={"enabled": on})

    async def counts(self) -> dict[str, int]:
        """The Dashboard's card."""
        got = await self.ask("GET", "/dashboard-summary")
        words = ("total", "established", "down", "unknown")
        return {word: got.get(f"peers_{word}", 0) for word in words}

    async def session(self, peer: str) -> dict[str, Any]:
        rows = await self.ask("GET", "/sessions")
        return next(row for row in rows if row["peer_id"] == peer)

    async def detail(self, peer: str) -> dict[str, Any]:
        return dict(await self.ask("GET", f"/peers/{peer}/detail"))

    async def states(self, peer: str, collector: dict[str, Any]) -> set[str]:
        """The state of one session, in the words of every route that gives it."""
        mine = f"?collector_id={collector['id']}"
        rows = [
            await self.session(peer),
            *await self.ask("GET", f"/sessions{mine}"),
            *await self.ask("GET", "/peers"),
            *await self.ask("GET", f"/peers{mine}"),
            await self.ask("GET", f"/peers/{peer}"),
            (await self.detail(peer))["peer"],
        ]
        found = [r["session_state"] for r in rows if peer in (r.get("peer_id"), r.get("id"))]
        assert len(found) == 6
        return set(found)

    async def alerts(self, looks: int = 2) -> dict[str, AlertEvent]:
        """The open alerts by subject. A session that is down raises at the second look."""
        for _ in range(looks):
            await alerts_svc.evaluate_all(self.db)
        rows = await self.db.scalars(select(AlertEvent).where(AlertEvent.resolved_at.is_(None)))
        return {row.subject_id: row for row in rows}


@pytest_asyncio.fixture
async def glass(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> AsyncGenerator[Glass, None]:
    monkeypatch.setenv("LG_AGENT_KEY", KEY)
    monkeypatch.setattr(alerts_svc, "_BGP_LG_SESSION_DOWN_GRACE", timedelta(0))
    user = User(
        username="glass",
        email="glass@example.test",
        display_name="Glass",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    rule = AlertRule(
        name="session down",
        rule_type=alerts_svc.RULE_TYPE_BGP_LG_SESSION_DOWN,
        severity="critical",
        enabled=True,
        notify_syslog=False,
        notify_webhook=False,
        notify_smtp=False,
    )
    db_session.add_all([user, rule])
    await db_session.commit()
    yield Glass(client, db_session, user)


def _collector_subject(collector: dict[str, Any]) -> str:
    return f"looking_glass_collector:{collector['id']}"


# ── the pages ────────────────────────────────────────────────────────────


async def test_the_dashboard_counts_a_session_nobody_sees_by_itself(glass: Glass) -> None:
    here, gone = await glass.collector("lg-here"), await glass.collector("lg-gone")
    mine = {await glass.peer(here, "a", 1): "established", await glass.peer(here, "b", 2): "active"}
    lost = {await glass.peer(gone, "c", 3): "established", await glass.peer(gone, "d", 4): "active"}
    await glass.beat(here, mine)
    await glass.beat(gone, lost)
    alive = {"total": 4, "established": 2, "down": 2, "unknown": 0}
    assert await glass.counts() == alive

    await glass.lose(gone)
    assert await glass.counts() == {"total": 4, "established": 1, "down": 1, "unknown": 2}

    await glass.beat(gone, lost)
    assert await glass.counts() == alive


async def test_a_state_its_collector_cannot_name_is_down(glass: Glass) -> None:
    """The agent sends "unknown" itself for a state it does not know. Somebody
    looks there, and the session is not established."""
    here = await glass.collector("lg-here")
    edge = await glass.peer(here, "edge", 1)
    await glass.beat(here, {edge: "unknown"})
    assert await glass.counts() == {"total": 1, "established": 0, "down": 1, "unknown": 0}
    assert list(await glass.alerts()) == [edge]


async def test_every_route_says_unknown_until_the_collector_reports_again(glass: Glass) -> None:
    gone = await glass.collector("lg-gone")
    edge = await glass.peer(gone, "edge", 1)
    await glass.beat(gone, {edge: "established"})
    assert await glass.states(edge, gone) == {"established"}

    await glass.lose(gone)
    assert await glass.states(edge, gone) == {"unknown"}
    row, detail = await glass.session(edge), await glass.detail(edge)
    assert row["last_reported_state"] == detail["peer"]["last_reported_state"] == "established"
    assert (row["collector_status"], row["collector_enabled"]) == ("unreachable", True)
    assert row["collector_last_seen_at"] == detail["collector"]["last_seen_at"]
    silent = datetime.now(UTC) - datetime.fromisoformat(row["collector_last_seen_at"])
    assert timedelta(0) <= silent - SILENCE < timedelta(minutes=5)

    # Saving the peer's form does not bring the old word back.
    saved = await glass.ask("PATCH", f"/peers/{edge}", json={"description": "edge"})
    assert (saved["session_state"], saved["last_reported_state"]) == ("unknown", "established")

    await glass.beat(gone, {edge: "active"})
    assert await glass.states(edge, gone) == {"active"}


async def test_a_collector_that_is_switched_off_sees_no_session(glass: Glass) -> None:
    """It holds no session any more, and its heartbeats go on."""
    off = await glass.collector("lg-off")
    edge = await glass.peer(off, "edge", 1)
    await glass.beat(off, {edge: "established"})

    await glass.switch(off, False)
    await glass.beat(off, {})
    assert await glass.states(edge, off) == {"unknown"}
    row = await glass.session(edge)
    assert (row["collector_status"], row["collector_enabled"]) == ("active", False)
    assert await glass.counts() == {"total": 1, "established": 0, "down": 0, "unknown": 1}


async def test_a_new_peer_was_never_reported(glass: Glass) -> None:
    """The state it starts with is nobody's word."""
    gone = await glass.collector("lg-gone")
    await glass.lose(gone)
    edge = await glass.peer(gone, "edge", 1)
    assert await glass.states(edge, gone) == {"unknown"}
    assert (await glass.session(edge))["last_reported_state"] is None

    await glass.beat(gone, {edge: "idle"})
    assert await glass.states(edge, gone) == {"idle"}
    assert (await glass.session(edge))["last_reported_state"] == "idle"


async def test_a_peer_moved_to_another_collector_was_not_seen_there_yet(glass: Glass) -> None:
    """What the first collector said is no word about the session of the second."""
    gone, here = await glass.collector("lg-gone"), await glass.collector("lg-here")
    edge = await glass.peer(gone, "edge", 1)
    await glass.beat(gone, {edge: "established"})
    await glass.beat(here, {})
    await glass.lose(gone)

    moved = await glass.ask("PATCH", f"/peers/{edge}", json={"collector_id": here["id"]})
    assert (moved["session_state"], moved["uptime_started_at"]) == ("unknown", None)
    assert await glass.states(edge, here) == {"unknown"}
    assert (await glass.counts())["established"] == 0
    await glass.beat(here, {edge: "established"})
    assert await glass.states(edge, here) == {"established"}

    # Back to the lost one, which has said nothing since.
    await glass.ask("PATCH", f"/peers/{edge}", json={"collector_id": gone["id"]})
    row = await glass.session(edge)
    assert (row["session_state"], row["last_reported_state"]) == ("unknown", None)


# ── the Copilot ──────────────────────────────────────────────────────────


async def test_the_copilot_finds_a_session_nobody_sees_as_unknown(glass: Glass) -> None:
    here, gone = await glass.collector("lg-here"), await glass.collector("lg-gone")
    off = await glass.collector("lg-off")
    for collector, name, host, state in (
        (here, "up", 1, "established"),
        (gone, "was-up", 2, "established"),
        (gone, "was-down", 3, "active"),
        (off, "off", 4, "established"),
    ):
        await glass.beat(collector, {await glass.peer(collector, name, host): state})
    await glass.lose(gone)
    await glass.switch(off, False)

    async def find(**args: Any) -> dict[str, dict[str, Any]]:
        got = await find_bgp_lg_sessions(glass.db, glass.user, FindLgSessionsArgs(**args))
        assert got["count"] == len(got["sessions"])
        return {row["name"]: row for row in got["sessions"]}

    rows = await find()
    assert {name: row["session_state"] for name, row in rows.items()} == {
        "up": "established",
        "was-up": "unknown",
        "was-down": "unknown",
        "off": "unknown",
    }
    assert rows["was-up"]["last_reported_state"] == "established"
    assert rows["was-up"]["collector_status"] == "unreachable"
    assert rows["was-up"]["collector_last_seen_at"] < rows["up"]["collector_last_seen_at"]
    assert [rows[name]["collector_enabled"] for name in ("was-up", "off")] == [True, False]

    assert list(await find(session_state="established")) == ["up"]
    assert list(await find(session_state="active")) == []
    assert list(await find(session_state="unknown")) == ["off", "was-down", "was-up"]


# ── the alert "BGP Looking Glass session down" ───────────────────────────


async def test_a_lost_collector_raises_one_alert_and_its_return_ends_it(glass: Glass) -> None:
    gone, here = await glass.collector("lg-gone"), await glass.collector("lg-here")
    up = {await glass.peer(gone, name, host): "established" for name, host in (("b", 2), ("a", 1))}
    spare = {await glass.peer(gone, "spare", 3, enabled=False): "established"}
    down = await glass.peer(gone, "down", 4)
    other = {await glass.peer(here, "other", 5): "established"}
    await glass.beat(gone, up | spare | {down: "active"})
    await glass.beat(here, other)
    assert list(await glass.alerts()) == [down]

    await glass.lose(gone)
    opened = await glass.alerts()
    assert set(opened) == {down, _collector_subject(gone)}
    event = opened[_collector_subject(gone)]
    # Same subject type as before: a target narrowed to it goes on receiving.
    assert (event.subject_type, event.severity) == ("bgp_lg_peer", "critical")
    assert "lg-gone" in event.subject_display
    assert "'lg-gone' (unreachable) has not reported since" in event.message
    assert event.message.endswith(
        "Last reported established: a (AS65001 @ 192.0.2.1), b (AS65001 @ 192.0.2.2)."
    )

    # The same alert at the next looks, and it ends when the collector is back.
    assert (await glass.alerts())[_collector_subject(gone)].id == event.id
    await glass.beat(gone, up | {down: "active"})
    assert list(await glass.alerts()) == [down]


async def test_a_lost_collector_whose_sessions_were_down_raises_nothing_new(glass: Glass) -> None:
    gone = await glass.collector("lg-gone")
    down = await glass.peer(gone, "down", 1)
    await glass.peer(gone, "spare", 2, enabled=False)
    await glass.beat(gone, {down: "active"})
    before = await glass.alerts()
    assert list(before) == [down]

    # Nobody saw the session come back either: its own alert stays.
    await glass.lose(gone)
    after = await glass.alerts()
    assert {key: event.id for key, event in after.items()} == {down: before[down].id}


async def test_a_collector_gets_time_to_report_again(
    glass: Glass, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After an outage of the control plane itself every collector is marked
    lost, until its next heartbeat. The time counts from the mark, not from
    the last heartbeat."""
    grace = timedelta(minutes=2)
    monkeypatch.setattr(alerts_svc, "_BGP_LG_SESSION_DOWN_GRACE", grace)
    gone = await glass.collector("lg-gone")
    await glass.beat(gone, {await glass.peer(gone, "edge", 1): "established"})
    await glass.lose(gone)
    assert await glass.alerts() == {}

    marked = LookingGlassCollector.modified_at
    await glass.db.execute(update(LookingGlassCollector).values(modified_at=marked - grace))
    await glass.db.commit()
    glass.db.expire_all()
    assert list(await glass.alerts()) == [_collector_subject(gone)]


@pytest.mark.parametrize("by_hand", [False, True])
async def test_an_edit_of_a_lost_collector_is_no_news(
    glass: Glass, monkeypatch: pytest.MonkeyPatch, by_hand: bool
) -> None:
    """Somebody notes in its description that a part is ordered. The alert is
    not over, and one that was resolved by hand is not raised again."""
    grace = timedelta(minutes=2)
    monkeypatch.setattr(alerts_svc, "_BGP_LG_SESSION_DOWN_GRACE", grace)

    async def time_goes_by() -> None:
        marked = LookingGlassCollector.modified_at
        await glass.db.execute(update(LookingGlassCollector).values(modified_at=marked - grace))
        await glass.db.commit()
        glass.db.expire_all()

    gone = await glass.collector("lg-gone")
    await glass.beat(gone, {await glass.peer(gone, "edge", 1): "established"})
    await glass.lose(gone)
    await time_goes_by()
    (event,) = (await glass.alerts()).values()
    if by_hand:
        url = f"/api/v1/alerts/events/{event.id}/resolve"
        assert (await glass.client.post(url, headers=glass.admin)).status_code == 200

    await glass.ask("PATCH", f"/collectors/{gone['id']}", json={"description": "part ordered"})
    for _ in range(2):
        standing = [e.id for e in (await glass.alerts()).values()]
        assert standing == ([] if by_hand else [event.id])
        await time_goes_by()


async def test_a_long_list_of_sessions_is_counted(glass: Glass) -> None:
    gone = await glass.collector("lg-gone")
    names = [f"edge-{n}" for n in range(8)]
    peers = [await glass.peer(gone, name, 10 + n) for n, name in enumerate(names)]
    await glass.beat(gone, dict.fromkeys(peers, "established"))
    await glass.lose(gone)
    (event,) = (await glass.alerts()).values()
    assert [name for name in names if f"{name} (" in event.message] == names[:5]
    assert "and 3 more" in event.message


async def test_a_collector_that_is_switched_off_raises_nothing(glass: Glass) -> None:
    off = await glass.collector("lg-off")
    up, down = await glass.peer(off, "up", 1), await glass.peer(off, "down", 2)
    await glass.beat(off, {up: "established", down: "active"})
    assert list(await glass.alerts()) == [down]

    await glass.switch(off, False)
    assert await glass.alerts() == {}
    await glass.lose(off)
    assert await glass.alerts() == {}

    # Switched on again, a session gets its time to come up once more.
    await glass.switch(off, True)
    await glass.beat(off, {up: "established", down: "active"})
    assert await glass.alerts(looks=1) == {}
    assert list(await glass.alerts(looks=1)) == [down]


async def test_the_dialog_of_a_session_shows_the_alert_of_its_collector(glass: Glass) -> None:
    lost = [await glass.collector("lg-one"), await glass.collector("lg-two")]
    peers = [await glass.peer(c, f"edge-{n}", n) for n, c in enumerate(lost, start=1)]
    for collector, peer in zip(lost, peers, strict=True):
        await glass.beat(collector, {peer: "established"})
    await glass.lose(*lost)
    assert set(await glass.alerts()) == {_collector_subject(c) for c in lost}

    for name, peer in zip(("lg-one", "lg-two"), peers, strict=True):
        (alert,) = (await glass.detail(peer))["active_alerts"]
        assert f"'{name}'" in alert["message"]
