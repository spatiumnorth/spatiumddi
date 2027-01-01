"""#7033: a planned move of the Redis master loses nothing that Redis confirmed.

``SENTINEL FAILOVER`` promotes a copy and leaves the old master as it is. For
about ten seconds both took writes, and what the old one confirmed was gone
afterwards. ``WriteHold`` keeps the writes waiting until the old master follows
the new one. The rolling upgrade and the demote both use it.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
import redis

from app.core import redis_hold
from app.services.upgrades import redis_master

A, B, C = ("redis-a", 6379), ("redis-b", 6379), ("redis-c", 6379)
URL = "sentinel://:pw@redis-a:26379,redis-b:26379,redis-c:26379/0"


class Fake:
    """Redis a, b and c with their Sentinels, on a clock of their own. ``a`` is the
    master, and ``b`` is promoted ``promoted_after`` seconds after ``ask()``. Sentinel
    a was asked: it sends clients to ``b`` only ``leader_late`` seconds later."""

    def __init__(self) -> None:
        self.now = 0.0
        self.said: list[str] = []  # what the Redis were told
        self.master = {A}  # who takes itself for the master
        self.paused_until = 0.0
        self.promoted_after: float | None = 0.4
        self.leader_late = 1.0
        self.promoted: float | None = None
        self.asked: float | None = None
        self.behind_until = 0.0
        self.silent = 0  # the seconds since copy c said anything
        self.down_after = 5000  # as in the chart
        self.down: set[str] = set()  # these Sentinels do not answer
        self.stays: set[str] = set()  # these keep sending clients to a
        self.looks: dict[str, int] = {}
        self.refuses: set[str] = set()
        self.confirmed_and_lost: list[float] = []

    def ask(self) -> None:
        self.asked = self.now

    def pass_time(self, seconds: float) -> None:
        for _ in range(max(1, round(seconds / 0.05))):
            self.now += 0.05
            due = None if self.asked is None or self.promoted_after is None else self.asked
            if due is not None and self.promoted is None and self.now >= due + self.promoted_after:
                self.promoted = self.now
                self.master.add(B)
            if self.promoted is not None and A in self.master and self.now >= self.paused_until:
                self.confirmed_and_lost.append(round(self.now, 2))

    def client(self, host: str, port: int, password: str | None) -> Any:
        assert password == "pw"
        return FakeSentinel(self, host) if port == 26379 else FakeRedis(self, (host, port))


class FakeSentinel:
    def __init__(self, fake: Fake, host: str) -> None:
        self.fake, self.host = fake, host

    def sentinel_masters(self) -> dict[str, Any]:
        f = self.fake
        f.looks[self.host] = f.looks.get(self.host, 0) + 1
        if self.host in f.down:
            f.pass_time(2.0)
            raise redis.TimeoutError("Timeout connecting to server")
        late = f.leader_late if self.host == A[0] else 0.05
        new = f.promoted is not None and f.now >= f.promoted + late and self.host not in f.stays
        ip, port = B if new else A
        return {"mymaster": {"ip": ip, "port": port, "down-after-milliseconds": f.down_after}}


class FakeRedis:
    def __init__(self, fake: Fake, address: tuple[str, int]) -> None:
        self.fake, self.address, self.queued = fake, address, None

    def execute_command(self, *args: Any) -> Any:
        said = " ".join(map(str, args))
        if self.queued is not None:
            self.queued.append(said)
            return self
        return self.do(said)

    def do(self, said: str) -> Any:
        f = self.fake
        f.said.append(f"{self.address[0]}: {said}")
        if any(said.startswith(r) for r in f.refuses):
            raise redis.ResponseError(f"NOPERM {said}")
        if said.startswith("CLIENT PAUSE"):
            assert said.endswith(" WRITE"), "reads go on"
            f.paused_until = max(f.paused_until, f.now + int(said.split()[2]) / 1000)
        elif said == "CLIENT UNPAUSE":
            f.paused_until = 0.0
        elif said.startswith("REPLICAOF"):
            f.master.discard(self.address)
        return "OK"

    def role(self) -> list[Any]:
        return ["master" if self.address in self.fake.master else "slave", 0, []]

    def info(self, section: str) -> dict[str, Any]:
        assert section == "replication"
        offset = 90 if self.fake.now < self.fake.behind_until else 100
        copy = {"state": "online", "lag": 0}
        return {
            "role": "master",
            "slave_read_only": 1,
            "slave0": {"ip": B[0], "offset": 100, **copy},
            "slave1": {"ip": C[0], "offset": offset, **copy, "lag": self.fake.silent},
            "slave2": {"ip": "gone", "offset": 0, "state": "wait_bgsave"},
            "master_repl_offset": 100 if self.fake.now < 1 else 114,
        }

    def pipeline(self, transaction: bool) -> FakeRedis:
        assert transaction, "nobody comes between"
        tx = FakeRedis(self.fake, self.address)
        tx.queued = []
        return tx

    def __enter__(self) -> FakeRedis:
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def execute(self, raise_on_error: bool = True) -> list[Any]:
        assert not raise_on_error
        out: list[Any] = []
        for said in self.queued or []:
            try:
                out.append(self.do(said))
            except redis.ResponseError as exc:
                out.append(exc)
        return out


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Fake:
    f = Fake()
    monkeypatch.setattr(redis_hold, "_client", f.client)
    return f


def _hold(fake: Fake) -> redis_hold.WriteHold:
    return redis_hold.WriteHold(URL, "mymaster", sleep=fake.pass_time, clock=lambda: fake.now)


PAUSE = f"redis-a: CLIENT PAUSE {redis_hold.PAUSE_MS} WRITE"
UNPAUSE = "redis-a: CLIENT UNPAUSE"
TOLD = [
    "redis-a: REPLICAOF redis-b 6379",
    "redis-a: CONFIG REWRITE",
    "redis-a: CLIENT KILL TYPE normal",
    "redis-a: CLIENT KILL TYPE pubsub",
]


def _once(said: list[str]) -> list[str]:
    """Without the repeats of the pause, which is renewed at every look."""
    return [s for i, s in enumerate(said) if s != PAUSE or i == 0]


def test_the_old_master_confirms_nothing_from_the_request_until_it_is_a_copy(fake: Fake) -> None:
    hold = _hold(fake)
    assert hold.hold("redis-a") is True
    fake.ask()
    assert hold.finish(60) is True
    assert _once(fake.said) == [PAUSE, *TOLD, UNPAUSE]
    assert fake.master == {B}
    assert fake.confirmed_and_lost == []
    # Not before the Sentinel that was asked sends clients to the new one too: it
    # would send those that were disconnected back to the old one.
    assert 1.4 <= fake.now < 2.0


@pytest.mark.parametrize("promoted_after", [0.1, 3.0, 9.0])
def test_a_slow_failover_loses_no_more_than_until_the_next_look(
    fake: Fake, promoted_after: float
) -> None:
    fake.promoted_after = promoted_after
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    assert hold.finish(60) is True
    assert fake.master == {B}
    # The pause is over after four seconds, long before the promotion here. It
    # is taken again as soon as a Sentinel names the new master.
    assert len(fake.confirmed_and_lost) <= (6 if promoted_after > 4 else 0)


def test_nobody_waits_longer_than_the_pause_when_nothing_comes_of_it(fake: Fake) -> None:
    fake.promoted_after = None
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    assert hold.finish(10) is False
    assert fake.said == [PAUSE, UNPAUSE], "paused once, and never told to follow anybody"
    assert fake.master == {A}


def test_a_request_that_was_refused_lets_the_writes_go_on(fake: Fake) -> None:
    hold = _hold(fake)
    hold.hold("redis-a")
    hold.release()
    assert fake.said == [PAUSE, UNPAUSE]
    assert hold.finish(60) is False, "there is nothing to finish"
    assert fake.now < 0.1


def test_the_copies_have_everything_before_the_failover_is_asked_for(fake: Fake) -> None:
    fake.behind_until = 0.9
    _hold(fake).hold("redis-a")
    assert 0.9 <= fake.now < 1.1
    # What the master adds itself in the meantime (its ``PING``) does not count.


def test_a_copy_that_stays_behind_does_not_stop_the_move(fake: Fake) -> None:
    fake.behind_until = 60
    assert _hold(fake).hold("redis-a") is True
    assert fake.now < redis_hold.PAUSE_MS / 1000 - 1, "time for the failover is left"


def test_a_copy_that_is_gone_is_not_waited_for(fake: Fake) -> None:
    """Its node lost power: for a minute the master still lists it."""
    fake.behind_until, fake.silent = 60, 3
    assert _hold(fake).hold("redis-a") is True
    assert fake.now < 0.1


def test_a_new_master_that_does_not_say_so_is_not_followed(fake: Fake) -> None:
    """The old one would follow a pod that follows it: no master at all."""
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    fake.pass_time(2)
    fake.master = {A}
    assert hold.finish(60) is False
    assert set(fake.said) == {PAUSE}, "not told, and not let go: the pause ends by itself"
    assert fake.paused_until < 2 + 2 * redis_hold.SETTLE_S + redis_hold.PAUSE_MS / 1000 + 1


def test_a_master_that_most_sentinels_do_not_name_is_not_followed(fake: Fake) -> None:
    fake.stays = {"redis-a", "redis-c"}
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    assert hold.finish(20) is False
    assert not [s for s in fake.said if "REPLICAOF" in s]


def test_one_sentinel_that_never_comes_round_is_not_waited_for(fake: Fake) -> None:
    """Another copy that fetches everything keeps the failover open for long."""
    fake.leader_late = 45
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    assert hold.finish(60) is True
    assert fake.confirmed_and_lost == []
    assert fake.now < redis_hold.SETTLE_S + 1


def test_a_sentinel_that_is_gone_costs_its_timeout_once(fake: Fake) -> None:
    fake.down = {"redis-c"}
    hold = _hold(fake)
    hold.hold("redis-a")
    assert fake.said == [PAUSE] and fake.now >= 2, "it was found out before the pause"
    fake.ask()
    assert hold.finish(60) is True
    assert fake.looks["redis-c"] == 1
    assert fake.confirmed_and_lost == []


def test_the_upgrade_asks_a_sentinel_that_answers(
    fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asking the one that is gone first takes half of the pause."""
    asked: list[str] = []

    async def _command(host: str, _port: int, _password: str | None, *args: Any) -> str:
        assert args == ("SENTINEL", "FAILOVER", "mymaster")
        asked.append(host)
        return "OK"

    monkeypatch.setattr(redis_master, "_sentinel_command", _command)
    fake.down = {"redis-a"}
    hold = _hold(fake)
    hold.hold("redis-a")
    assert asyncio.run(redis_master._sentinel_failover(URL, "mymaster", hold.answering)) is None
    assert asked == ["redis-b"]


def test_nobody_is_told_when_the_sentinels_were_quicker(fake: Fake) -> None:
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    fake.pass_time(2)
    fake.master = {B}
    assert hold.finish(60) is True
    assert _once(fake.said) == [PAUSE, UNPAUSE]


def test_an_old_master_that_refuses_to_follow_is_not_let_go(fake: Fake) -> None:
    fake.refuses = {"REPLICAOF"}
    hold = _hold(fake)
    hold.hold("redis-a")
    fake.ask()
    assert hold.finish(3) is False
    assert UNPAUSE not in fake.said


def test_a_master_that_can_not_be_paused_is_moved_as_before(fake: Fake) -> None:
    fake.refuses = {"CLIENT PAUSE"}
    hold = _hold(fake)
    assert hold.hold("redis-a") is False
    assert hold.finish(60) is False
    assert fake.said == [PAUSE, UNPAUSE] and fake.now < 1


def test_a_master_that_has_moved_already_is_not_paused(fake: Fake) -> None:
    assert _hold(fake).hold("redis-z") is False
    assert fake.said == []


@pytest.mark.parametrize(("down_after", "pause"), [(5000, 4000), (30000, 4000), (2000, 1600)])
def test_the_pause_is_over_before_the_sentinels_miss_the_master(
    fake: Fake, down_after: int, pause: int
) -> None:
    """They ``PUBLISH`` on it, which waits as well, over the link they ``PING`` it with."""
    fake.down_after, fake.behind_until = down_after, 60
    _hold(fake).hold("redis-a")
    assert fake.said == [f"redis-a: CLIENT PAUSE {pause} WRITE"]
    assert fake.now <= pause / 2000 + 0.1, "half of it is left for the failover"


# ── where it is used ─────────────────────────────────────────────────────────


class Recorder:
    calls: list[str]
    answering = [("redis-c", 26379)]

    def __init__(self, url: str, name: str, **_kw: Any) -> None:
        assert (url, name) == (URL, "mymaster")

    def hold(self, host: str) -> bool:
        self.calls.append(f"hold {host}")
        return True

    def finish(self, timeout_s: float) -> bool:
        self.calls.append("finish")
        return True

    def release(self) -> None:
        self.calls.append("release")


@pytest.mark.parametrize("refused", [None, "redis-a: NOGOODSLAVE No suitable replica to promote"])
def test_the_upgrade_holds_the_writes_from_the_steering_to_the_end(
    monkeypatch: pytest.MonkeyPatch, refused: str | None
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(Recorder, "calls", calls, raising=False)
    monkeypatch.setattr(redis_master, "WriteHold", Recorder)

    async def _steer(*_a: Any) -> None:
        calls.append("steer")

    async def _failover(_url: str, _name: str, first: Any) -> str | None:
        assert first == Recorder.answering
        calls.append("failover")
        return refused

    async def _masters(*_a: Any) -> list[str]:
        return [B[0] if "finish" in calls else A[0]] * 3

    async def _nothing(*_a: Any) -> int:
        return 2

    monkeypatch.setattr(redis_master, "_steer_replicas", _steer)
    monkeypatch.setattr(redis_master, "_sentinel_failover", _failover)
    monkeypatch.setattr(redis_master, "_sentinel_masters", _masters)
    monkeypatch.setattr(redis_master, "_sentinel_healthy_replicas", _nothing)
    monkeypatch.setattr(redis_master, "_restore_leftover", _nothing)
    monkeypatch.setattr(redis_master, "redis_host_node", lambda host, _ns: f"node of {host}")
    out = asyncio.run(
        redis_master.move_master_off_node("node of redis-a", url=URL, remaining_nodes=["x", "y"])
    )
    if refused:
        assert calls == ["steer", "hold redis-a", "failover", "release"]
        assert out.warning is not None and "NOGOODSLAVE" in out.warning
    else:
        assert calls == ["steer", "hold redis-a", "failover", "finish"]
        assert out.warning is None and out.detail["moved"] is True
