"""#1860 — a demote moves the Redis master off the nodes it removes.

Two non-seed members of three leave in one demote. When the master was on
one of them, the seed's lone Sentinel could never move it (a failover needs
a majority of the three Sentinels it knew), and the api answered 502 for
good. ``redis_handoff.hand_off`` runs before the demote changes anything:
it keeps every Redis pod on a leaving node from being promoted, and moves
the master to a node that stays when it runs on one that leaves.

#6566 — Sentinel picks a replica by the priority in the last ``INFO`` it read,
so the fake below does too: a priority set a moment ago can be unknown to it.

#7033 — the old master takes itself for the master until it is told, and what
it confirms after the failover is lost. ``_hand_off`` checks that it does not.
"""

from __future__ import annotations

import pytest
import redis as redis_sync
from redis.sentinel import MasterNotFoundError

from app.core import redis_hold
from app.services.appliance import k8s, redis_handoff

SUFFIX = ".spatium-redis-headless.spatium.svc.cluster.local"
SENTINEL_URL = (
    "sentinel://:pw@" + ",".join(f"spatium-redis-{i}{SUFFIX}:26379" for i in range(3)) + "/0"
)
#: pod -> (node, ip)
PODS = {
    "spatium-redis-0": ("seed", "10.42.0.10"),
    "spatium-redis-1": ("m1", "10.42.1.10"),
    "spatium-redis-2": ("m2", "10.42.2.10"),
}


def _pod(name: str, node: str, ip: str, containers=("redis", "sentinel")) -> dict:
    return {
        "metadata": {"name": name},
        "spec": {"nodeName": node, "containers": [{"name": c} for c in containers]},
        "status": {"podIP": ip},
    }


class Clock:
    def __init__(self, passed=lambda _s: None) -> None:
        self.t = 0.0
        self.passed = passed

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s
        self.passed(s)


class Cluster:
    """Redis pods with a Sentinel each. ``failover()`` picks a replica the way
    ``sentinel.c`` does: by the priority in the last ``INFO``, which it reads
    again first when that one is more than a second old. Replicas it takes for
    equal go by ``order`` (there: the replication offset, then the run id)."""

    def __init__(self, master: str = "spatium-redis-0", pods: dict | None = None) -> None:
        self.pods = dict(pods or PODS)
        self.clock = Clock(self.passed)
        self.master: str | None = master  # as Sentinel names it
        self.old: set[str] = set()  # pods that were it, and were not told yet
        self.paused: dict[str, float] = {}  # pod -> until when its writes wait
        self.lost = 0.0  # seconds in which an old one confirmed writes
        self.priority = {ip: "100" for _node, ip in self.pods.values()}
        self.order = sorted(self.pods)
        self.known: dict[str, str] = dict(self.priority)
        self.info_at = -5.0  # when Sentinel read ``known``
        self.late_info = 0  # failovers whose ``INFO`` answers come too late
        self.down: set[str] = set()
        self.calls: list[tuple] = []
        self.asked: list[int] = []  # which Sentinel each failover was asked of
        self.failover_error = ""
        self.under_way = ""  # the pod a failover ends on that runs already
        self.busy_until = 0.0  # a failover runs till then and moves nothing
        self.come_to_nothing: set[int] = set()  # accepted failovers, by number
        self.accepted = 0
        self.takes = 0.0  # seconds from an accepted failover to its end
        self.landing: tuple[float, str] | None = None
        self.stall = False
        self.named = ""  # an address Sentinel names instead of a pod's

    def ip(self, pod: str) -> str:
        return self.pods[pod][1]

    def read_info(self) -> None:
        self.known, self.info_at = dict(self.priority), self.clock()

    def failover(self) -> None:
        if self.landing or self.clock() < self.busy_until:
            raise redis_sync.ResponseError("INPROG Failover already in progress")
        self.accepted += 1
        if self.stall or self.accepted in self.come_to_nothing:
            return
        if self.late_info:
            self.late_info -= 1
        elif self.clock() - self.info_at > 1.0:
            self.read_info()
        for pod in self.order:
            if pod != self.master and self.known.get(self.ip(pod), "0") != "0":
                self.landing = (self.clock() + self.takes, pod)
                self.look()
                return
        self.accepted -= 1
        raise redis_sync.ResponseError("NOGOODSLAVE No suitable replica to promote")

    def look(self) -> None:
        if self.landing and self.clock() >= self.landing[0]:
            self.land(self.landing[1])
            self.landing = None

    def land(self, pod: str) -> None:
        """``+switch-master``: Sentinel lists the new master's replicas afresh
        and knows nothing about them before the next ``INFO``."""
        self.old = (self.old | {str(self.master)}) - {pod}
        self.master = pod
        self.known, self.info_at = {}, self.clock()

    def passed(self, seconds: float) -> None:
        self.look()
        if any(self.clock() > self.paused.get(pod, 0.0) for pod in self.old):
            self.lost += seconds

    def client(self, host: str, port: int, _password: str | None):
        """What ``WriteHold`` talks to: it has the names, not the addresses."""
        pod = host.split(".")[0]
        if port == 26379:
            return FakeSentinelClient(self, sorted(self.pods).index(pod))
        return FakeRedis(self, self.ip(pod))


class FakeRedis:
    def __init__(self, cluster: Cluster, host: str) -> None:
        self.cluster, self.host = cluster, host

    def _up(self) -> None:
        if self.host in self.cluster.down:
            raise redis_sync.ConnectionError(f"Error connecting to {self.host}:6379")

    def config_get(self, key: str) -> dict:
        self._up()
        return {key: self.cluster.priority[self.host]}

    def config_set(self, key: str, value) -> bool:
        self._up()
        self.cluster.priority[self.host] = str(value)
        self.cluster.calls.append(("priority", self.host, str(value)))
        return True

    def role(self) -> list:
        self._up()
        c = self.cluster
        return ["master" if self.pod in {c.master, *c.old} else "slave", 0, []]

    @property
    def pod(self) -> str:
        return next(pod for pod in self.cluster.pods if self.cluster.ip(pod) == self.host)

    def info(self, _section: str) -> dict:
        return {"role": "master", "master_repl_offset": 0}

    def execute_command(self, *args) -> None:
        self._up()
        c = self.cluster
        if args[0] == "CLIENT PAUSE":
            if self.pod not in c.paused:
                c.calls.append(("pause", self.pod))
            c.paused[self.pod] = c.clock() + args[1] / 1000
        elif args[0] == "CLIENT UNPAUSE":
            del c.paused[self.pod]
        elif args[0] == "REPLICAOF":
            c.calls.append(("follow", self.pod, args[1].split(".")[0]))
            c.old.remove(self.pod)

    def pipeline(self, transaction: bool):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None

    def execute(self, raise_on_error: bool) -> list:
        return ["OK"]


class FakeSentinelClient:
    def __init__(self, cluster: Cluster, number: int) -> None:
        self.cluster, self.number = cluster, number

    def sentinel_masters(self) -> dict:
        self.cluster.look()
        address = {"ip": f"{self.cluster.master}{SUFFIX}", "port": 6379}
        return {"mymaster": {**address, "down-after-milliseconds": 5000}}

    def sentinel_failover(self, name: str) -> bool:
        self.cluster.calls.append(("failover", name))
        self.cluster.asked.append(self.number)
        if self.cluster.failover_error:
            raise redis_sync.ResponseError(self.cluster.failover_error)
        if self.cluster.under_way and self.number == 0:
            self.cluster.land(self.cluster.under_way)
            self.cluster.under_way = ""
            raise redis_sync.ResponseError("INPROG Failover already in progress")
        self.cluster.failover()
        return True


class FakeSentinel:
    def __init__(self, cluster: Cluster) -> None:
        self.cluster = cluster
        self.sentinels = [FakeSentinelClient(cluster, n) for n in range(3)]

    def discover_master(self, name: str):
        self.cluster.look()
        if self.cluster.named:
            return self.cluster.named, 6379
        if self.cluster.master is None:
            raise MasterNotFoundError(f"No master found for {name!r}")
        return f"{self.cluster.master}{SUFFIX}", 6379


def _install(monkeypatch, c: Cluster) -> Cluster:
    pods = [_pod(name, node, ip) for name, (node, ip) in c.pods.items()]
    pods.append(_pod("spatium-api-7d9f-x2", "m1", "10.42.1.20", containers=("api",)))
    pods.append(_pod("other-redis-0", "m1", "10.42.1.30", containers=("redis",)))
    monkeypatch.setattr(redis_handoff.settings, "redis_url", SENTINEL_URL)
    monkeypatch.setattr(redis_handoff.settings, "redis_sentinel_master", "mymaster")
    monkeypatch.setattr(k8s, "get_config", object)
    monkeypatch.setattr(k8s, "list_pods", lambda namespace=None: pods)
    monkeypatch.setattr(redis_handoff, "_sentinel", lambda: FakeSentinel(c))
    monkeypatch.setattr(redis_handoff, "_redis_at", lambda host: FakeRedis(c, host))
    monkeypatch.setattr(redis_hold, "_client", c.client)
    return c


@pytest.fixture
def cluster(monkeypatch) -> Cluster:
    return _install(monkeypatch, Cluster())


def _hand_off(leaving: set[str], cluster: Cluster | None = None):
    clock = cluster.clock if cluster else Clock()
    try:
        return redis_handoff.hand_off(leaving, sleep=clock.sleep, clock=clock)
    finally:
        if cluster:
            assert cluster.old == set(), "a second master is left behind"
            assert cluster.lost <= redis_hold.POLL_S, "what it confirmed is gone"
            assert cluster.paused == {}, "writes go on"


def test_the_redis_pods_are_the_statefulsets_with_a_sentinel() -> None:
    pods = redis_handoff.redis_pods(
        [
            _pod("spatium-redis-0", "seed", "10.42.0.10"),
            _pod("other-redis-0", "m1", "x", ("redis",)),
        ]
    )
    assert list(pods) == ["spatium-redis-0"]
    assert redis_handoff.pod_for(f"spatium-redis-0{SUFFIX}", pods) == "spatium-redis-0"
    assert redis_handoff.pod_for("10.42.0.10", pods) == "spatium-redis-0"
    assert redis_handoff.pod_for("10.9.9.9", pods) == ""


def test_nothing_is_done_when_redis_is_not_behind_sentinel(monkeypatch) -> None:
    monkeypatch.setattr(redis_handoff.settings, "redis_url", "redis://redis:6379/0")

    def _never(*_a, **_kw):
        raise AssertionError("listed pods for a plain Redis")

    monkeypatch.setattr(k8s, "list_pods", _never)
    assert _hand_off({"m1", "m2"}).outcome == "skipped"


def test_nothing_is_done_without_a_kubeapi(monkeypatch, cluster: Cluster) -> None:
    monkeypatch.setattr(k8s, "get_config", lambda: None)
    got = _hand_off({"m1", "m2"})
    assert got.outcome == "skipped"
    assert cluster.calls == []


def test_a_demote_of_nodes_without_redis_pods_keeps_everything(cluster: Cluster) -> None:
    got = _hand_off({"m9"})
    assert got.outcome == "kept"
    assert cluster.calls == []


def test_a_master_on_a_node_that_stays_is_kept_and_the_leavers_never_promoted(
    cluster: Cluster,
) -> None:
    got = _hand_off({"m1", "m2"})
    assert got.outcome == "kept", got
    assert got.master_before == got.master_after == "spatium-redis-0"
    assert got.deprioritised == ["spatium-redis-1", "spatium-redis-2"]
    assert ("failover", "mymaster") not in cluster.calls
    assert cluster.priority["10.42.1.10"] == cluster.priority["10.42.2.10"] == "0"
    assert cluster.priority["10.42.0.10"] == "100"


def test_a_master_on_a_leaving_node_moves_to_the_node_that_stays(cluster: Cluster) -> None:
    """The walk's case: the master on member-1 when both members leave."""
    cluster.master = "spatium-redis-1"
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved", got
    assert got.master_before == "spatium-redis-1" and got.master_after == "spatium-redis-0"
    assert "to spatium-redis-0 on seed" in got.detail
    # Both leavers are kept from promotion before the failover is asked:
    # otherwise Sentinel could hand the master to the other leaving member.
    # The old master's writes wait from before the failover until it follows.
    assert cluster.calls == [
        ("priority", "10.42.1.10", "0"),
        ("priority", "10.42.2.10", "0"),
        ("pause", "spatium-redis-1"),
        ("failover", "mymaster"),
        ("follow", "spatium-redis-1", "spatium-redis-0"),
    ]


def test_sentinel_knows_the_leaving_pods_before_it_picks_one(cluster: Cluster) -> None:
    """#6566: Sentinel read ``INFO`` just before the demote set the priorities,
    and it does not ask again within a second. Asked at once, it took the other
    leaving pod, and the demote was refused after 30 seconds."""
    cluster.master = "spatium-redis-1"
    cluster.order = ["spatium-redis-2", "spatium-redis-0", "spatium-redis-1"]
    cluster.info_at = 0.0
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved" and got.master_after == "spatium-redis-0", got
    assert cluster.asked == [0], "one failover, and it went to the node that stays"
    assert cluster.clock.t < 5


def test_four_of_five_nodes_leave(monkeypatch) -> None:
    """The same moment with three replicas that leave and one that stays."""
    pods = {f"spatium-redis-{n}": (f"m{n}" if n else "seed", f"10.42.{n}.10") for n in range(5)}
    cluster = _install(monkeypatch, Cluster("spatium-redis-3", pods))
    cluster.order = sorted(pods, reverse=True)
    cluster.info_at = 0.0
    got = _hand_off({"m1", "m2", "m3", "m4"}, cluster)
    assert got.outcome == "moved" and got.master_after == "spatium-redis-0", got
    assert cluster.asked == [0]


def test_a_master_that_landed_on_another_leaving_node_is_moved_again(cluster: Cluster) -> None:
    """The replica answered Sentinel's ``INFO`` too late, so the failover went
    to the other leaving pod all the same. It stays there until Sentinel is
    asked once more. The first time that is refused: Sentinel has just listed
    the new master's replicas and read nothing from them yet."""
    cluster.master = "spatium-redis-1"
    cluster.order = ["spatium-redis-2", "spatium-redis-0", "spatium-redis-1"]
    cluster.late_info = 1
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved", got
    assert got.master_before == "spatium-redis-1" and got.master_after == "spatium-redis-0"
    assert len(cluster.asked) > 2, "refused at least once, and asked again"
    assert cluster.clock.t < 10
    assert cluster.priority["10.42.1.10"] == cluster.priority["10.42.2.10"] == "0"


def test_a_failover_that_is_under_way_is_waited_for(cluster: Cluster) -> None:
    """``INPROG``: another Sentinel would start a second failover beside it. It
    picked its pod before the priorities were set, so where it ends counts."""
    cluster.master = "spatium-redis-1"
    cluster.under_way = "spatium-redis-2"
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved" and got.master_after == "spatium-redis-0", got
    assert set(cluster.asked) == {0}, "no other Sentinel was asked"


def test_a_failover_is_given_its_time(cluster: Cluster) -> None:
    """The slowest of 59 on a three-node appliance ended 8.9 s after it was
    asked for. A second request before that would start another beside it."""
    cluster.master = "spatium-redis-1"
    cluster.takes = 9.0
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved" and got.master_after == "spatium-redis-0", got
    assert cluster.asked == [0]


@pytest.mark.parametrize("busy_until", [6.0, 14.0])
def test_a_failover_under_way_that_moves_nothing_is_followed_by_another(
    cluster: Cluster, busy_until: float
) -> None:
    """The review of #6649: the request met a failover that ran already
    (``INPROG``), and that one ended without moving the master. Nobody asked
    again, and the demote was refused after 30 seconds."""
    cluster.master = "spatium-redis-1"
    cluster.busy_until = busy_until
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved" and got.master_after == "spatium-redis-0", got
    assert set(cluster.asked) == {0} and cluster.accepted == 1
    assert cluster.clock.t < 16


@pytest.mark.parametrize("late_info", [0, 1])
def test_a_failover_that_comes_to_nothing_is_asked_for_again(
    cluster: Cluster, late_info: int
) -> None:
    """The review of #6649, its second half: a request that Sentinel accepts
    and nothing comes of. With ``late_info`` it is the second one, after the
    master has landed on the other leaving node."""
    cluster.master = "spatium-redis-1"
    cluster.order = ["spatium-redis-2", "spatium-redis-0", "spatium-redis-1"]
    cluster.late_info = late_info
    cluster.come_to_nothing = {1 + late_info}
    got = _hand_off({"m1", "m2"}, cluster)
    assert got.outcome == "moved" and got.master_after == "spatium-redis-0", got
    assert cluster.accepted == 2 + late_info
    assert cluster.clock.t < 20
    assert cluster.priority["10.42.1.10"] == cluster.priority["10.42.2.10"] == "0"


def test_a_master_that_never_moves_is_asked_for_every_ten_seconds(cluster: Cluster) -> None:
    """Not at every look, and the 30 seconds stay the end of it."""
    cluster.master = "spatium-redis-1"
    cluster.stall = True
    with pytest.raises(redis_handoff.RedisHandoffError):
        _hand_off({"m1", "m2"}, cluster)
    assert cluster.asked == [0, 0, 0]


def test_a_failover_that_never_lands_refuses_and_puts_the_priorities_back(
    cluster: Cluster,
) -> None:
    cluster.master = "spatium-redis-2"
    cluster.stall = True
    with pytest.raises(redis_handoff.RedisHandoffError) as err:
        _hand_off({"m1", "m2"}, cluster)
    assert "did not move it to a node that stays within 30s" in str(err.value)
    assert "spatium-redis-2 on m2" in str(err.value)
    assert cluster.priority["10.42.1.10"] == cluster.priority["10.42.2.10"] == "100"
    # The answer comes within the time the message names (#6566): the wait
    # before the failover is part of it.
    assert 30 <= cluster.clock.t <= 30 + redis_handoff.POLL_S


def test_a_failover_sentinel_refuses_is_a_refusal(cluster: Cluster) -> None:
    cluster.master = "spatium-redis-1"
    cluster.failover_error = "NOGOODSLAVE No suitable replica to promote"
    with pytest.raises(redis_handoff.RedisHandoffError) as err:
        _hand_off({"m1", "m2"}, cluster)
    assert "NOGOODSLAVE" in str(err.value)
    assert cluster.priority["10.42.1.10"] == cluster.priority["10.42.2.10"] == "100"


def test_an_unreachable_leaving_replica_refuses_when_the_master_leaves(cluster: Cluster) -> None:
    cluster.master = "spatium-redis-1"
    cluster.down = {"10.42.2.10"}
    with pytest.raises(redis_handoff.RedisHandoffError) as err:
        _hand_off({"m1", "m2"})
    assert "could not be kept from being promoted" in str(err.value)
    assert "spatium-redis-2" in str(err.value)
    assert ("failover", "mymaster") not in cluster.calls
    assert cluster.priority["10.42.1.10"] == "100"


def test_an_unreachable_leaving_replica_does_not_refuse_when_the_master_stays(
    cluster: Cluster,
) -> None:
    cluster.down = {"10.42.2.10"}
    got = _hand_off({"m1", "m2"})
    assert got.outcome == "kept"
    assert got.deprioritised == ["spatium-redis-1"]


def test_a_master_that_is_no_redis_pod_is_a_refusal(cluster: Cluster) -> None:
    cluster.named = "10.9.9.9"
    with pytest.raises(redis_handoff.RedisHandoffError) as err:
        _hand_off({"m1", "m2"})
    assert "10.9.9.9" in str(err.value) and "none of the Redis pods" in str(err.value)
    assert cluster.calls == []


def test_no_master_at_all_is_a_refusal(cluster: Cluster) -> None:
    cluster.master = None
    with pytest.raises(redis_handoff.RedisHandoffError) as err:
        _hand_off({"m1", "m2"})
    assert "no Sentinel names a Redis master" in str(err.value)
