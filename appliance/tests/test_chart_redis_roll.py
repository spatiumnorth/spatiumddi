"""#6935: a restart of the Redis pods does not leave two masters.

A rolling restart waits for the Sentinel of each new pod.

The set has no readiness probe, so Kubernetes took the next pod as soon as the containers
of the last one ran, and all three were new in about 20 seconds. The Sentinel in a pod
starts some seconds after its Redis, and hears from the others only then. When the
Sentinels had made another copy the master in that time, no one was left that knew it:
two masters, or Sentinels that name different ones, and nothing that ends it.

``minReadySeconds`` holds the restart on each new pod until its Sentinel has heard, and the
others have found the new pod. It is in the set's own spec, not in the pods', so a change of
it alone restarts nothing, and the upgrade that brings it is held by it already.

The pod of the master waits until the Sentinels have promoted another one. They do that also
when it is back within the five seconds after which they take it for gone, because they find
its new address only later. It came back as the master, then, and was a second one for ten
seconds and more. These tests run the real init script under ``sh``, with a fake ``redis-cli``
on PATH playing the two other pods.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_chart_redis_roll.py -v
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

CHART = Path(__file__).resolve().parents[2] / "charts" / "spatiumddi"

# From sentinel.c of Redis 8.10.2. On three nodes the others found a new pod 3 to 19 seconds
# after its Redis ran.
HEARS_S = 2  # a Sentinel tells the others every two seconds which copy is the master
LOOKS_AGAIN_S = 15  # it tries a pod's last address for so long before it looks the name up

needs_helm = pytest.mark.skipif(
    shutil.which("helm") is None and not os.environ.get("CI"), reason="helm not installed"
)


def _redis_set(*args: str) -> dict:
    out = subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "redis.kind=sentinel",
         "-s", "templates/redis-sentinel.yaml", *args],
        capture_output=True, text=True, check=True,
    ).stdout
    (found,) = [d for d in yaml.safe_load_all(out) if d and d["kind"] == "StatefulSet"]
    return found["spec"]


@needs_helm
def test_no_cpu_quota_holds_the_sentinel():
    """One whose timer comes two seconds late chooses no master for the next 30, and a CPU limit
    of 200m held it for so long now and then (#7153)."""
    (sentinel,) = [c for c in _redis_set()["template"]["spec"]["containers"]
                   if c["name"] == "sentinel"]
    assert "cpu" in sentinel["resources"]["requests"]
    assert sentinel["resources"]["limits"] == {"memory": "128Mi"}


@needs_helm
def test_a_rolling_restart_waits_until_redis_is_whole_again():
    spec = _redis_set()
    (sentinel,) = [c for c in spec["template"]["spec"]["containers"] if c["name"] == "sentinel"]
    starts_after = int(re.search(r"\bsleep (\d+)", sentinel["command"][-1])[1])
    assert spec.get("minReadySeconds", 0) >= starts_after + LOOKS_AGAIN_S + HEARS_S


@needs_helm
@pytest.mark.parametrize(("value", "waits"), [("null", 30), ("0", 0), ("45", 45)])
def test_the_wait_can_be_set_and_an_older_charts_values_have_it_too(value, waits):
    """``helm upgrade --reuse-values`` keeps the values of the chart before: no such key."""
    spec = _redis_set("--set", f"redis.sentinel.minReadySeconds={value}")
    assert spec["minReadySeconds"] == waits


@needs_helm
def test_a_change_of_the_wait_restarts_nothing():
    a, b = _redis_set(), _redis_set("--set", "redis.sentinel.minReadySeconds=45")
    assert a["template"] == b["template"]


SET = "rel-redis"
# What the two other pods say. $FAKE/said has "<from which second> <pod> <the master its
# sentinel names> <epoch> <when it last heard from that one> <the copies it knows>" lines, of
# which the last one of a pod that has begun counts. A pod without a line does not answer.
# $FAKE/quorum is what each sentinel says when it is asked whether it reaches enough of them, and
# $FAKE/tilt has "<pod> <since which second>" for one that stood still, and does nothing for 30 s.
# The clock is a file that only the fake ``sleep`` moves on.
FAKES = {
    "redis-cli": r"""
now="$(cat "$FAKE/clock")"
said="$(awk -v now="$now" -v pod="${2%%.*}" '$1 <= now && $2 == pod' "$FAKE/said" | tail -n 1)"
[ -n "$said" ] || exit 1
echo "$said" | {
    read -r _ _ master epoch heard copies
    ago=$((now - heard)); [ "$ago" -ge 0 ] || ago=0
    case "$4 $6" in
        "26379 get-master-addr-by-name") printf '%s\n6379\n' "$master.rel-headless.ns.svc.cluster.local" ;;
        "26379 MASTER") printf '%s\n' name mymaster flags master num-slaves "$copies" \
            last-ok-ping-reply "${ago}400" config-epoch "$epoch" ;;
        "26379 CKQUORUM") cat "$FAKE/quorum" ;;
        "26379 sentinel") # INFO sentinel
            echo "${2%%.*}" >> "$FAKE/infos"
            since="$(awk -v now="$now" -v pod="${2%%.*}" '
                $1 == pod && now >= $2 && now < $2 + 30 { n = now - $2 + 1 }
                END { print n - 1 }' "$FAKE/tilt")"
            printf 'sentinel_masters:1\r\nsentinel_tilt:%s\r\n' "$((since >= 0))"
            [ -e "$FAKE/old" ] || printf 'sentinel_tilt_since_seconds:%s\r\n' "$since" ;;
        "6379 ") printf 'role:slave\r\nmaster_link_status:up\r\ndb1:keys=7,expires=0\r\n' ;;
        *) echo "$*" >> "$FAKE/asked" ;;
    esac
}
""",
    "sleep": 'echo $(($(cat "$FAKE/clock") + $1)) > "$FAKE/clock"\n',
    "date": 'cat "$FAKE/clock"\n',
}


@pytest.fixture
def restarted(tmp_path):
    """The init script of redis-2, which has its data and was the master until its restart."""
    tmpl, data, fake = (tmp_path / d for d in ("tmpl", "data", "bin"))
    for d in (tmpl, data / "appendonlydir", fake):
        d.mkdir(parents=True)
    for name, text in FAKES.items():
        (fake / name).write_text(f"#!/bin/sh\n{text}")
        (fake / name).chmod(0o755)
    (data / "appendonlydir/appendonly.aof.manifest").write_text(
        "file appendonly.aof.1.incr.aof seq 1 type i\n")
    (data / "appendonlydir/appendonly.aof.1.incr.aof").write_text("*1")
    (tmpl / "redis.conf.tmpl").write_text("appendonly yes\n")

    def run(*said: tuple, replicas: int = 3, down_after: int = 5000,
            failover_timeout: int = 20000, enough: bool = False,
            still: dict[int, int] | None = None) -> tuple[str, int]:
        """The master it goes by, and the seconds it waited. ``still``: a sentinel, and since
        when it does nothing."""
        (fake / "clock").write_text("1000")
        (fake / "tilt").write_text("".join(
            f"{SET}-{pod} {1000 + since}\n" for pod, since in (still or {}).items()))
        (fake / "infos").write_text("")
        (fake / "quorum").write_text(
            "OK 2 usable Sentinels. Quorum and failover authorization can be reached\n" if enough
            else "NOQUORUM 1 usable Sentinels. Not enough available Sentinels to reach the "
                 "majority and authorize a failover\n")
        (fake / "said").write_text("".join(
            f"{1000 + since} {SET}-{pod} {SET}-{master} {epoch} {1000 + heard} {copies}\n"
            for since, pod, master, epoch, heard, copies in said))
        (tmpl / "replicas").write_text(str(replicas))
        (tmpl / "sentinel.conf.tmpl").write_text(
            "sentinel monitor mymaster __MASTER_HOST__ 6379 2\n"
            f"sentinel down-after-milliseconds mymaster {down_after}\n"
            f"sentinel failover-timeout mymaster {failover_timeout}\n")
        env = {"PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "FAKE": str(fake),
               "HOSTNAME": f"{SET}-2", "REDIS_STS": SET, "REDIS_HEADLESS": "rel-headless",
               "REDIS_NAMESPACE": "ns", "REDIS_MASTER_SET": "mymaster",
               "TMPL_DIR": str(tmpl), "DATA_DIR": str(data)}
        out = subprocess.run(["sh", str(CHART / "files/redis-sentinel-render-config.sh")],
                             env=env, capture_output=True, text=True, timeout=60)
        assert out.returncode == 0 and not out.stderr, out.stderr
        assert not (fake / "asked").exists()  # nothing but questions
        run.log, run.infos = out.stdout, (fake / "infos").read_text().split()
        master = (data / "sentinel.conf").read_text().split()[3].split(".")[0]
        follows = "" if master == f"{SET}-2" else (
            f"replicaof {master}.rel-headless.ns.svc.cluster.local 6379\n")
        assert (data / "redis.conf").read_text() == "appendonly yes\n" + follows
        return master.removeprefix(f"{SET}-"), int((fake / "clock").read_text()) - 1000

    run.old_redis = lambda: (fake / "old").touch()
    return run


@pytest.mark.parametrize("promoted", [1, 6, 11])
def test_the_old_master_waits_for_the_new_one_and_follows_it(restarted, promoted):
    # The one that hears of it last still names the old master.
    assert restarted((0, 0, 2, 4, -3, 2), (0, 1, 2, 4, -3, 2),
                     (promoted, 0, 0, 5, promoted, 2)) == ("0", promoted)


def test_a_pod_that_is_not_the_master_does_not_wait(restarted):
    # In a set of five, three have not heard yet that the fourth one is the master now.
    assert restarted((0, 0, 2, 4, -3, 2), (0, 1, 2, 4, -3, 2), (0, 3, 2, 4, -3, 2),
                     (0, 4, 0, 5, 0, 2), replicas=5) == ("0", 0)


@pytest.mark.parametrize(("heard", "down_after", "waited"), [
    (-3, 5000, 12), (-14, 5000, 1), (-3, 10000, 17),  # down-after and 10 s since they lost it
    (99, 5000, 15),  # they reach something by its name: since this pod asks
])
def test_the_old_master_does_not_wait_for_ever(restarted, heard, down_after, waited):
    # No copy was fit, for instance: a failover that failed is tried again after 40 s.
    assert restarted((0, 0, 2, 4, heard, 2), (0, 1, 2, 4, heard, 2),
                     down_after=down_after) == ("2", waited)


@pytest.mark.parametrize(("lost", "failover_timeout", "waited"), [
    (24, 20000, 0),  # they can find it before they try again
    (25, 20000, 30), (40, 20000, 15), (54, 20000, 1),  # until that try is over
    (55, 20000, 0),
    (40, 60000, 0), (110, 60000, 25),  # an operator's own number
])
def test_the_old_master_waits_for_their_next_try_when_that_is_near(
        restarted, lost, failover_timeout, waited):
    """#6941: the vote was split when they lost it, and it comes back only now. They can need 20
    seconds to find it, and would replace it while it runs."""
    assert restarted((0, 0, 2, 4, -lost, 2), (0, 1, 2, 4, -lost, 2),
                     failover_timeout=failover_timeout) == ("2", waited)
    # Its log says so once, for whoever finds it in Init.
    assert restarted.log.count("waits up to 30 s: the sentinels are about to") == (waited > 0)


@pytest.mark.parametrize("promoted", [1, 13])
def test_the_old_master_follows_the_one_that_their_next_try_has_made(restarted, promoted):
    assert restarted((0, 0, 2, 4, -36, 2), (0, 1, 2, 4, -36, 2),
                     (promoted, 0, 0, 6, promoted, 2)) == ("0", promoted)


@pytest.mark.parametrize("promoted", [1, 6, 11])
def test_a_sentinel_that_gives_no_answer_may_be_about_to_promote_as_well(restarted, promoted):
    # #7153: the name of the other pod is not found for a moment, for instance.
    assert restarted((0, 0, 2, 4, -3, 2), (promoted, 0, 0, 5, promoted, 2),
                     enough=True) == ("0", promoted)
    # When it is back after a second, it is as if both had answered.
    assert restarted((0, 0, 2, 4, -3, 2), (1, 1, 2, 4, -3, 2), (promoted, 1, 0, 5, promoted, 2),
                     enough=True) == ("0", promoted)


@pytest.mark.parametrize(("said", "waited"), [
    ((-3, 2), 12), ((99, 2), 15), ((-40, 2), 15),  # as long as for both of them
    ((-15, 2), 0), ((-3, 0), 0),  # it is not about to: too long ago, or it knows no copy
])
def test_one_sentinel_does_not_hold_the_old_master_for_ever(restarted, said, waited):
    assert restarted((0, 0, 2, 4, *said), enough=True) == ("2", waited)


def test_nobody_waits_for_a_next_try_that_will_not_come(restarted):
    # They know no copy, or only one of them has lost it.
    assert restarted((0, 0, 2, 4, -36, 0), (0, 1, 2, 4, -36, 0)) == ("2", 0)
    assert restarted((0, 0, 2, 4, -36, 2)) == ("2", 0)


@pytest.mark.parametrize(("said", "replicas"), [
    ([(0, 0, 2, 4, -3, 2)], 3),  # one sentinel is no majority
    ([(0, 0, 2, 4, -3, 2)], 2),
    ([(0, 0, 2, 4, -3, 2), (0, 1, 2, 4, -3, 2)], 5),
    ([(0, 0, 2, 0, 0, 0), (0, 1, 2, 0, 0, 0)], 3),  # after a power cut they know no copy yet
    ([(0, 0, 2, 4, -3, 2), (0, 1, 2, 4, 0, 0)], 3),
    ([(0, 0, 2, 4, -15, 2), (0, 1, 2, 4, -15, 2)], 3),  # they would have by now
    ([(0, 0, 2, 4, -3, 2), (0, 1, 0, 3, 0, 2)], 3),  # one is behind, and names an older master
], ids=["one", "two-pods", "two-of-five", "new", "one-new", "long-ago", "behind"])
def test_the_old_master_is_the_master_at_once_when_they_will_not_promote(restarted, said, replicas):
    assert restarted(*said, replicas=replicas) == ("2", 0)


@pytest.mark.parametrize(("lost", "still", "promoted"), [
    (18, -25, 6), (18, -10, 21),  # what is left of the 30 s, and one more to choose
    (3, -5, 26),  # it is back early, and has waited until they should have chosen
])
def test_the_old_master_waits_when_a_sentinel_stood_still(restarted, lost, still, promoted):
    # #7153: one that stood still for more than two seconds does nothing for 30 s, and then they
    # choose. A master that had started six seconds before was a second one then, for 13 s.
    assert restarted((0, 0, 2, 4, -lost, 2), (0, 1, 2, 4, -lost, 2),
                     (promoted, 0, 0, 5, promoted, 2), still={1: still}) == ("0", promoted)
    assert restarted.log.count("a sentinel stood still") == 1


@pytest.mark.parametrize(("still", "waited"), [
    ({0: -29}, 6), ({0: -25}, 10), ({0: -10}, 25),  # until five seconds after the 30, no longer
    ({0: -10, 1: -20}, 25), ({0: -20, 1: -10}, 25),  # they need both
    ({0: -9}, 0), ({0: 0}, 0), ({0: -25, 1: -9}, 0),  # they find it before that is over
    ({0: -30}, 0),  # that is over, and they had their time
])
def test_a_sentinel_that_stood_still_does_not_hold_it_for_ever(restarted, still, waited):
    assert restarted((0, 0, 2, 4, -18, 2), (0, 1, 2, 4, -18, 2), still=still) == ("2", waited)


def test_one_that_stood_still_changes_nothing_when_they_can_choose_without_it(restarted):
    said = [(0, pod, 2, 4, -18, 2) for pod in (0, 1, 3, 4)]
    assert restarted(*said, replicas=5, still={0: -25}) == ("2", 0)
    assert restarted(*said, replicas=5, still={0: -25, 1: -12}) == ("2", 10)
    # They know no copy, or one of them gives no answer: as without it.
    assert restarted((0, 0, 2, 4, -18, 0), (0, 1, 2, 4, -18, 0), still={0: -25}) == ("2", 0)
    assert restarted((0, 0, 2, 4, -18, 2), enough=True, still={0: -25}) == ("2", 0)


def test_a_redis_that_does_not_say_since_when_changes_nothing(restarted):
    restarted.old_redis()
    assert restarted((0, 0, 2, 4, -18, 2), (0, 1, 2, 4, -18, 2), still={0: -25}) == ("2", 0)


def test_nobody_is_asked_whether_it_stood_still_without_need(restarted):
    # Another one is the master, before or after they chose it, or they are at it.
    restarted((0, 0, 0, 5, 0, 2), (0, 1, 0, 5, 0, 2), still={0: -25})
    assert restarted.infos == []
    restarted((0, 0, 2, 4, -3, 2), (0, 1, 2, 4, -3, 2), (6, 0, 0, 5, 6, 2), still={0: -25})
    assert restarted.infos == []
    # Once for both, however long it waits.
    restarted((0, 0, 2, 4, -18, 2), (0, 1, 2, 4, -18, 2), still={0: -10})
    assert restarted.infos == [f"{SET}-0", f"{SET}-1"]
