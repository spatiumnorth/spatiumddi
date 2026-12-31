"""The Redis pods' init script takes each pod's role from Sentinel (#1442).

``charts/spatiumddi/files/redis-sentinel-render-config.sh`` is what the
``render-config`` init container of the Sentinel StatefulSet runs on every pod
start. It used to write a fixed topology: redis-0 the master, every other pod
``replicaof redis-0``, every sentinel monitoring redis-0. A master pod
re-created before Sentinel failed over then came back as a replica of redis-0
while redis-0 was still its replica, so no pod was master and Sentinel aborted
every failover ``no-good-slave`` for good.

These tests run the real script under ``sh``, with a fake ``redis-cli`` on PATH
playing the peer pods (sentinel and redis), and read what it wrote into the data
directory. The clock is a file that the fake ``sleep`` moves on.

Lives in ``appliance/tests`` because that is the hermetic pytest job that runs
on every PR (the Charts job renders the template but has no pytest).

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_redis_sentinel_render_config.py -v
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "charts" / "spatiumddi" / "files" / "redis-sentinel-render-config.sh"
TEMPLATE = ROOT / "charts" / "spatiumddi" / "templates" / "redis-sentinel.yaml"

STS = "spatium-control-spatiumddi-redis"
HEADLESS = "spatium-control-spatiumddi-redis-headless"


def fqdn(i: int) -> str:
    return f"{STS}-{i}.{HEADLESS}.spatium.svc.cluster.local"


# Plays every peer. $FAKE/answers/<host> holds "<master> <epoch> <from which second>
# [<first call that answers>]" lines, of which the last one that has begun counts; a host
# with no file does not resolve. $FAKE/redis/<host> is what its redis answers to INFO,
# between the two seconds in $FAKE/until/<host>, and without that file it does not answer.
# When its link to its master is down, it is so from the second in $FAKE/lost/<host>.
# $FAKE/failover/<host> is what its sentinel answers to SENTINEL FAILOVER: with "OK" all of
# them name the host in $FAKE/elects from then on. $FAKE/flags/<host> is what the sentinel
# says of the master, which last answered it in the second in $FAKE/heard/<host>, and it
# knows two copies. A sentinel wants the password in $FAKE/wants/<host>, and $FAKE/given/<host>
# is the one that it was given for its master. A redis or sentinel with a file
# $FAKE/doors/<host>.<port> lets in who sends one of the passwords in it, or everybody when it
# says "nopass", and $FAKE/uses/<host>.<setting> is what it was told to send itself. Every call
# is logged.
FAKE_REDIS_CLI = r"""#!/bin/sh
echo "$*" >> "$FAKE/calls"
# #2873: a sentinel with requirepass refuses a client that does not send it.
wants="$(cat "$FAKE/wants/$2" 2>/dev/null || printf '%s' "${FAKE_REQUIRE_AUTH:-}")"
if [ -n "$wants" ] && [ "${REDISCLI_AUTH:-}" != "$wants" ]; then
    echo "NOAUTH Authentication required." >&2
    exit 1
fi
door="$FAKE/doors/$2.$4"
if [ -e "$door" ]; then
    lets_in=no
    if grep -qx nopass "$door" || grep -qxF -e "${REDISCLI_AUTH:-}" "$door"; then lets_in=yes; fi
    if [ "$#" -eq 4 ]; then # the commands come on stdin
        while read -r line; do
            case "$lets_in $line" in
                *" AUTH "*)
                    pw="${line#AUTH }"
                    case "$pw" in
                        '"'*) pw="$(printf '%s' "$pw" | sed 's/^"//; s/"$//; s/\\\(.\)/\1/g')" ;;
                    esac
                    if grep -qx nopass "$door"; then
                        echo "ERR AUTH <password> called without any password configured"
                    elif grep -qxF -e "$pw" "$door"; then
                        lets_in=yes
                        echo OK
                    else
                        echo "WRONGPASS invalid username-password pair or user is disabled."
                    fi ;;
                "yes ACL SETUSER default nopass") echo nopass > "$door"; echo OK ;;
                "yes ACL SETUSER default >"*)
                    if [ "$(cat "$door")" = nopass ]; then : > "$door"; fi
                    printf '%s\n' "${line#*>}" >> "$door"
                    echo OK ;;
                *) echo "NOAUTH Authentication required." ;;
            esac
        done
        exit 0
    fi
    if [ "$lets_in" = no ]; then
        echo "NOAUTH Authentication required."
        exit 0
    fi
    if [ "$5" = -x ]; then
        cat > "$FAKE/uses/$2.$(shift 5; echo "$*" | tr ' ' -)"
        echo OK
        exit 0
    fi
    if [ "$5 $6" = "CONFIG REWRITE" ]; then # its file has what it uses now
        cat "$FAKE/uses/$2.CONFIG-SET-masterauth" > "$FAKE/uses/$2.CONFIG-REWRITE"
        echo OK
        exit 0
    fi
fi
n=$(( $(cat "$FAKE/count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$FAKE/count"
host="$2"; sub="$6"
if [ "$4 $5" = "6379 INFO" ]; then
    now="$(cat "$FAKE/clock")"
    if read -r after until 2>/dev/null < "$FAKE/until/$host" &&
        [ "$now" -ge "$after" ] && [ "$now" -lt "$until" ]; then
        lost=$(( now - $(cat "$FAKE/lost/$host") ))
        if [ "$lost" -lt 0 ]; then
            sed '/_down_since_/d; s/_link_status:down/_link_status:up/' "$FAKE/redis/$host"
        else
            sed "s/@LOST@/$lost/" "$FAKE/redis/$host"
        fi
        exit 0
    fi
    echo "Could not connect to Redis at $host:6379: Connection refused" >&2
    exit 1
fi
line="$(awk -v now="$(cat "$FAKE/clock")" '$3 <= now' "$FAKE/answers/$host" 2>/dev/null | tail -n 1)"
if [ -z "$line" ]; then
    echo "Could not connect to Redis at $host:26379: Name does not resolve" >&2
    exit 1
fi
read -r master epoch since from <<LINE
$line
LINE
if [ -n "${from:-}" ] && [ "$n" -lt "$from" ]; then
    echo "Could not connect to Redis at $host:26379: Try again" >&2
    exit 1
fi
# From which question to this sentinel it names another master, and with which epoch.
asked=$(( $(cat "$FAKE/asked-$host" 2>/dev/null || echo 0) + 1 ))
echo "$asked" > "$FAKE/asked-$host"
while read -r question name its; do
    if [ "$asked" -ge "$question" ]; then master="$name"; epoch="$its"; fi
done 2>/dev/null < "$FAKE/moves-$host"
case "$sub" in
    get-master-addr-by-name) printf '%s\n6379\n' "$master" ;;
    FAILOVER)
        cat "$FAKE/failover/$host"
        if grep -q OK "$FAKE/failover/$host"; then
            for f in "$FAKE"/answers/*; do echo "$(cat "$FAKE/elects") $((epoch + 1)) 0" > "$f"; done
        fi ;;
    MASTER) printf 'name\nmymaster\nip\n%s\nport\n6379\nflags\n%s\n' "$master" \
            "$(cat "$FAKE/flags/$host" 2>/dev/null || echo s_down,master)"
        ago=$(( $(cat "$FAKE/clock") - $(cat "$FAKE/heard/$host" 2>/dev/null || echo 940) ))
        [ "$ago" -ge 0 ] || ago=0
        printf 'last-ok-ping-reply\n%s\nconfig-epoch\n%s\nnum-slaves\n2\nquorum\n2\n' \
            "${ago}400" "$epoch" ;;
    "") echo PONG ;; # PING
    SENTINEL) # -x SENTINEL SET <master set> auth-pass
        cat > "$FAKE/given/$host"
        cat "$FAKE/answer-to-set" 2>/dev/null || echo OK ;;
esac
"""
# The test's data sets say how many keys they have.
FAKE_CHECK_RDB = """#!/bin/sh
[ -f "$1" ] || exit 1
echo "[offset 0] Checking RDB file $1"
echo "[info] $(cat "$1") keys read"
"""
# The time is a file, and only sleep moves it on.
FAKE_SLEEP = """#!/bin/sh
echo $(( $(cat "$FAKE/clock") + $1 )) > "$FAKE/clock"
"""
FAKE_DATE = """#!/bin/sh
cat "$FAKE/clock"
"""


@pytest.fixture
def pod(tmp_path):
    """Run the script as one pod of a three-pod set; returns a runner."""
    tmpl, data, fake, fakebin = (tmp_path / d for d in ("tmpl", "data", "fake", "bin"))
    kinds = ("answers", "redis", "until", "lost", "flags", "heard", "failover", "wants", "given",
             "doors", "uses")
    for d in (tmpl, data, fakebin, *(fake / kind for kind in kinds)):
        d.mkdir(parents=True)
    (fake / "clock").write_text("1000")
    (tmpl / "redis.conf.tmpl").write_text(
        "appendonly yes\nreplica-announce-ip __POD_FQDN__\nrequirepass __PASSWORD__\n")
    (tmpl / "sentinel.conf.tmpl").write_text(
        "sentinel resolve-hostnames yes\nsentinel announce-ip __POD_FQDN__\n"
        "sentinel monitor mymaster __MASTER_HOST__ 6379 2\n"
        "sentinel down-after-milliseconds mymaster 5000\n"
        "sentinel failover-timeout mymaster 20000\n"
        "sentinel auth-pass mymaster __PASSWORD__\n")
    (tmpl / "replicas").write_text("3")
    for name, text in {"redis-cli": FAKE_REDIS_CLI, "redis-check-rdb": FAKE_CHECK_RDB,
                       "sleep": FAKE_SLEEP, "date": FAKE_DATE}.items():
        (fakebin / name).write_text(text)
        (fakebin / name).chmod(0o755)

    def answer(peer: int, master: int | str, epoch: int = 3, from_call: int | None = None,
               after: int = 0):
        """The peer's sentinel names the master, from ``after`` seconds on."""
        host = fqdn(master) if isinstance(master, int) else master.replace(" ", "_")
        with open(fake / "answers" / fqdn(peer), "a") as f:
            f.write(f"{host} {epoch} {1000 + after} {from_call or ''}\n")

    def redis(peer: int, keys: int = 0, link: str = "down", loading: int = 0, text: str = "",
              after: int = 0, until: int = 8999, lost: int = -60, up: int | None = None):
        """The peer's redis runs, with as many keys and that link to its master ("none": it
        is one). When that is down, it is so from the second ``lost`` on, or it never was up
        since the peer started, ``up`` seconds before this pod."""
        (fake / "until" / fqdn(peer)).write_text(f"{1000 + after} {1000 + until}\n")
        (fake / "lost" / fqdn(peer)).write_text(str(1000 + (lost if up is None else -up)))
        keyspace = f"db1:keys={keys},expires=0,avg_ttl=0\r\n" if keys else ""
        (fake / "redis" / fqdn(peer)).write_text(text or
            f"# Server\r\nuptime_in_seconds:{86400 if up is None else '@LOST@'}\r\n"
            f"# Persistence\r\nloading:{loading}\r\n# Replication\r\n" + {
                "none": "role:master\r\n",
                "up": "role:slave\r\nmaster_link_status:up\r\n",
                "down": "role:slave\r\nmaster_link_status:down\r\n"
                        f"master_link_down_since_seconds:{'@LOST@' if up is None else -1}\r\n",
            }[link] + f"# Keyspace\r\n{keyspace}")

    def failover(peer: int, says: str = "OK", elects: int = 0, flags: str = "s_down,master",
                 heard: int = -60):
        """What the peer's sentinel says to SENTINEL FAILOVER, and whom it elects. The master
        last answered it in the second ``heard``."""
        (fake / "heard" / fqdn(peer)).write_text(str(1000 + heard))
        (fake / "failover" / fqdn(peer)).write_text(says + "\n")
        (fake / "elects").write_text(fqdn(elects))
        (fake / "flags" / fqdn(peer)).write_text(flags + "\n")

    def volume(keys: int = 0, written: str = "", dump: bool = False, base: bool = True,
               replaced: bool = False):
        """This pod's own volume after redis ran on it: a base file with as many keys, and
        what was written after it. ``replaced``: files with data that a rewrite has replaced
        are still there."""
        aof = data / "appendonlydir"
        aof.mkdir()
        files = [("2.base.rdb", "b", str(keys))] if base else []
        if replaced:
            files += [("1.base.rdb", "h", "7"), ("1.incr.aof", "h", "*1")]
        files += [("2.incr.aof", "i", written)]
        for name, _, text in files:
            (aof / f"appendonly.aof.{name}").write_text(text)
        (aof / "appendonly.aof.manifest").write_text("".join(
            f"file appendonly.aof.{name} seq {name[0]} type {kind}"
            + (" startoffset 0 endoffset 0" if kind == "i" else "") + "\n"
            for name, kind, _ in files))
        if dump:
            (data / "dump.rdb").write_text(str(keys))

    def run(ordinal: int, wait: str = "0", password: str = "", replicas: str = "3",
            require_auth: str = ""):
        (tmpl / "replicas").write_text(replicas)
        env = {
            "PATH": f"{fakebin}{os.pathsep}{os.environ['PATH']}",
            "HOSTNAME": f"{STS}-{ordinal}", "REDIS_STS": STS, "REDIS_HEADLESS": HEADLESS,
            "REDIS_NAMESPACE": "spatium", "REDIS_MASTER_SET": "mymaster",
            "REDIS_PASSWORD": password, "REDIS_DISCOVERY_SECONDS": wait,
            "TMPL_DIR": str(tmpl), "DATA_DIR": str(data), "FAKE": str(fake),
        }
        if require_auth:
            env["FAKE_REQUIRE_AUTH"] = require_auth
        r = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True,
                           timeout=60)
        assert r.returncode == 0, r.stderr
        assert not r.stderr, r.stderr
        calls = (fake / "calls").read_text().splitlines() if (fake / "calls").exists() else []
        assert not password or not any(password in c for c in calls), calls
        redis, sentinel = ((data / f).read_text() for f in ("redis.conf", "sentinel.conf"))
        # Whatever the pod waited for: these two are the templates with the names filled in,
        # and one line more in a replica. They were before #6861 and #6858 as well. Since
        # #6941 the failover-timeout has a second more per pod.
        master, me = monitored(sentinel), fqdn(ordinal)
        for text, name in ((redis, "redis"), (sentinel, "sentinel")):
            was = (tmpl / f"{name}.conf.tmpl").read_text()
            for mark, value in {"__POD_FQDN__": me, "__MASTER_HOST__": master,
                                "__PASSWORD__": password,
                                "timeout mymaster 20000": f"timeout mymaster 2{ordinal}000"}.items():
                was = was.replace(mark, value)
            follows = name == "redis" and master != me
            assert text == was + (f"replicaof {master} 6379\n" if follows else "")
        copies = data / "sentinel.copies"
        given = {i: f.read_text() for i in range(3) if (f := fake / "given" / fqdn(i)).exists()}
        doors = {f.name[len(STS) + 1] + f.suffix: f.read_text().split()
                 for f in (fake / "doors").iterdir()}
        uses: dict[int, dict[str, str]] = {}
        for f in (fake / "uses").iterdir():
            uses.setdefault(int(f.name[len(STS) + 1]), {})[f.suffix[1:]] = f.read_text()
        return {"redis": redis, "sentinel": sentinel, "log": r.stdout, "calls": calls,
                "copies": copies.read_text() if copies.exists() else None, "given": given,
                "doors": doors, "uses": uses,
                "took": int((fake / "clock").read_text()) - 1000}

    run.moves = lambda peer, *to: (fake / f"moves-{fqdn(peer)}").write_text(
        "".join(f"{question} {fqdn(master)} {epoch}\n" for question, master, epoch in to))
    run.answer, run.redis, run.failover, run.volume = answer, redis, failover, volume
    run.tmpl, run.bin, run.fake = tmpl, fakebin, fake
    run.wants = lambda peer, password: (fake / "wants" / fqdn(peer)).write_text(password)
    run.at = lambda second: (fake / "clock").write_text(str(1000 + second))
    run.had = lambda line: (data / "redis.conf").write_text(f"appendonly yes\nrequirepass {line}\n")
    run.door = lambda peer, *lets_in: [(fake / "doors" / f"{fqdn(peer)}.{port}").write_text(
        "".join(f"{password}\n" for password in lets_in)) for port in (6379, 26379)]
    return run


def replicaof(conf: str) -> str | None:
    lines = [ln for ln in conf.splitlines() if ln.startswith("replicaof ")]
    assert len(lines) <= 1, conf
    return lines[0].split()[1] if lines else None


def monitored(conf: str) -> str:
    return next(ln.split()[3] for ln in conf.splitlines() if ln.startswith("sentinel monitor"))


def test_the_master_pod_that_comes_back_before_a_failover_starts_as_master(pod):
    # #1442 itself: redis-1 held the master and its node rebooted before
    # Sentinel failed over. The peers still name redis-1, so it must come back
    # as master, not as a replica of redis-0 (which is ITS replica). It has its
    # data; on a new volume it has none, see below (#6861).
    pod.answer(0, master=1, epoch=4)
    pod.answer(2, master=1, epoch=4)
    pod.redis(0, keys=7)
    pod.redis(2, keys=7)
    pod.volume(keys=7)
    out = pod(1)
    assert replicaof(out["redis"]) is None
    assert monitored(out["sentinel"]) == fqdn(1)
    assert "starts as master (the sentinels name it)" in out["log"]


def known(out: dict) -> list[int] | None:
    """The copies that the pod leaves the names of for its sentinel."""
    if out["copies"] is None:
        return None
    lines = [ln.split() for ln in out["copies"].splitlines()]
    assert all(ln[:3] == ["sentinel", "known-replica", "mymaster"] and ln[4:] == ["6379"]
               for ln in lines), lines
    return sorted(next(i for i in range(9) if fqdn(i) == ln[3]) for ln in lines)


def failovers(out: dict) -> list[int]:
    """The peers whose sentinel was asked for a failover, in that order."""
    return [int(c.split()[1].split(".")[0].rsplit("-", 1)[1])
            for c in out["calls"] if "FAILOVER" in c]


@pytest.mark.parametrize("volume", [None, {}, {"dump": True}, {"replaced": True}, {"base": False}],
                         ids=["new", "never-synced", "dump", "replaced-files", "no-base-file"])
def test_an_empty_copy_does_not_become_the_master_of_copies_with_data(pod, volume):
    # #6861: the master's pod came back on a new volume before the failover, and the
    # peers still name it. As the master it would have the others copy its nothing.
    # It waits, so the sentinels choose one of them, and it follows that one. Redis
    # makes its files at the first start, so files with no key in them are no data.
    for peer in (0, 2):
        pod.answer(peer, master=1, epoch=4)
        pod.answer(peer, master=2, epoch=5, after=7)
        pod.redis(peer, keys=7)
    if volume is not None:
        pod.volume(**volume)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(2)
    assert out["took"] == 8 and not failovers(out)
    assert ("waits: it would be the master (the sentinels name it), but its volume is empty. "
            f"The others: {STS}-0 data, link down; {STS}-2 data, link down. When that lasts: "
            'docs/TROUBLESHOOTING.md, "Redis has no master"\n') in out["log"]


@pytest.mark.parametrize("volume", [{"keys": 1}, {"written": "*1"}], ids=["base", "written-since"])
def test_a_copy_with_data_is_the_master_again_at_once(pod, volume):
    for peer in (0, 2):
        pod.answer(peer, master=1)
        pod.redis(peer, keys=7)
    pod.volume(**volume)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) is None and out["took"] == 0


@pytest.mark.parametrize("keys,took", [(0, 40), (7, 11)], ids=["empty", "data"])
def test_the_two_waits_of_the_old_master_do_not_cut_each_other_short(pod, keys, took):
    # Its pod is back at once, and the sentinels find no copy fit for 40 seconds. With data it
    # is the master again after 15 s (#6935, test_chart_redis_roll.py). With an empty volume it
    # is not, for as long as the others have data.
    pod.volume(keys=keys)
    for peer in (0, 2):
        pod.answer(peer, master=1, epoch=4)
        pod.answer(peer, master=2, epoch=5, after=40)
        pod.redis(peer, keys=7, lost=-4)
        pod.failover(peer, "NOGOODSLAVE No suitable replica to promote", heard=-4)
    out = pod(1, wait="60")
    assert out["took"] == took and replicaof(out["redis"]) == (None if keys else fqdn(2))
    assert bool(failovers(out)) == (not keys)


def test_an_empty_copy_asks_for_a_failover_when_none_comes(pod):
    # Two of three pods went: one sentinel is no majority and never elects.
    pod.answer(0, master=1)
    pod.redis(0, keys=7)
    pod.failover(0, "OK", elects=0)
    out = pod(1, wait="60", password="s3cretPw9x", require_auth="s3cretPw9x")
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(0)
    assert failovers(out) == [0] and out["took"] == 12
    assert f"asked the sentinel of {STS}-0 for another master: OK" in out["log"]
    assert not any("s3cretPw9x" in c for c in out["calls"]), out["calls"]


@pytest.mark.parametrize("says,asked", [
    ("NOGOODSLAVE No suitable replica to promote", [0, 2]),
    ("INPROG Failover already in progress", [0]),
])
def test_the_next_sentinel_is_asked_only_when_one_refuses(pod, says, asked):
    for peer in (0, 2):
        pod.answer(peer, master=1, epoch=4)
        pod.answer(peer, master=2, epoch=5, after=15)
        pod.redis(peer, keys=7)
        pod.failover(peer, says)
    out = pod(1, wait="60")
    assert failovers(out) == asked
    assert replicaof(out["redis"]) == fqdn(2)


def test_no_failover_beside_one_that_another_sentinel_carries_out(pod):
    # redis-0 does not know of it yet, and would start one of its own.
    for peer in (0, 2):
        pod.answer(peer, master=1, epoch=4)
        pod.answer(peer, master=2, epoch=5, after=25)
        pod.redis(peer, keys=7)
        pod.failover(peer)
    pod.failover(2, flags="s_down,o_down,master,failover_in_progress")
    out = pod(1, wait="60")
    assert not failovers(out)
    assert replicaof(out["redis"]) == fqdn(2)


def test_no_failover_while_the_old_master_may_still_run(pod):
    # An old pod of the same name that is still ending: the others hang on to it, and
    # what they are sent there would be lost with a failover. The new pod waits.
    for peer in (0, 2):
        pod.answer(peer, master=1, epoch=4)
        pod.answer(peer, master=0, epoch=5, after=70)
        pod.redis(peer, keys=7, link="up")
        pod.failover(peer)
    out = pod(1, wait="60")
    assert not failovers(out) and out["took"] == 70
    assert replicaof(out["redis"]) == fqdn(0)
    assert f"{STS}-0 data, link up; {STS}-2 data, link up" in out["log"]


def test_no_failover_until_the_master_has_been_gone_for_ten_seconds(pod):
    # Its old pod ran on for 21 seconds: the sentinels have not had the time to choose yet.
    pod.answer(0, master=1)
    pod.redis(0, keys=7, lost=21)
    pod.failover(0, "OK", elects=0)
    out = pod(1, wait="60")
    assert failovers(out) == [0] and out["took"] == 32 + 2
    assert replicaof(out["redis"]) == fqdn(0)


def test_a_copy_that_had_no_master_yet_counts_from_its_own_start(pod):
    # It says -1 then: it started after the master went.
    pod.answer(0, master=1)
    pod.redis(0, keys=7, up=-5)
    pod.failover(0, "OK", elects=0)
    out = pod(1, wait="60")
    assert failovers(out) == [0] and out["took"] == 16 + 2


def test_no_failover_without_a_majority_of_the_set(pod):
    # Five pods, and only redis-0 is without a master: the others have chosen one, and
    # it has not heard of that yet.
    pod.answer(0, master=1, epoch=4)
    pod.answer(0, master=3, epoch=5, after=20)
    pod.redis(0, keys=7)
    pod.redis(3, keys=7, link="none")
    pod.failover(0)
    out = pod(1, wait="60", replicas="5")
    assert not failovers(out)
    assert replicaof(out["redis"]) == fqdn(3)


def test_a_sentinel_that_names_another_master_is_not_asked(pod):
    # The failover would be one from the master that it has just chosen.
    pod.answer(0, master=2, epoch=3)
    pod.answer(2, master=1, epoch=4)
    for peer in (0, 2):
        pod.redis(peer, keys=7)
        pod.failover(peer, "OK", elects=2)
    assert failovers(pod(1, wait="60")) == [2]


@pytest.mark.parametrize("heard,asked", [(8999, [2]), (3, [2, 0])], ids=["still", "until-lately"])
def test_a_sentinel_that_still_hears_from_the_master_is_not_asked(pod, heard, asked):
    # The others have lost it, and one sentinel reaches it: an old pod of the same name.
    # It is asked when it has had no answer for ten seconds either.
    for peer in (0, 2):
        pod.answer(peer, master=1, epoch=4)
        pod.answer(peer, master=2, epoch=5, after=25)
        pod.redis(peer, keys=7)
        pod.failover(peer, "NOGOODSLAVE No suitable replica to promote")
    pod.failover(0, "INPROG Failover already in progress", heard=heard)
    out = pod(1, wait="60")
    assert failovers(out)[:len(asked)] == asked and (0 in failovers(out)) == (0 in asked)
    assert replicaof(out["redis"]) == fqdn(2)


def test_an_empty_copy_never_takes_over_while_another_has_data(pod):
    # Nobody helps for 100 seconds. It still waits, and says so every 30.
    pod.answer(0, master=1, epoch=4)
    pod.answer(0, master=0, epoch=5, after=100)
    pod.redis(0, loading=1)
    pod.failover(0, "NOGOODSLAVE No suitable replica to promote")
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == fqdn(0) and out["took"] == 100
    assert out["log"].count(f"{STS}-0 data, link down; {STS}-2 ?, link ?") == 4


def test_a_copy_with_data_that_stops_answering_is_waited_for_from_then_on(pod):
    pod.answer(0, master=1)
    pod.redis(0, keys=7, until=50)
    pod.failover(0, "NOGOODSLAVE No suitable replica to promote")
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) is None and out["took"] == 48 + 60


@pytest.mark.parametrize("link", ["down", "none"])
def test_an_empty_copy_is_the_master_when_no_copy_has_data(pod, link):
    # "none": one that is a master itself, as nothing told it otherwise yet.
    for peer in (0, 2):
        pod.answer(peer, master=1)
        pod.redis(peer, link=link)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) is None and out["took"] == 0
    assert "starts as master (the sentinels name it; its volume is empty, and no other " in out["log"]


@pytest.mark.parametrize("other", [None, {}, {"text": "NOAUTH Authentication required.\n"}],
                         ids=["silent", "empty", "refuses"])
def test_a_copy_that_does_not_answer_is_waited_for(pod, other):
    # It may have data. After the time that a cold start waits, it starts all the same.
    pod.answer(0, master=1)
    if other is not None:
        pod.redis(0, **other)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) is None and out["took"] == 60
    assert not failovers(out)


def test_the_ordinal_rule_does_not_make_an_empty_copy_the_master_either(pod):
    # No sentinel answers, but a redis with data does: its sentinel is on its way up.
    pod.redis(2, keys=7)
    pod.answer(2, master=2, after=90)
    out = pod(0, wait="60")
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(2)


@pytest.mark.parametrize("keys", [7, 0], ids=["data", "empty"])
@pytest.mark.parametrize("me,master", [(0, 2), (1, 2), (2, 1), (2, 0), (2, 2), (0, 0)])
def test_nothing_is_new_while_the_master_answers(pod, me, master, keys):
    # An ordinary restart: as in the release before #6861 and #6858, byte for byte (the runner
    # compares the two files), at once, and with nothing more. A sentinel that has the names
    # of the copies from its start fails a master over that is only being restarted. (The
    # master's own pod waits when they are about to promote another one: #6935,
    # test_chart_redis_roll.py. Here they lost it a minute ago, and have not.)
    for peer in {0, 1, 2} - {me}:
        pod.answer(peer, master=master)
        pod.redis(peer, keys=7, link="none" if peer == master else "up")
    if me == master:
        pod.volume(keys=7)
    elif keys:
        pod.volume(keys=keys)
    out = pod(me, wait="60")
    assert monitored(out["sentinel"]) == fqdn(master)
    assert out["copies"] is None and out["took"] == 0 and not failovers(out)
    role = "master" if me == master else f"a replica of {fqdn(master)}"
    assert out["log"] == f"render-config: {STS}-{me} starts as {role} (the sentinels name it)\n"


@pytest.mark.parametrize("volume", [{}, {"keys": 7}], ids=["empty", "data"])
def test_a_pod_asks_for_another_master_when_the_named_one_is_away(pod, volume):
    # The course of #6858. The sentinel that saw the master go knows which copy is the
    # best. This pod's own would leave that one out, for its link has been down too long,
    # and choose this pod.
    pod.answer(0, master=2)
    pod.redis(0, keys=7)
    pod.failover(0, "OK", elects=0)
    pod.volume(**volume)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(0)
    assert failovers(out) == [0] and out["took"] == 12
    assert known(out) is None
    assert (f"waits: {STS}-2 is to be the master (the sentinels name it), but does not answer. "
            f"The others: {STS}-0 data, link down; {STS}-2 ?, link ?. When") in out["log"]


@pytest.mark.parametrize("keys,own", [(7, 7), (7, 0), (0, 0)],
                         ids=["data", "new-volume", "nothing-anywhere"])
def test_a_rolling_restart_asks_for_no_failover(pod, keys, own):
    # redis-2 is the master and restarts first, then redis-1 and redis-0. It runs again at
    # once, but the others still try its last address: it looks away, and their links stay
    # down for that long. They wait for it.
    pod.volume(keys=own)
    pod.redis(2, keys=keys, link="none", after=34)
    for me, other in ((1, 0), (0, 1)):
        pod.at(0)
        pod.answer(other, master=2)
        pod.redis(other, keys=keys, lost=-4)
        pod.failover(other, "OK", elects=other, heard=-4)
        out = pod(me, wait="60")
        assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(2)
        assert out["took"] == 34 and not failovers(out)


@pytest.mark.parametrize("keys", [7, 0], ids=["behind", "empty"])
@pytest.mark.parametrize("down_after,lost,first", [
    (5000, -3, 38), (5000, -20, 20), (5000, -38, 10), (10000, -20, 30), (30000, -60, 30),
])
def test_a_pod_waits_and_asks_when_the_master_can_not_be_restarting_any_more(
        pod, keys, down_after, lost, first):
    # The master is gone for good. This pod's sentinel would start too late to choose well,
    # sooner or later, so the pod does not start: 30 s for a restart, and twice down-after.
    conf = pod.tmpl / "sentinel.conf.tmpl"
    conf.write_text(conf.read_text().replace(" 5000", f" {down_after}"))
    pod.answer(0, master=2)
    pod.redis(0, keys=9, lost=lost)
    pod.failover(0, "OK", elects=0, heard=lost)
    pod.volume(keys=keys)
    out = pod(1, wait="60")
    assert failovers(out) == [0] and out["took"] == first + 2
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(0)


def test_no_failover_while_the_sentinel_that_is_asked_reaches_the_master(pod):
    # The master runs, and this pod and redis-0 do not get to it. It starts as before then.
    pod.answer(0, master=2)
    pod.redis(0, keys=7)
    pod.failover(0, "OK", elects=0, heard=8999)
    pod.volume(keys=7)
    out = pod(1, wait="60")
    assert not failovers(out) and out["took"] == 60
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(2)


def test_a_copy_with_data_starts_without_a_master_after_a_minute(pod):
    pod.answer(0, master=2)
    pod.redis(0, keys=7)
    pod.failover(0, "NOGOODSLAVE No suitable replica to promote")
    pod.volume(keys=7)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == fqdn(2) and out["took"] == 60
    assert known(out) == [0, 1]


def test_an_empty_copy_does_not_start_without_a_master_while_another_has_data(pod):
    # Its sentinel could choose it, and the others would copy its nothing.
    pod.answer(0, master=2, epoch=4)
    pod.answer(0, master=0, epoch=5, after=150)
    pod.redis(0, keys=7)
    pod.failover(0, "NOGOODSLAVE No suitable replica to promote")
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == fqdn(0) and out["took"] == 150


@pytest.mark.parametrize("other,knows", [
    (None, [0, 1]), ({"keys": 7, "link": "up"}, [0, 1]), ({}, [1]),
], ids=["silent", "still-linked", "empty"])
def test_a_copy_with_data_waits_a_minute_for_the_master_and_no_longer(pod, other, knows):
    # Nobody to ask, or the master is away for this pod only. A copy that says that it is
    # empty is none to choose: the master may come back with its data.
    pod.answer(0, master=2)
    if other is not None:
        pod.redis(0, **other)
    pod.volume(keys=7)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == fqdn(2) and out["took"] == 60
    assert known(out) == knows and not failovers(out)
    assert "(the sentinels name it; it does not answer)" in out["log"]


@pytest.mark.parametrize("other,knows", [(None, [0]), ({}, [])], ids=["silent", "empty"])
def test_an_empty_copy_leaves_the_choice_to_one_that_may_have_data(pod, other, knows):
    # The master may still come back with its data, and so may a copy that is silent. It
    # gives them two minutes, and is not one that its own sentinel can choose.
    pod.answer(0, master=2)
    if other is not None:
        pod.redis(0, **other)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == fqdn(2) and out["took"] == 120
    assert known(out) == knows


def test_a_cold_start_without_redis_0_gets_a_master_with_data(pod):
    # Its node does not come back. redis-2 has data and starts after the minute, and
    # redis-1 has none: it gives the other one the time to, and asks its sentinel.
    pod.redis(2, keys=7, after=62, up=-62)
    pod.answer(2, master=0, after=66)
    pod.failover(2, "OK", elects=2)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == fqdn(2) and failovers(out) == [2]


@pytest.mark.parametrize("me", [0, 1, 2])
def test_a_power_cut_is_as_it_was(pod, me):
    # All three start at once and have data, so nobody answers. After the minute redis-0 is
    # the master, no copy looks at another one first, and the two files are as they were. The
    # names are for a sentinel that still has no master 40 seconds later.
    pod.volume(keys=7)
    out = pod(me, wait="60")
    assert monitored(out["sentinel"]) == fqdn(0) and out["took"] == 60
    assert known(out) == (None if me == 0 else [1, 2])
    assert all(" -p 26379 SENTINEL get-master-addr-by-name " in c for c in out["calls"])
    role = "master" if me == 0 else f"a replica of {fqdn(0)}"
    assert out["log"] == (f"render-config: {STS}-{me} starts as {role} "
                          "(no sentinel answered within 60s, so the ordinal rule)\n")


def test_the_names_of_the_last_start_do_not_stay(pod):
    pod.volume(keys=7)
    assert known(pod(1, wait="60")) == [1, 2]
    for peer in (0, 2):
        pod.answer(peer, master=2)
        pod.redis(peer, keys=7, link="none" if peer == 2 else "up")
    assert pod(1, wait="60")["copies"] is None


def test_no_copies_are_named_beside_a_master_that_is_not_one_of_them(pod):
    # A chart from before #590 names the master by its pod's address. Under its own name
    # it would be a copy of itself. It is waited for like any other one, also when all the
    # others answer.
    pod.answer(0, master="10.42.0.7")
    pod.redis(0)
    pod.redis(2)
    pod.volume(keys=7)
    out = pod(1, wait="60")
    assert monitored(out["sentinel"]) == "10.42.0.7" and known(out) == []
    assert out["took"] == 60 and "it does not answer)" in out["log"]


def test_a_pod_follows_the_master_the_sentinels_name(pod):
    pod.answer(0, master=2, epoch=5)
    pod.answer(2, master=2, epoch=5)
    out = pod(1)
    assert replicaof(out["redis"]) == fqdn(2)
    assert monitored(out["sentinel"]) == fqdn(2)
    assert f"starts as a replica of {fqdn(2)}" in out["log"]


def test_redis_0_follows_a_promoted_master_instead_of_claiming_it(pod):
    # The fixed rule made redis-0 a master on every start, whoever the
    # sentinels had promoted: a second master until Sentinel demoted it.
    pod.answer(1, master=1, epoch=2)
    pod.answer(2, master=1, epoch=2)
    out = pod(0)
    assert replicaof(out["redis"]) == fqdn(1)
    assert monitored(out["sentinel"]) == fqdn(1)


def test_the_highest_config_epoch_wins_over_a_peer_that_just_restarted(pod):
    # redis-0's sentinel restarted a moment ago from the cold-start rule and
    # still says redis-0 (epoch 0); redis-2's saw the failover to redis-1.
    pod.answer(0, master=0, epoch=0)
    pod.answer(2, master=1, epoch=7)
    pod.volume(keys=7)
    out = pod(1)
    assert replicaof(out["redis"]) is None
    assert monitored(out["sentinel"]) == fqdn(1)


@pytest.mark.parametrize("moves", [0, 1], ids=["asked-first", "asked-second"])
@pytest.mark.parametrize("old,new", [(1, 0), (2, 0), (2, 1), (0, 1), (0, 2), (1, 2)])
def test_a_sentinel_that_moves_while_it_is_asked_names_the_new_master(pod, old, new, moves):
    # #7153: the pod of the master is back just when the others promote a copy. One of them went
    # over to it between the question for the address and the one for the epoch. Its answer was
    # the old address with the new epoch, and that came before the other one's when the old
    # master had the higher number: two masters.
    peers = [i for i in range(3) if i != old]
    pod.answer(peers[moves], master=old, epoch=77)
    pod.moves(peers[moves], (2, new, 78))
    pod.answer(peers[1 - moves], master=new, epoch=78)
    for peer in peers:
        pod.failover(peer, heard=-7)
        pod.redis(peer, keys=7, link="none" if peer == new else "up")
    pod.volume(keys=7)
    out = pod(old, wait="60")
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(new)
    assert out["took"] == 0 and not failovers(out)


def test_a_sentinel_that_never_gives_a_whole_answer_does_not_count(pod):
    # Another master at every try, and so it is asked three times and no more.
    pod.answer(0, master=1, epoch=90)
    pod.moves(0, (3, 0, 91), (6, 1, 92), (9, 0, 93))
    pod.answer(2, master=2, epoch=5)
    pod.redis(2, keys=7, link="none")
    pod.volume(keys=7)
    out = pod(1, wait="60")
    assert replicaof(out["redis"]) == monitored(out["sentinel"]) == fqdn(2)
    assert out["took"] == 0
    assert sum(f"{fqdn(0)} -p 26379" in c for c in out["calls"]) == 9


def test_no_sentinel_answering_falls_back_to_the_ordinal_rule(pod):
    out = pod(1)
    assert replicaof(out["redis"]) == fqdn(0)
    assert monitored(out["sentinel"]) == fqdn(0)
    assert "no sentinel answered within 0s, so the ordinal rule" in out["log"]
    out = pod(0)
    assert replicaof(out["redis"]) is None
    assert monitored(out["sentinel"]) == fqdn(0)


def test_a_lookup_that_fails_at_first_is_retried_not_taken_for_a_cold_start(pod):
    # The node's return is when CoreDNS moves: a first lookup that fails must
    # not send the master's pod back to the ordinal rule (the cycle again).
    pod.answer(0, master=1, epoch=4, from_call=5)
    pod.answer(2, master=1, epoch=4, from_call=5)
    pod.volume(keys=7)
    out = pod(1, wait="30")
    assert replicaof(out["redis"]) is None
    assert monitored(out["sentinel"]) == fqdn(1)
    assert len(out["calls"]) >= 5


def test_a_single_replica_asks_nobody(pod):
    out = pod(0, replicas="1")
    assert out["calls"] == [] and out["copies"] is None
    assert replicaof(out["redis"]) is None
    assert monitored(out["sentinel"]) == fqdn(0)
    assert "starts as master (a single replica)" in out["log"]


def test_an_answer_that_is_not_an_address_is_ignored(pod):
    pod.answer(0, master="ERR No such master with that name", epoch=9)
    pod.answer(2, master=2, epoch=1)
    out = pod(1)
    assert replicaof(out["redis"]) == fqdn(2)


def test_the_password_and_identity_still_render(pod):
    pod.answer(0, master=0, epoch=1)
    out = pod(1, password="a/b&c\\d")
    assert "requirepass a/b&c\\d" in out["redis"]
    assert "sentinel auth-pass mymaster a/b&c\\d" in out["sentinel"]
    assert f"replica-announce-ip {fqdn(1)}" in out["redis"]
    assert f"sentinel announce-ip {fqdn(1)}" in out["sentinel"]


def test_the_chart_runs_this_script_and_renders_no_fixed_topology():
    text = TEMPLATE.read_text()
    assert '.Files.Get "files/redis-sentinel-render-config.sh"' in text
    assert "sentinel monitor {{ $master }} __MASTER_HOST__ 6379 {{ $quorum }}" in text
    # The script takes the fourth word of this line for its own limit (#6858).
    assert "sentinel down-after-milliseconds {{ $master }} {{ .Values" in text
    assert 'echo "replicaof' not in text
    assert "replicas: {{ $replicas | quote }}" in text
    assert SCRIPT.read_text().startswith("#!/bin/sh\n")


def sentinel_start(tmp_path, copies: str | None, learns: str = "") -> list[str]:
    """Run the sentinel container's own command, with a sentinel that says what its file has
    and, when it hears of copies from a master, writes them there. Returns what it said, and
    for how long it was let run."""
    text = TEMPLATE.read_text().split("        - name: sentinel\n", 1)[1]
    block = text.split("            - |\n", 1)[1].split("          ports:\n", 1)[0]
    script = "".join(ln.removeprefix(" " * 14) + "\n" for ln in block.splitlines())
    data, fakebin, log = tmp_path / "data", tmp_path / "bin", tmp_path / "log"
    data.mkdir()
    fakebin.mkdir()
    (data / "sentinel.conf").write_text("sentinel monitor mymaster a 6379 2\n")
    if copies is not None:
        (data / "sentinel.copies").write_text(copies)
    for name, body in {
        "redis-sentinel": 'echo "sentinel $(tail -n +2 "$1" | tr "\\n" " ")" >> "$LOG"\n'
                          'if [ -n "$LEARNS" ]; then echo "$LEARNS" >> "$1"; fi\n',
        "timeout": 'echo "for $1 s" >> "$LOG"; shift; "$@"; exit 143\n',
        "sleep": 'echo "after $1 s" >> "$LOG"\n',
    }.items():
        (fakebin / name).write_text("#!/bin/sh\n" + body)
        (fakebin / name).chmod(0o755)
    subprocess.run(["sh", "-c", script.replace("/data/", f"{data}/")], check=True, timeout=20,
                   env={"PATH": f"{fakebin}{os.pathsep}{os.environ['PATH']}", "LOG": str(log),
                        "LEARNS": learns})
    assert not (data / "sentinel.copies").exists() or not copies
    return [ln.strip() for ln in log.read_text().splitlines()]


COPY = "sentinel known-replica mymaster b 6379"


@pytest.mark.parametrize("copies", [None, ""], ids=["no-file", "no-names"])
def test_a_sentinel_starts_as_it_did_when_the_master_answered(tmp_path, copies):
    assert sentinel_start(tmp_path, copies) == ["after 5 s", "sentinel"]


def test_a_sentinel_without_a_master_gets_the_names_after_forty_seconds(tmp_path):
    # Not before: redis-0 may only need longer after a power cut (#6858), and a sentinel that
    # knows the copies would choose another one meanwhile.
    assert sentinel_start(tmp_path, COPY + "\n") == [
        "after 5 s", "for 40 s", "sentinel", f"sentinel {COPY}"]


def test_a_sentinel_that_has_heard_of_the_copies_gets_no_names(tmp_path):
    # The master came. The same name twice, and Sentinel does not start.
    assert sentinel_start(tmp_path, COPY + "\n", learns=COPY) == [
        "after 5 s", "for 40 s", "sentinel", f"sentinel {COPY}"]


def test_peer_queries_send_the_password_to_auth_required_sentinels(pod):
    """#2873: with auth on, the sentinels have requirepass, so the discovery
    queries must carry it (via REDISCLI_AUTH, never argv) or a re-created
    master pod falls back to the ordinal rule and the #1442 cycle returns."""
    pod.answer(1, 1)
    pod.answer(2, 1)
    out = pod(0, password="s3cretPw9x", require_auth="s3cretPw9x")
    assert "the sentinels name it" in out["log"], out["log"]
    assert not any("s3cretPw9x" in c for c in out["calls"]), out["calls"]


def test_without_the_password_an_auth_required_sentinel_is_not_heard(pod):
    """The negative control: same sentinels, no password sent."""
    pod.answer(1, 1)
    pod.answer(2, 1)
    out = pod(0, password="", require_auth="s3cretPw9x")
    assert "the sentinels name it" not in out["log"]


# #7110: a password is set on a set that runs. The pods get it one after the other.
PASSWORDS = ["s3cretPw9x", "a&b/c\\d \"e' x$(y) *"]


def gives(peer: int) -> list[str]:
    """The two calls with which a pod gives a sentinel the password."""
    return [f"-h {fqdn(peer)} -p 26379 {what}"
            for what in ("PING", "-x SENTINEL SET mymaster auth-pass")]


@pytest.mark.parametrize("password", PASSWORDS, ids=["plain", "special"])
@pytest.mark.parametrize("master", [2, 0], ids=["master", "copy"])
def test_the_first_new_pod_gives_the_password_to_the_sentinels_that_have_none(
        pod, master, password):
    for peer in (0, 1):
        pod.answer(peer, master=master)
    pod.redis(0, keys=7, link="none")
    pod.volume(keys=7)
    out = pod(2, password=password)
    assert out["given"] == {0: password, 1: password}
    # Last of all: a sentinel that gets a password closes its connections, and when it is
    # choosing a master at that moment, it finds no copy fit for it.
    assert sorted(out["calls"][-4:]) == sorted(gives(0) + gives(1))
    assert not any("PING" in c or "SET" in c for c in out["calls"][:-4])
    for peer in (0, 1):
        assert f"gave the password to the sentinel of {STS}-{peer}\n" in out["log"]


def test_the_sentinels_get_the_password_when_they_have_chosen(pod):
    """They lost this pod four seconds ago, and choose redis-1 five seconds later."""
    for peer in (0, 1):
        pod.answer(peer, master=2, epoch=1)
        pod.failover(peer, heard=-4)
        pod.answer(peer, master=1, epoch=2, after=5)
    pod.redis(1, keys=7, link="none")
    pod.volume(keys=7)
    out = pod(2, password="s3cretPw9x")
    assert replicaof(out["redis"]) == fqdn(1) and out["took"] == 5
    assert out["given"] == {0: "s3cretPw9x", 1: "s3cretPw9x"}
    assert not any("PING" in c or "SET" in c for c in out["calls"][:-4])


def test_the_second_new_pod_gives_it_only_to_the_sentinel_that_has_none(pod):
    pod.wants(2, "s3cretPw9x")
    for peer in (0, 2):
        pod.answer(peer, master=0)
    pod.redis(0, keys=7, link="none")
    assert pod(1, password="s3cretPw9x")["given"] == {0: "s3cretPw9x"}


@pytest.mark.parametrize("has", ["s3cretPw9x", "the-old-one"], ids=["same", "other"])
def test_a_sentinel_that_has_a_password_keeps_the_one_it_has(pod, has):
    """In a restart that changes nothing, and in one that changes the password (#7123)."""
    pod.wants(0, has)
    pod.wants(2, "s3cretPw9x")
    for peer in (0, 2):
        pod.answer(peer, master=2)
    pod.redis(2, keys=7, link="none")
    out = pod(1, password="s3cretPw9x")
    assert out["given"] == {} and not any("SET" in c for c in out["calls"])
    assert out["log"].splitlines() == [
        f"render-config: {STS}-1 starts as a replica of {fqdn(2)} (the sentinels name it)"]


@pytest.mark.parametrize("password,answers", [("", True), ("s3cretPw9x", False)],
                         ids=["no-password", "cold-start"])
def test_without_a_password_or_an_answer_there_is_nothing_to_give(pod, password, answers):
    if answers:
        for peer in (0, 1):
            pod.answer(peer, master=0)
    out = pod(2, password=password)
    assert out["given"] == {} and not any("PING" in c or "SET" in c for c in out["calls"])


@pytest.mark.parametrize("trouble", ["silent", "refuses"])
def test_a_sentinel_that_does_not_take_it_does_not_stop_the_start(pod, trouble):
    """At most for as long as one call may take, and the other one gets the password."""
    for peer in (0, 1):
        pod.answer(peer, master=0)
    pod.redis(0, keys=7, link="none")
    if trouble == "refuses":
        (pod.fake / "answer-to-set").write_text("ERR no\n")
    (pod.bin / "timeout").write_text(f"""#!/bin/sh
limit="$1"; shift
case "{trouble} $*" in
    "silent "*"{fqdn(1)} -p 26379 PING") sleep "$limit"; exit 124 ;;
esac
exec "$@"
""")
    (pod.bin / "timeout").chmod(0o755)
    out = pod(2, password="s3cretPw9x")
    assert replicaof(out["redis"]) == fqdn(0)
    if trouble == "silent":
        assert out["took"] == 5 and out["given"] == {0: "s3cretPw9x"}
    else:
        assert out["took"] == 0 and out["log"].count("could not give the password") == 2


# #7123: the password is changed, or taken away. The pods get that one after the other as well.
# The others still have the old one, and only the file on this pod's own volume knows it.
OLD, NEW = "0ldPw7q", "s3cretPw9x"
SETTINGS = ("CONFIG-SET-masterauth", "SENTINEL-CONFIG-SET-sentinel-pass",
            "SENTINEL-SET-mymaster-auth-pass")
STDIN = [f"-h {fqdn(peer)} -p {port}" for peer in range(3) for port in (6379, 26379)]


def told(password: str) -> dict[str, str]:
    """And its Redis writes it down: a container can start again before its pod does."""
    return dict.fromkeys((*SETTINGS, "CONFIG-REWRITE"), password)


def doors(**lets_in: list[str]) -> dict[str, list[str]]:
    return {f"{peer[1:]}.{port}": lets for peer, lets in lets_in.items() for port in (6379, 26379)}


def in_quotes(password: str) -> str:
    """As Redis writes it into its file, when a sentinel has it write that again."""
    return '"' + password.replace("\\", "\\\\") + '"'


@pytest.mark.parametrize("old,new", [(OLD, NEW), (OLD, ""), ("a\\b&c/d", "e\\f&/g$h")],
                         ids=["another", "none", "special"])
@pytest.mark.parametrize("writes", [str, in_quotes], ids=["our-file", "redis-wrote-it"])
def test_the_first_new_pod_has_the_new_password_let_in_and_used(pod, old, new, writes):
    pod.had(writes(old))
    for peer in (0, 1):
        pod.door(peer, old)
        pod.answer(peer, master=1)
    pod.redis(1, keys=7, link="none")
    pod.volume(keys=7)
    out = pod(2, password=new)
    # As in a restart that changes nothing.
    assert replicaof(out["redis"]) == fqdn(1) and out["took"] == 0
    # Those that run let the old one in until they restart. An empty password is none.
    assert out["doors"] == doors(_0=[old, new] if new else ["nopass"],
                                 _1=[old, new] if new else ["nopass"])
    assert out["uses"] == {0: told(new), 1: told(new)}
    # First the doors, or nobody answers a question. The settings last: a sentinel closes its
    # connections then, and when it is choosing a master just now, it finds no copy fit for it.
    calls = out["calls"]
    asks = [i for i, call in enumerate(calls) if "SENTINEL get-master-addr-by-name" in call]
    assert max(i for i, call in enumerate(calls) if call in STDIN) < min(asks)
    assert [i for i, call in enumerate(calls) if " -x " in call or "REWRITE" in call] == list(
        range(len(calls) - 8, len(calls)))
    assert not any(old in call for call in calls)
    assert "the password has changed" in out["log"]
    assert "the others log in as this pod does from now on" in out["log"]


def test_the_next_new_pod_tells_the_one_that_is_left(pod):
    pod.had(OLD)
    pod.door(2, NEW)
    pod.door(0, OLD, NEW)
    for peer in (0, 2):
        pod.answer(peer, master=0)
    pod.redis(0, keys=7, link="none")
    out = pod(1, password=NEW)
    assert out["doors"] == doors(_0=[OLD, NEW, NEW], _2=[NEW])
    assert out["uses"] == {0: told(NEW)}


def test_a_change_that_is_taken_back_half_way(pod):
    """The others were told to use the new one, and this pod starts again with the old one."""
    pod.had(NEW)
    for peer in (0, 1):
        pod.door(peer, OLD, NEW)
        pod.answer(peer, master=1)
    pod.redis(1, keys=7, link="none")
    assert pod(2, password=OLD)["uses"] == {0: told(OLD), 1: told(OLD)}


@pytest.mark.parametrize("had,password", [
    (OLD, OLD), (in_quotes(OLD), OLD), (in_quotes("a\\b"), "a\\b"), (None, NEW), (None, "")],
    ids=["same", "same-redis-wrote-it", "same-special", "first", "never-one"])
def test_a_password_that_stays_or_is_the_first_one_is_nothing_new(pod, had, password):
    if had:
        pod.had(had)
    lets_in = [password] if had else ["nopass"]
    for peer in (0, 1):
        pod.door(peer, *lets_in)
        pod.answer(peer, master=1)
    pod.redis(1, keys=7, link="none")
    out = pod(2, password=password)
    assert out["doors"] == doors(_0=lets_in, _1=lets_in)
    assert not any(call in STDIN or "CONFIG" in call for call in out["calls"])
    # What the sentinels get when a first one is set, they get from #7110.
    given = {} if had or not password else {SETTINGS[2]: password}
    assert out["uses"] == ({0: given, 1: given} if given else {})
    assert replicaof(out["redis"]) == fqdn(1) and "password has changed" not in out["log"]


@pytest.mark.parametrize("had", [None, "long-gone", '"not closed', "\"\" x", "$(x) `y`"],
                         ids=["no-file", "changed-twice", "broken", "words", "shell"])
def test_an_old_password_that_nobody_knows_changes_nothing(pod, had):
    """This pod was away while the password was changed, for weeks perhaps. It starts as one
    without an old password does, and at the same time."""
    if had:
        pod.had(had)
    for peer in (0, 1):
        pod.door(peer, OLD)
        pod.answer(peer, master=1)
    pod.redis(1, keys=7, link="none")
    pod.volume(keys=7)
    out = pod(2, password=NEW, wait="60")
    assert out["doors"] == doors(_0=[OLD], _1=[OLD]) and out["uses"] == {}
    assert replicaof(out["redis"]) == fqdn(0) and out["took"] == 60
    assert out["log"].splitlines()[-1].endswith(
        "(no sentinel answered within 60s, so the ordinal rule)")


def test_a_set_without_a_password_is_not_shut_by_an_old_one(pod):
    """This pod was away when the password was taken away, and comes back when one is set again.
    A password more on a server that has none would shut out everybody who has none."""
    pod.had(OLD)
    for peer in (0, 1):
        pod.door(peer, "nopass")
        pod.answer(peer, master=1)
    pod.redis(1, keys=7, link="none")
    out = pod(2, password=NEW)
    assert out["doors"] == doors(_0=["nopass"], _1=["nopass"])
    assert out["uses"] == {0: {SETTINGS[2]: NEW}, 1: {SETTINGS[2]: NEW}}  # from #7110


@pytest.mark.parametrize("trouble", ["wants-a-third-one", "silent"])
def test_when_one_of_them_shuts_this_pod_out_the_others_are_told_nothing(pod, trouble):
    """A sentinel with the new password would take a Redis that has the old one alone for gone."""
    pod.had(OLD)
    pod.door(0, OLD)
    pod.answer(0, master=0)
    pod.redis(0, keys=7, link="none")
    pod.door(1, "a-third-one")
    (pod.bin / "timeout").write_text(f"""#!/bin/sh
limit="$1"; shift
case "{trouble} $*" in
    "silent redis-cli -h {fqdn(1)} "*) # nothing comes back: until the time is over
        end=$(( $(cat "$FAKE/clock") + limit )); /bin/sleep 0.3
        echo "$end" > "$FAKE/clock.$$"; mv "$FAKE/clock.$$" "$FAKE/clock"
        exit 124 ;;
esac
exec "$@"
""")
    (pod.bin / "timeout").chmod(0o755)
    out = pod(2, password=NEW, wait="60")
    assert out["doors"] == doors(_0=[OLD, NEW], _1=["a-third-one"]) and out["uses"] == {}
    assert replicaof(out["redis"]) == fqdn(0)
    assert f"for these do not let this pod in: {STS}-1" in out["log"]
    # 5 s for each round of calls: the doors, the question, #7110's, and who shuts it out.
    assert out["took"] == (20 if trouble == "silent" else 0)


def test_a_single_replica_with_another_password_asks_nobody(pod):
    pod.had(OLD)
    out = pod(0, password=NEW, replicas="1")
    assert out["calls"] == [] and out["took"] == 0


def test_sentinel_template_requires_the_password_when_auth_is_on():
    """#2873: the shipped template, not the fixture, must carry both lines
    inside the auth gate."""
    text = TEMPLATE.read_text()
    sent = text.split("sentinel.conf.tmpl: |", 1)[1].split("\n---", 1)[0]
    gate = sent.split("{{- if $authEnabled }}", 1)[1].split("{{- end }}", 1)[0]
    assert "requirepass __PASSWORD__" in gate
    assert "sentinel sentinel-pass __PASSWORD__" in gate
