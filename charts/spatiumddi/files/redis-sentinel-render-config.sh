#!/bin/sh
# render-config: write this pod's redis.conf and sentinel.conf into the data
# volume from the ConfigMap's templates (#272 Phase 3, #590, #1442).
#
# The role comes from Sentinel, not from the ordinal (#1442). Sentinel moves
# the master on its own, so after any failover it can sit on any pod. Writing
# a fixed topology here (redis-0 the master, every other pod its replica) on
# every start brought a re-created master pod back as a replica of redis-0
# while redis-0 was still ITS replica: no master, every failover aborted
# no-good-slave, the api and the workers down for good. So this pod first asks
# the sentinels it can reach which pod is the master:
#   - another pod -> start as its replica;
#   - this pod    -> start as master: nobody was promoted while it was gone,
#                    the sentinels still monitor it, and it holds the newest
#                    data. But not while they are about to promote another one
#                    (#6935, below), and on a new, empty volume it holds
#                    nothing (#6861, below);
#   - no answer   -> the whole set is starting cold: the ordinal rule, redis-0
#                    the master, the one state every pod can reach on its own.
# Peers are asked through their stable FQDNs for the master's address and its
# config epoch, and the highest epoch wins: a peer whose sentinel restarted a
# moment ago, and has not yet heard from the others, cannot outvote one that
# saw the failover. The same master goes into sentinel.conf, so this pod's
# sentinel starts out monitoring the master the others monitor.
#
# The question is retried for up to REDIS_DISCOVERY_SECONDS (60 s). Cluster DNS
# can be down for a moment exactly when a node comes back (CoreDNS moves with
# the node), and falling back to the ordinal rule on one failed lookup would
# re-create the cycle above. A cold start pays that wait once; a single
# replica asks nobody.
#
# The sentinels promote another pod when the master has been away for down-after (5 s).
# When it is back by then, they do so all the same: a sentinel can try the last address of a
# pod for 15 s before it looks its name up again. If it started as the master meanwhile,
# there were two for ten seconds and more, and what was written to it until it was told to
# follow the new one was lost (#6935). So when most of the set lost this pod a moment ago
# and knows a copy, this pod waits until they have promoted one, and starts as its replica.
# They need 7 to 8 seconds as a rule. If they have not 10 s after down-after, it starts as
# the master: by then they give up a try that got no majority. Their next one comes two times
# the failover timeout after that one (40 s with the values of the chart, #6941), and they can
# need up to 20 s to find this pod again. So a pod that is back less than 20 s before the next
# try, on a slow machine for instance, waits until 10 s after it: with the values of the chart
# from 25 to 55 s after the loss. One that is back before that starts as the master at once.
#
# But a sentinel that stood still for more than two seconds, on a busy machine for instance, does
# nothing for the next 30 s (it calls that TILT). Then they choose, if they have not found this
# pod again by then (#7153). They need up to 20 s for that. So when one of them has 20 s of it left
# or less, this pod waits until 5 s after the end. With more left it starts as the master at once.
#
# In two more cases this pod waits, with its Redis down. In every other one it starts as
# it did before them: at the same time, with the same redis.conf and sentinel.conf.
#
#   - It is to be the master, and its volume is empty (#6861). The others would copy that,
#     and the jobs that wait in Redis would be gone from every copy. So it never starts as
#     the master while a copy with data answers. When none does, it starts after
#     REDIS_DISCOVERY_SECONDS, and at once when they all say that they are empty.
#   - Another pod is to be the master, and does not answer (#6858). With data this pod
#     waits until REDIS_DISCOVERY_SECONDS after its start. With an empty volume it waits as
#     long as a copy with data answers, and for twice that time when none does.
#
# The sentinels that saw the master go choose another one within seconds, when they are a
# majority. If they are not, they never do, and after a try that failed they wait for two
# times the failover timeout (40 s). So this pod asks one of them to, once most of the set
# has been without the master for long enough:
#   - for REDIS_FAILOVER_ASK_SECONDS (10 s) when this pod itself is the master;
#   - for 30 s and two times down-after when it is another one, which is 40 s with the
#     values of the chart. A master that has just been restarted can look gone for up to
#     30 s: its pod needs about ten to start, and the others can try its last address for
#     15 s and more before they look its name up again. It must not be replaced for that.
#     And two times down-after is the time in which the sentinels choose by themselves.
# A real loss of the master can take that long, then, and that is all: nothing starts empty
# meanwhile.
#
# Why this pod does not start there and leave the choice to its own sentinel: a sentinel
# leaves out a copy that has been without the master for longer than the sentinel has, and
# ten times down-after more. One that starts 45 s after the master went leaves out every
# copy that kept running, and chooses this pod, which may be behind, or empty.
#
# A sentinel hears of the other copies from the master only. One that starts while there is
# none knows no copy that it could choose, and two like that had no master for good (#6858):
# after a power cut from which redis-0 does not come back, for instance. So when this pod
# starts without an answer from the master, it leaves their names in sentinel.copies. The
# sentinel container takes them when the master has not come 40 s later either.
#
# When a password is set on a set that runs, its pods get it one after the other, the last one
# first (#7110). The sentinels that still run have none. A Redis that has one refuses their
# PING, which is no answer to them: they take it for gone. For a copy that is no harm. But when
# this pod is the master, and they could not promote another one while it was away (one of them
# stood still for two seconds, and Sentinel does nothing for 30 s then), it starts as the master
# with its password. They take it for gone, promote another one now, and cannot tell this one to
# follow it: two masters for good. So right before it starts, this pod gives the password to
# every sentinel that still has none.
#
# When the password is changed or taken away, the others still have the old one, and refuse
# this pod whatever it asks (#7123). A copy stood still then until the master had restarted as
# well, and what was written meanwhile was lost. Nobody but the pods knows the old password any
# more: Redis on this volume has it in its file. So when this pod gets another one, or none, it
# logs in with the old one where that is wanted, and has the new one let in beside it (or
# everybody, when there is none any more), before it asks anything. And right before it starts,
# it has the others use the new one too. They write both down, because a container can start again
# before its pod does, and forget the old one at their own restart: their files are written anew
# then. When one of them does not let this pod in all the same, or does not answer, the others go
# on with what they use, and this pod starts as it did before.
set -eu

TMPL_DIR="${TMPL_DIR:-/tmpl}"
DATA_DIR="${DATA_DIR:-/data}"
DOMAIN="${REDIS_CLUSTER_DOMAIN:-cluster.local}"
WAIT="${REDIS_DISCOVERY_SECONDS:-60}"
ASK_AFTER="${REDIS_FAILOVER_ASK_SECONDS:-10}"
# From the ConfigMap rather than the pod's env, so a promote that grows the set
# re-renders it without rolling the pods that are already running.
REPLICAS="$(cat "$TMPL_DIR/replicas" 2>/dev/null || echo 1)"

# #590 — a pod's stable identity. ${HOSTNAME} is <sts>-<ordinal>, which the
# headless Service resolves for the pod's whole lifetime, unlike the pod IP
# that changes on every reschedule. Only dots and dashes: no sed escaping.
pod_fqdn() {
    printf '%s.%s.%s.svc.%s' "$1" "$REDIS_HEADLESS" "$REDIS_NAMESPACE" "$DOMAIN"
}
POD_FQDN="$(pod_fqdn "$HOSTNAME")"
ORDINAL_MASTER="$(pod_fqdn "${REDIS_STS}-0")"

# #2873 — with auth on, every sentinel requires the password, so the peer
# queries below must send it. redis-cli reads REDISCLI_AUTH from the
# environment, which keeps it out of argv (and so out of ``ps``).
if [ -n "${REDIS_PASSWORD:-}" ]; then
    REDISCLI_AUTH="$REDIS_PASSWORD"
    export REDISCLI_AUTH
fi

T=""
if command -v timeout >/dev/null 2>&1; then T="timeout 5"; fi

say() {
    echo "render-config: ${HOSTNAME} $*"
}

# The other pods of the set, always in the same order.
peers() {
    i=0
    while [ "$i" -lt "$REPLICAS" ]; do
        if [ "${REDIS_STS}-${i}" != "$HOSTNAME" ]; then
            pod_fqdn "${REDIS_STS}-${i}"
            echo
        fi
        i=$((i + 1))
    done
}

# The master that this peer's sentinel names.
named_by() {
    $T redis-cli -h "$1" -p 26379 SENTINEL get-master-addr-by-name "$REDIS_MASTER_SET" \
        2>/dev/null | head -n 1 || true
}

# One peer sentinel's answer, as "<config epoch> <master address> <seconds since the master
# last answered it> <copies it knows> <its flags for the master> <the peer>", or nothing. That
# is more than one question, and a sentinel can go over to a new master between two of them. It
# gave the old address with the new epoch then, and that counted as much as the answer of one
# that names the new master (#7153). So the address is asked for once more at the end. When it
# is another one by then, it is all asked again, three times at most.
ask() {
    for _ in 1 2 3; do
        host="$(named_by "$1")"
        case "$host" in
            "" | *[!A-Za-z0-9.:-]*) return 0 ;;
        esac
        line="$({ $T redis-cli -h "$1" -p 26379 SENTINEL MASTER "$REDIS_MASTER_SET" \
            2>/dev/null || true; } | awk -v host="$host" -v peer="$1" '
                { is[name] = $0; name = $0 }
                END {
                    if (is["config-epoch"] == "") exit
                    heard = int(is["last-ok-ping-reply"] / 1000)
                    print is["config-epoch"], host, heard, is["num-slaves"] + 0, is["flags"], peer
                }')"
        if [ -n "$line" ] && [ "$(named_by "$1")" = "$host" ]; then
            echo "$line"
            return 0
        fi
    done
}

# What the peers answer, the highest config epoch first. Its master is the one
# they agree on.
discover() {
    for peer in $(peers); do
        ask "$peer"
    done | sort -nr
}

# This pod is the master: are the sentinels about to promote another one? They are when
# most of the set names this pod, knows a copy, and lost it at least $1 and less than $2
# seconds ago. A peer that gives this pod no answer may be one of them (#7153). So when it is
# those that would make the difference, one that says so is asked whether it reaches enough
# others to promote a copy. When they are gone it does not, and this pod does not wait.
about_to_promote() {
    # How many say so, how many say nothing, and one of those that say so.
    # shellcheck disable=SC2046 # three words
    set -- $(echo "$SAID" | awk -v me="$POD_FQDN" -v from="$1" -v to="$2" -v all="$REPLICAS" '
        NF { said++ }
        $2 == me && $3 >= from && $3 < to && $4 > 0 { n++; peer = $NF }
        END { print n + 0, all - 1 - said, peer }')
    if [ "$1" -gt $((REPLICAS / 2)) ]; then return 0; fi
    if [ "$1" = 0 ] || [ $(($1 + $2)) -le $((REPLICAS / 2)) ]; then return 1; fi
    $T redis-cli -h "$3" -p 26379 SENTINEL CKQUORUM "$REDIS_MASTER_SET" 2>/dev/null | grep -q '^OK '
}

# In how many seconds can enough of the others choose a master? One that stood still says since
# when it does nothing. 0 when they can now. Nothing when too few of them answer, or when their
# Redis does not say it.
choose_again_in() {
    for peer in $(peers); do
        { $T redis-cli -h "$peer" -p 26379 INFO sentinel 2>/dev/null || true; } |
            awk -F '[:\r]' '$1 == "sentinel_tilt_since_seconds" { print ($2 < 0 ? 0 : 30 - $2) }'
    done | sort -n | sed -n "$((REPLICAS / 2 + 1))p"
}

# Does this pod's own volume hold data? Redis loads the files that its AOF
# manifest lists and nothing else (``appendonly yes``: it does not read a
# dump.rdb). It makes them, empty, when it first starts, so that they are there
# says nothing: a copy that never reached a master has them as well. What counts
# is a key in the base file, or anything written after it. A file that takes longer
# to read than a call may take has some.
has_data() {
    aof="$DATA_DIR/appendonlydir"
    base=""
    if [ ! -r "$aof/appendonly.aof.manifest" ]; then return 1; fi
    # "file <name> seq <number> type <b: base | i: written after it | h: to be deleted>"
    while read -r _ file _ _ _ type _; do
        case "$type $file" in
            "h "*) ;;
            *.rdb) base="$file" ;;
            *) if [ -s "$aof/$file" ]; then return 0; fi ;;
        esac
    done < "$aof/appendonly.aof.manifest"
    if [ -z "$base" ]; then return 1; fi
    ! $T redis-check-rdb "$aof/$base" 2>/dev/null | grep -q '^\[info\] 0 keys read'
}

# What the Redis of each of these pods says about itself, one line each, as
# "<address> <data | empty> <up | down | none> <seconds>": whether it has data (one
# that still loads its files has), its link to its master (none: it is one itself),
# and for how long that has been down: since it was lost, or since the start of the
# copy when it had none yet (-1). "?" is no answer.
look_at() {
    for peer in "$@"; do
        { $T redis-cli -h "$peer" -p 6379 INFO 2>/dev/null || true; } |
            awk -F '[:\r]' -v peer="$peer" '
                BEGIN { data = link = "?" }
                /^role:/ { link = "none"; if (data == "?") data = "empty" }
                /^loading:1/ || /^db[0-9]+:keys=[1-9]/ { data = "data" }
                /^uptime_in_seconds:/ { up = $2 }
                /^master_link_status:/ { link = $2 }
                /^master_link_down_since_seconds:/ { lost = $2 }
                END { print peer, data, link, (lost < 0 ? up : lost) + 0 }'
    done
}

# Has most of the set been without the master for that many seconds? This pod is, and
# the copies say it of themselves: 0 when they have one. A master that still runs keeps
# their links up, and so does an old pod of the same name that is still ending.
gone_for() {
    n="$(echo "$OTHERS" | awk -v s="$1" '$4 >= s { n++ } END { print n + 1 }')"
    [ "$n" -gt $((REPLICAS / 2)) ]
}

# Ask a sentinel for another master. SENTINEL FAILOVER is not put to the vote, so
# it is sent only when the master is gone for most of the set. None of the sentinels
# may be at a failover, and the one asked has to name the old master yet, right
# before, and to have had no answer from it for that many seconds either. When
# another pod has asked it meanwhile, it answers INPROG. One that knows no copy fit
# for it refuses (NOGOODSLAVE), and the next one is asked.
ask_for_a_failover() {
    case "$SAID" in *failover_in_progress*) return 0 ;; esac
    for peer in $(peers); do
        ask "$peer" | awk -v master="$MASTER" -v s="$1" '
            $2 == master && $3 >= s { n = 1 }
            END { exit !n }' || continue
        answer="$($T redis-cli -h "$peer" -p 26379 SENTINEL FAILOVER "$REDIS_MASTER_SET" \
            2>/dev/null | head -n 1 || true)"
        say "asked the sentinel of ${peer%%.*} for another master: ${answer:-no answer}"
        case "$answer" in
            OK* | *INPROG*) return 0 ;;
        esac
    done
}

# The copies that a sentinel can choose from: all but the master, by the names that they
# announce, which is how Sentinel itself writes them into its file. Never one that is known
# to be empty: the master may come back with its data. A master that is none of the set (the
# address of a pod, from a chart before #590) may be any of them: no names then.
copies_to_choose_from() {
    peers | grep -qxF "$MASTER" || return 0
    { peers; if [ "$OWN" = data ]; then echo "$POD_FQDN"; fi; } | while read -r copy; do
        if [ "$copy" != "$MASTER" ] && ! echo "$OTHERS" | grep -q "^${copy} empty "; then
            echo "sentinel known-replica ${REDIS_MASTER_SET} ${copy} 6379"
        fi
    done
}

# Give the password to a sentinel that has none yet: one that answers without it. Any other one
# has it already, or an older one (#7123), and is left as it is. It goes over stdin, not in argv.
tell_the_password() (
    unset REDISCLI_AUTH
    [ "$($T redis-cli -h "$1" -p 26379 PING 2>/dev/null || true)" = PONG ] || exit 0
    answer="$(printf '%s' "$REDIS_PASSWORD" | $T redis-cli -h "$1" -p 26379 -x \
        SENTINEL SET "$REDIS_MASTER_SET" auth-pass 2>/dev/null | head -n 1 || true)"
    case "$answer" in
        OK) say "gave the password to the sentinel of ${1%%.*}" ;;
        *) say "could not give the password to the sentinel of ${1%%.*}" ;;
    esac
)

# The password that Redis on this volume had until now, if this pod gets another one or none
# (#7123). It stands there as this script wrote it, or in quotes when Redis wrote its file again.
# redis-cli reads both.
WAS="$(sed -n 's/^requirepass //p' "$DATA_DIR/redis.conf" 2>/dev/null | head -n 1 || true)"
case "$WAS" in
    "${REDIS_PASSWORD:-}" | "\"$(printf '%s' "${REDIS_PASSWORD:-}" | sed 's/[\\"]/\\&/g')\"") WAS="" ;;
esac

# Let this pod in at the Redis or the sentinel ($2, its port) of another one, if that wants the
# old password. The first call asks just that. A Redis without a password refuses a password
# alone, and one more there would shut everybody else out. Both go over stdin, not in argv.
let_in() {
    said="$(printf 'AUTH %s\n' "$WAS" | $T redis-cli -h "$1" -p "$2" 2>/dev/null || true)"
    [ "$said" = OK ] || return 0
    printf 'AUTH %s\nACL SETUSER default %s\n' "$WAS" "${REDIS_PASSWORD:+>}${REDIS_PASSWORD:-nopass}" |
        $T redis-cli -h "$1" -p "$2" > /dev/null 2>&1 || true
    echo "$1 $2"
}

# Do the Redis and the sentinel of every other pod let this one in? The names of those that do not.
who_shuts_out() {
    for peer in $(peers); do
        for port in 6379 26379; do
            [ "$($T redis-cli -h "$peer" -p "$port" PING 2>/dev/null || true)" = PONG ] ||
                echo "${peer%%.*}" &
        done
    done
    wait
}

# Give the new password, or none, to a setting of another pod's Redis or sentinel ($2, its port).
hand_over() {
    to="$1"; port="$2"; shift 2
    printf '%s' "${REDIS_PASSWORD:-}" |
        $T redis-cli -h "$to" -p "$port" -x "$@" > /dev/null 2>&1 || true
}

LET_IN=""
if [ -n "$WAS" ]; then
    LET_IN="$(for peer in $(peers); do let_in "$peer" 6379 & let_in "$peer" 26379 & done; wait)"
    if [ -n "$LET_IN" ]; then say "the password has changed, and the others let this pod in now"; fi
fi

MASTER=""
HOW="a single replica"
SILENT=no # does this pod start without an answer from the master?
OTHERS=""
if [ "$REPLICAS" -gt 1 ]; then
    begun="$(date +%s)"
    heard="$begun" # when a sentinel last answered
    seen="$begun"  # when another copy last had data
    asked="$begun"
    told=0
    still=0 # until when this pod waits for a sentinel that stood still
    # How long the master is away before a sentinel takes it for gone.
    down_after="$(awk '$2 == "down-after-milliseconds" { ms = $4 } END { print int(ms / 1000) }' \
        "$TMPL_DIR/sentinel.conf.tmpl")"
    # And when they try for the second time, if the first one failed.
    again="$(awk '$2 == "failover-timeout" { ms = $4 * 2 } END { print int(ms / 1000) }' \
        "$TMPL_DIR/sentinel.conf.tmpl")"
    again=$((down_after + again))
    OWN=empty
    if has_data; then OWN=data; fi
    while :; do
        SAID="$(discover)"
        MASTER="$(echo "$SAID" | awk 'NR == 1 { print $2 }')"
        HOW="the sentinels name it"
        now="$(date +%s)"
        if [ "$MASTER" = "$POD_FQDN" ] && [ "$OWN" = data ]; then
            # They are at their first try. That is over 10 s after down-after.
            if [ $((now - begun)) -lt $((down_after + 10)) ] &&
                about_to_promote 0 $((down_after + 10)); then
                sleep 1
                continue
            fi
            # It failed, and the next one is near.
            if [ "$still" = 0 ] && about_to_promote $((again - 20)) $((again + 10)); then
                if [ "$told" = 0 ]; then
                    told="$now"
                    say "waits up to 30 s: the sentinels are about to choose another master"
                fi
                sleep 1
                continue
            fi
            # They have not tried yet, because one of them does nothing just now. That is over soon.
            if [ "$still" = 0 ] && about_to_promote 0 86400; then
                left="$(choose_again_in)"
                if [ "${left:-0}" -gt 0 ] && [ "$left" -le 20 ]; then
                    still=$((now + left + 5))
                    say "waits up to $((left + 5)) s: a sentinel stood still, and they can choose after that"
                fi
            fi
            if [ "$now" -lt "$still" ]; then
                sleep 1
                continue
            fi
            break
        fi
        if [ -n "$MASTER" ]; then
            heard="$now"
        elif [ $((now - heard)) -ge "$WAIT" ]; then
            MASTER="$ORDINAL_MASTER"
            HOW="no sentinel answered within ${WAIT}s, so the ordinal rule"
            if [ "$OWN" = data ]; then
                SILENT=yes
                break
            fi
        else
            sleep 2
            continue
        fi
        if [ "$MASTER" = "$POD_FQDN" ]; then
            why="it would be the master (${HOW}), but its volume is empty"
            limit="$WAIT"
            gone="$ASK_AFTER"
        else
            SILENT=no
            if ! look_at "$MASTER" | grep -q ' ? '; then break; fi
            SILENT=yes
            if [ "$OWN" = data ] && [ $((now - begun)) -ge "$WAIT" ]; then
                HOW="${HOW}; it does not answer"
                break
            fi
            why="${MASTER%%.*} is to be the master (${HOW}), but does not answer"
            limit=$((WAIT * 2)) # a copy with data may start at the same time as this one
            gone=$((30 + down_after * 2))
        fi
        # shellcheck disable=SC2046 # one address each
        OTHERS="$(look_at $(peers))"
        if echo "$OTHERS" | grep -q ' data '; then
            seen="$now"
            if [ $((now - asked)) -ge "$ASK_AFTER" ] && gone_for "$gone"; then
                asked="$now"
                ask_for_a_failover "$gone"
            fi
        elif [ "$OWN" = empty ] &&
            { [ $((now - seen)) -ge "$limit" ] || ! echo "$OTHERS" | grep -q ' ? '; }; then
            HOW="${HOW}; its volume is empty, and no other copy says that it has data"
            break
        fi
        if [ $((now - told)) -ge 30 ]; then
            told="$now"
            say "waits: ${why}. The others:$(
                echo "$OTHERS" | awk '{ sub(/[.].*/, "", $1); printf "%s %s %s, link %s", s, $1, $2, $3; s = ";" }'
            ). When that lasts: docs/TROUBLESHOOTING.md, \"Redis has no master\""
        fi
        sleep 2
    done
fi
if [ -z "$MASTER" ]; then
    MASTER="$ORDINAL_MASTER"
fi

# Not before the wait is over: a sentinel that gets a password closes its connections to the
# master and to every copy, and if it is choosing one at that moment, it finds none fit for it.
# All at the same time, so that this takes no longer than one call may.
if [ -n "${REDIS_PASSWORD:-}" ] && [ -n "${SAID:-}" ]; then
    for peer in $(peers); do
        tell_the_password "$peer" &
    done
    wait
fi

# (#7123) And now the others use the new password too: a copy at the master, a sentinel everywhere.
# Not while one of them shuts this pod out: a sentinel with the new one would take it for gone.
if [ -n "$LET_IN" ]; then
    SHUT="$(who_shuts_out | sort -u | tr '\n' ' ')"
    if [ -z "$SHUT" ]; then
        echo "$LET_IN" | while read -r peer port; do
            if [ "$port" = 6379 ]; then
                hand_over "$peer" 6379 CONFIG SET masterauth
                # A sentinel writes its file by itself.
                $T redis-cli -h "$peer" -p 6379 CONFIG REWRITE > /dev/null 2>&1 < /dev/null || true
            else
                hand_over "$peer" 26379 SENTINEL CONFIG SET sentinel-pass
                hand_over "$peer" 26379 SENTINEL SET "$REDIS_MASTER_SET" auth-pass
            fi
        done
        say "the others log in as this pod does from now on"
    else
        say "the others go on with the old password, for these do not let this pod in: ${SHUT}"
    fi
fi

PW="${REDIS_PASSWORD:-}"
# Escape sed-replacement metacharacters (\ & and the / delimiter) so a
# password containing them renders a valid auth line instead of a broken one.
# The auto-generated chart secret is alnum, but a non-appliance operator may
# BYO a password with special chars.
ESC=$(printf '%s' "$PW" | sed -e 's/[\\/&]/\\&/g')
sed -e "s/__PASSWORD__/${ESC}/g" -e "s/__POD_FQDN__/${POD_FQDN}/g" \
    "$TMPL_DIR/redis.conf.tmpl" > "$DATA_DIR/redis.conf"
# Two sentinels that begin to choose at the same moment each vote for themselves, and nobody
# has a majority. They try again after two times their failover timeout. With one number for all
# that is the same moment again, and the vote can be split again (#6941). So each pod's sentinel
# gets a second more than the one before it, and their next tries are two seconds apart.
sed -e "s/__PASSWORD__/${ESC}/g" -e "s/__POD_FQDN__/${POD_FQDN}/g" \
    -e "s/__MASTER_HOST__/${MASTER}/g" "$TMPL_DIR/sentinel.conf.tmpl" |
    awk -v pod="${HOSTNAME##*-}" '$2 == "failover-timeout" { $4 += pod * 1000 } { print }' \
        > "$DATA_DIR/sentinel.conf"
if [ -e "$DATA_DIR/sentinel.copies" ]; then rm "$DATA_DIR/sentinel.copies"; fi
if [ "$SILENT" = yes ] && [ "$MASTER" != "$POD_FQDN" ]; then
    copies_to_choose_from > "$DATA_DIR/sentinel.copies"
fi
if [ "$MASTER" = "$POD_FQDN" ]; then
    say "starts as master (${HOW})"
else
    echo "replicaof ${MASTER} 6379" >> "$DATA_DIR/redis.conf"
    say "starts as a replica of ${MASTER} (${HOW})"
fi
