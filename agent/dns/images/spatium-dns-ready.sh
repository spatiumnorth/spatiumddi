#!/bin/sh
# spatium-dns-ready [startup|ready] (#5596) -- the DNS pod's probe.
#
# Exit 0 only when BOTH hold:
#   1. <state_dir>/.ready exists. The agent removes it at start and stamps it
#      only after this boot's first successful apply (for BIND9, once named
#      also answers the health zone, i.e. the RPZ policy zones have loaded).
#   2. The daemon answers a real query acceptably. dig exits 0 on SERVFAIL, so
#      the status line is read, never the exit code.
#
# Two modes, so a runtime reload cannot flip readiness:
#   startup (default)  strict. Used by the startup probe: the first time the
#                      pod becomes Ready.
#       bind9      health.spatium.invalid TXT, RD=1: NOERROR, or NXDOMAIN (an
#                  operator RPZ entry such as *.invalid rewrote it, which also
#                  proves the policy zones loaded). With servfail-until-ready
#                  an RD=1 query SERVFAILs until they have.
#       powerdns   id.server CH TXT: any status but SERVFAIL.
#       technitium healthcheck.invalid A: any reply with a status line (CHAOS
#                  is refused by Technitium; blocking state rides on .ready).
#   ready              lenient, and with views only the first view is asked. Used by the readiness probe and the Docker
#                      HEALTHCHECK: the same query, any reply whose status is
#                      not SERVFAIL or REFUSED (Technitium: any reply, as
#                      its recursion may be off), with +time=2 +tries=2, so a
#                      slow answer during a big RPZ reload does not fail it
#                      while a named restarted inside the container (SERVFAIL
#                      until its RPZ loads) still does.
# Every non-zero exit prints one line to stdout saying why (#5944): Kubernetes
# records an exec probe's output as the event message, so without it every
# "Startup probe failed:" event is empty. Never a key's contents, only its file
# name. Exit codes are unchanged.
# Engine from AGENT_DRIVER (set in every image), state dir from AGENT_STATE_DIR.
state="${AGENT_STATE_DIR:-/var/lib/spatium-dns-agent}"
mode="${1:-startup}"
case "$mode" in
startup | ready) ;;
*)
    echo "spatium-dns-ready: unknown mode '$mode' (startup | ready)" >&2
    exit 2
    ;;
esac
if [ ! -f "$state/.ready" ]; then
    echo "not ready: $state/.ready missing (first apply not done)"
    exit 1
fi

driver="${AGENT_DRIVER:-bind9}"
case "$driver" in
bind9) q="+recurse health.spatium.invalid TXT" ;;
powerdns) q="id.server CH TXT" ;;
technitium) q="healthcheck.invalid A" ;;
*)
    echo "spatium-dns-ready: unknown AGENT_DRIVER '$driver'" >&2
    exit 1
    ;;
esac

# BIND9 with views (#5596): every view has its own TSIG key, so match-clients
# that exclude loopback cannot hide it. The rendered index lists the key files,
# one path a line; startup asks every view, ready asks the first. Without one
# (no views, or an engine other than BIND9) the query is unsigned.
keys=""
index="$state/rendered/health-keys.index"
if [ "$driver" = bind9 ] && [ -s "$index" ]; then
    if [ "$mode" = ready ]; then
        keys=$(sed -n '1p' "$index")
    else
        keys=$(cat "$index")
    fi
fi

# Print why a check failed. $1 = key file or empty, $2 = dig output.
why() {
    keyname=""
    [ -n "$1" ] && keyname=" (view key $(basename "$1"))"
    st=$(printf '%s\n' "$2" | sed -n 's/.*status: \([A-Za-z]*\).*/\1/p' | sed -n '1p')
    if [ -z "$st" ]; then
        echo "not ready: no reply from 127.0.0.1:53$keyname"
    else
        echo "not ready: $driver query -> $st$keyname"
    fi
}

check() { # $1 = key file or empty
    keyargs=""
    [ -n "$1" ] && keyargs="-k $1"
    if [ "$mode" = ready ]; then
        # shellcheck disable=SC2086
        out=$(dig $keyargs +time=2 +tries=2 @127.0.0.1 -p 53 $q 2>/dev/null) || true
        printf '%s\n' "$out" | grep -q 'status: ' || {
            why "$1" "$out"
            return 1
        }
        # Technitium REFUSEs a name it does not host when recursion is off
        # (an authoritative-only group): that is an answer, as in startup.
        [ "$driver" = technitium ] && return 0
        if printf '%s\n' "$out" | grep -qE 'status: (SERVFAIL|REFUSED)'; then
            why "$1" "$out"
            return 1
        fi
        return 0
    fi
    # shellcheck disable=SC2086
    out=$(dig $keyargs +time=1 +tries=1 @127.0.0.1 -p 53 $q 2>/dev/null) || true
    case "$driver" in
    bind9) printf '%s\n' "$out" | grep -qE 'status: (NOERROR|NXDOMAIN)' ;;
    powerdns) printf '%s\n' "$out" | grep -q 'status: ' && ! printf '%s\n' "$out" | grep -q 'status: SERVFAIL' ;;
    technitium) printf '%s\n' "$out" | grep -q 'status: ' ;;
    esac && return 0
    why "$1" "$out"
    return 1
}

if [ -z "$keys" ]; then
    check ""
    exit $?
fi
for k in $keys; do
    check "$k" || exit 1
done
exit 0
