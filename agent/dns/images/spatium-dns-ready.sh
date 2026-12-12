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
#   ready              lenient. Used by the readiness probe and the Docker
#                      HEALTHCHECK: the same query, any reply whose status is
#                      not SERVFAIL or REFUSED, with +time=2 +tries=2, so a
#                      slow answer during a big RPZ reload does not fail it
#                      while a named restarted inside the container (SERVFAIL
#                      until its RPZ loads) still does.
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
[ -f "$state/.ready" ] || exit 1

driver="${AGENT_DRIVER:-bind9}"
case "$driver" in
bind9) set -- +recurse health.spatium.invalid TXT ;;
powerdns) set -- id.server CH TXT ;;
technitium) set -- healthcheck.invalid A ;;
*)
    echo "spatium-dns-ready: unknown AGENT_DRIVER '$driver'" >&2
    exit 1
    ;;
esac

if [ "$mode" = ready ]; then
    out=$(dig +time=2 +tries=2 @127.0.0.1 -p 53 "$@" 2>/dev/null) || true
    printf '%s\n' "$out" | grep -q 'status: ' || exit 1
    ! printf '%s\n' "$out" | grep -qE 'status: (SERVFAIL|REFUSED)'
    exit $?
fi

out=$(dig +time=1 +tries=1 @127.0.0.1 -p 53 "$@" 2>/dev/null) || true
case "$driver" in
bind9) printf '%s\n' "$out" | grep -qE 'status: (NOERROR|NXDOMAIN)' ;;
powerdns) printf '%s\n' "$out" | grep -q 'status: ' && ! printf '%s\n' "$out" | grep -q 'status: SERVFAIL' ;;
technitium) printf '%s\n' "$out" | grep -q 'status: ' ;;
esac
