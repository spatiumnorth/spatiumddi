#!/bin/sh
# spatium-dns-ready (#5596) -- the DNS pod's readiness / startup / health probe.
#
# Exit 0 only when BOTH hold:
#   1. <state_dir>/.ready exists. The agent removes it at start and stamps it
#      only after this boot's first successful apply (for BIND9, once named
#      also serves the health zone, i.e. the RPZ policy zones have loaded).
#   2. The daemon answers a real query with the right status.
# dig exits 0 on SERVFAIL, so the status line is read, never the exit code.
#   bind9     health.spatium.invalid TXT, RD=1: NOERROR only. The zone is local
#             to every view; with servfail-until-ready an RD=1 query SERVFAILs
#             until the response-policy zones have loaded.
#   powerdns  id.server CH TXT: any status but SERVFAIL (no blocklists there).
#   technitium healthcheck.invalid A: any reply with a status line (CHAOS is
#             refused by Technitium; blocking state is carried by .ready).
# Engine from AGENT_DRIVER (set in every image), state dir from AGENT_STATE_DIR.
state="${AGENT_STATE_DIR:-/var/lib/spatium-dns-agent}"
[ -f "$state/.ready" ] || exit 1

driver="${AGENT_DRIVER:-bind9}"
case "$driver" in
bind9)
    out=$(dig +recurse +time=1 +tries=1 @127.0.0.1 -p 53 health.spatium.invalid TXT 2>/dev/null) || true
    printf '%s\n' "$out" | grep -q 'status: NOERROR'
    ;;
powerdns)
    out=$(dig +time=1 +tries=1 @127.0.0.1 -p 53 id.server CH TXT 2>/dev/null) || true
    printf '%s\n' "$out" | grep -q 'status: ' && ! printf '%s\n' "$out" | grep -q 'status: SERVFAIL'
    ;;
technitium)
    out=$(dig +time=1 +tries=1 @127.0.0.1 -p 53 healthcheck.invalid A 2>/dev/null) || true
    printf '%s\n' "$out" | grep -q 'status: '
    ;;
*)
    echo "spatium-dns-ready: unknown AGENT_DRIVER '$driver'" >&2
    exit 1
    ;;
esac
